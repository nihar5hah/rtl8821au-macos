#!/usr/bin/env python3
"""Passive RSN/802.11 security posture & conformance auditor.

Stdlib-only, strictly passive/defensive. Analyzes classic DLT 127 Radiotap
PCAPs and/or t2u --json scan NDJSON to:
  - Classify every observed BSS into security tiers:
      Open / WEP / WPA1 / WPA2-PSK / WPA2-PMF / WPA2/WPA3 Transition /
      WPA3-SAE (H&P) / WPA3-SAE (H2E) / OWE / 802.1X
  - Validate PMF MFPC/MFPR consistency and WPA3/OWE PMF mandates
  - Flag RSNXE (IE 244) SAE H2E presence/absence
  - Flag weak ciphers (WEP/TKIP) and legacy WPA1 IEs
  - Detect unauthenticated Deauth / Disassoc / robust Action bursts against
    PMF-required vs PMF-capable vs non-PMF BSSs (PCAP input)
  - Export JSON, Markdown, and/or text audit reports (mode 0644, O_NOFOLLOW)
"""

import argparse
from collections import defaultdict
import errno
import fcntl
import json
import math
import os
import re
import stat
import struct
import sys

MAX_INCL_LEN = 4 * 1024 * 1024
MAX_BSS = 2048
MAX_UNPROT_EVENTS = 4096
MAX_UNPROT_EVENTS_PER_BSS = 512
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
OUI_WFA_RSN = b"\x00\x0f\xac"
OUI_MSFT_WPA = b"\x00\x50\xf2"

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

# bit: (alignment bytes, size bytes) — matches t2u.c and official radiotap table.
RADIOTAP_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1),
    7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1),
    14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3),
    20: (4, 8), 21: (2, 12), 22: (8, 12),
}

FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40

CAP_PRIVACY = 0x0010
RSN_CAP_MFPR = 0x0040
RSN_CAP_MFPC = 0x0080
RSNXE_SAE_H2E = 0x20

CIPHER_NAMES = {
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP-128",
    5: "WEP-104",
    6: "BIP-CMAC-128",
    8: "GCMP-128",
    9: "GCMP-256",
    10: "CCMP-256",
    11: "BIP-GMAC-128",
    12: "BIP-GMAC-256",
    13: "BIP-CMAC-256",
}

AKM_NAMES = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    11: "Suite-B-802.1X",
    12: "Suite-B-192",
    18: "OWE",
    24: "SAE-EXT-KEY",
}

# Robust Management Action categories (IEEE 802.11-2020 Table 9-51).
# Categories 11 (Unprotected WNM), 20 (Unprotected DMG), and 21 (VHT) are non-robust.
ROBUST_ACTION_CATEGORIES = {0, 1, 2, 3, 5, 6, 8, 9, 10, 12, 13, 14, 16, 17, 18, 19}


class AuditError(Exception):
    pass


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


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


def open_regular_output(path, mode=0o644):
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
            raise AuditError(f"refusing non-regular output path (FIFO/device): {path}")
        raise AuditError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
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
        raise AuditError(f"cannot open input {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular input path: {path}")
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8", "errors": "replace"}))
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def parse_radiotap(data):
    """Return (radiotap_len, fields_dict) or (None, reason)."""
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
            if b in (29, 30):
                return None, "namespace"
            if 23 <= g <= 28:
                return None, "unsupported"
            if g >= 32:
                continue
            present.append(g)
    present.sort()

    pos = off
    fields = {"flags": 0, "freq": None, "rssi": None}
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


def parse_rsn_ie(body):
    """Parse IEEE 802.11 RSN IE (Tag 48) body."""
    if len(body) < 2:
        return None
    version = struct.unpack_from("<H", body, 0)[0]
    if version != 1:
        return None
    pos = 2
    res = {
        "version": version,
        "group_cipher": None,
        "pairwise_ciphers": [],
        "akms": [],
        "akm_types": [],
        "capabilities": 0,
        "mfpc": False,
        "mfpr": False,
        "group_mgmt_cipher": None,
    }
    if pos + 4 <= len(body):
        oui, stype = body[pos:pos + 3], body[pos + 3]
        res["group_cipher"] = CIPHER_NAMES.get(stype, f"0x{stype:02x}") if oui == OUI_WFA_RSN else f"{oui.hex()}:{stype:02x}"
        pos += 4
    else:
        return None

    if pos + 2 > len(body):
        return res
    pw_count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    for _ in range(pw_count):
        if pos + 4 > len(body):
            return None
        oui, stype = body[pos:pos + 3], body[pos + 3]
        res["pairwise_ciphers"].append(
            CIPHER_NAMES.get(stype, f"0x{stype:02x}") if oui == OUI_WFA_RSN else f"{oui.hex()}:{stype:02x}"
        )
        pos += 4

    if pos + 2 > len(body):
        return res
    akm_count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    for _ in range(akm_count):
        if pos + 4 > len(body):
            return None
        oui, stype = body[pos:pos + 3], body[pos + 3]
        if oui == OUI_WFA_RSN:
            res["akms"].append(AKM_NAMES.get(stype, f"0x{stype:02x}"))
            res["akm_types"].append(stype)
        else:
            res["akms"].append(f"{oui.hex()}:{stype:02x}")
        pos += 4

    if pos + 2 <= len(body):
        caps = struct.unpack_from("<H", body, pos)[0]
        res["capabilities"] = caps
        res["mfpc"] = bool(caps & RSN_CAP_MFPC)
        res["mfpr"] = bool(caps & RSN_CAP_MFPR)
        pos += 2

    if pos + 2 <= len(body):
        pmkid_count = struct.unpack_from("<H", body, pos)[0]
        pos += 2 + pmkid_count * 16
        if pos + 4 <= len(body):
            oui, stype = body[pos:pos + 3], body[pos + 3]
            res["group_mgmt_cipher"] = (
                CIPHER_NAMES.get(stype, f"0x{stype:02x}") if oui == OUI_WFA_RSN else f"{oui.hex()}:{stype:02x}"
            )
    return res


def classify_bss_from_ies(privacy, rsn, has_wpa1, has_rsnxe, sae_h2e):
    """Return (security_tier, pmf_status, findings_list)."""
    findings = []
    if rsn is None:
        if has_wpa1:
            findings.append({"code": "legacy_wpa1", "severity": "high", "message": "Legacy WPA1 (no RSN/PMF)"})
            return "WPA1", "none", findings
        if privacy:
            findings.append({"code": "weak_wep", "severity": "critical", "message": "WEP privacy without RSN/WPA"})
            return "WEP", "none", findings
        findings.append({"code": "open_unencrypted", "severity": "medium", "message": "Open unencrypted network (no OWE)"})
        return "Open", "none", findings

    mfpc = rsn["mfpc"]
    mfpr = rsn["mfpr"]
    if mfpr and not mfpc:
        findings.append({
            "code": "pmf_invalid_flags",
            "severity": "high",
            "message": "Invalid RSN capabilities: MFPR=1 with MFPC=0",
        })
        pmf_status = "invalid"
    elif mfpr and mfpc:
        pmf_status = "required"
    elif mfpc:
        pmf_status = "capable"
    else:
        pmf_status = "none"

    if has_wpa1:
        findings.append({"code": "mixed_wpa1", "severity": "medium", "message": "Legacy WPA1 IE advertised alongside RSN"})
    if "TKIP" in rsn["pairwise_ciphers"] or "WEP-40" in rsn["pairwise_ciphers"] or "WEP-104" in rsn["pairwise_ciphers"]:
        findings.append({"code": "weak_pairwise_cipher", "severity": "high", "message": f"Weak pairwise cipher(s): {rsn['pairwise_ciphers']}"})
    if rsn["group_cipher"] in ("TKIP", "WEP-40", "WEP-104"):
        findings.append({"code": "weak_group_cipher", "severity": "medium", "message": f"Weak group cipher: {rsn['group_cipher']}"})

    akms = set(rsn["akm_types"])
    has_sae = bool(akms & {8, 9, 24})
    has_psk = bool(akms & {2, 4, 6})
    has_owe = 18 in akms
    has_eap = bool(akms & {1, 3, 5, 11, 12})

    if has_owe and not has_sae and not has_psk and not has_eap:
        if not (mfpc and mfpr):
            findings.append({"code": "owe_missing_pmf", "severity": "high", "message": "OWE (RFC 8110) requires MFPC=1 and MFPR=1"})
        return "OWE", pmf_status, findings

    if has_sae and has_psk:
        if not mfpc:
            findings.append({"code": "transition_missing_mfpc", "severity": "high", "message": "WPA2/WPA3 Transition requires MFPC=1"})
        if mfpr:
            findings.append({"code": "transition_mfpr_set", "severity": "low", "message": "MFPR=1 in transition mode blocks non-PMF WPA2 clients"})
        if not sae_h2e:
            findings.append({"code": "sae_h2e_absent", "severity": "info", "message": "RSNXE SAE H2E bit (0x20) not advertised"})
        return "WPA2/WPA3 Transition", pmf_status, findings

    if has_sae:
        if not (mfpc and mfpr):
            findings.append({"code": "sae_missing_pmf", "severity": "high", "message": "WPA3-SAE requires MFPC=1 and MFPR=1"})
        if sae_h2e:
            return "WPA3-SAE (H2E)", pmf_status, findings
        findings.append({"code": "sae_h2e_absent", "severity": "info", "message": "RSNXE SAE H2E bit (0x20) not advertised (H&P only)"})
        return "WPA3-SAE (H&P)", pmf_status, findings

    if has_eap and not has_psk:
        if pmf_status == "none":
            findings.append({"code": "pmf_disabled", "severity": "low", "message": "PMF disabled on 802.1X BSS"})
        return "802.1X", pmf_status, findings

    if has_psk:
        if mfpr and mfpc:
            return "WPA2-PMF", pmf_status, findings
        if pmf_status == "none":
            findings.append({"code": "pmf_disabled", "severity": "low", "message": "PMF disabled on WPA2-PSK BSS"})
        return "WPA2-PSK", pmf_status, findings

    return "WPA2-PSK", pmf_status, findings


def classify_bss_from_ndjson(obj):
    sec = str(obj.get("security", ""))
    pmf = str(obj.get("pmf", "none")).lower()
    privacy = bool(obj.get("privacy", sec not in ("Open", "")))
    findings = []

    if sec == "Open" or (not privacy and not sec):
        findings.append({"code": "open_unencrypted", "severity": "medium", "message": "Open unencrypted network"})
        return "Open", "none", findings
    if sec == "WEP":
        findings.append({"code": "weak_wep", "severity": "critical", "message": "WEP privacy"})
        return "WEP", "none", findings
    if sec == "WEP/WPA":
        findings.append({"code": "legacy_wep_wpa", "severity": "high", "message": "WEP or WPA1 (no valid RSN reported)"})
        return "WPA1", "none", findings
    if sec == "WPA1":
        findings.append({"code": "legacy_wpa1", "severity": "high", "message": "Legacy WPA1"})
        return "WPA1", "none", findings
    if sec == "OWE":
        if pmf != "required":
            findings.append({"code": "owe_missing_pmf", "severity": "high", "message": "OWE requires PMF required"})
        return "OWE", pmf, findings
    if sec in ("WPA3-SAE", "WPA3-SAE (H&P)", "WPA3-SAE (H2E)"):
        if pmf != "required":
            findings.append({"code": "sae_missing_pmf", "severity": "high", "message": "WPA3-SAE requires PMF required"})
        return sec if sec != "WPA3-SAE" else "WPA3-SAE (H&P)", pmf, findings
    if sec in ("WPA2/WPA3", "WPA2/WPA3 Transition"):
        if pmf == "none":
            findings.append({"code": "transition_missing_mfpc", "severity": "high", "message": "WPA2/WPA3 Transition requires PMF capable"})
        return "WPA2/WPA3 Transition", pmf, findings
    if sec == "802.1X":
        if pmf == "none":
            findings.append({"code": "pmf_disabled", "severity": "low", "message": "PMF disabled on 802.1X BSS"})
        return "802.1X", pmf, findings
    if pmf == "required":
        return "WPA2-PMF", pmf, findings
    if pmf == "none":
        findings.append({"code": "pmf_disabled", "severity": "low", "message": "PMF disabled on WPA2-PSK BSS"})
    return "WPA2-PSK", pmf, findings


def has_bip_mme(frame, subtype, bss_info=None):
    """Return True if a group-addressed mgmt frame on a PMF-capable BSS carries a structurally valid trailing BIP MME (ID 76, len 16 or 24). Note: BIP MIC is not cryptographically verified without IGTK."""
    if not (frame[4] & 1) or len(frame) < 44:
        return False
    if bss_info is None or not bss_info.get("mfpc"):
        return False
    if subtype in (10, 12, 13):  # Disassoc/Deauth (2B reason) or Action (cat + action): walk IEs from offset 26.
        pos = 26
        last_eid = None
        last_elen = None
        while pos + 2 <= len(frame):
            eid, elen = frame[pos], frame[pos + 1]
            pos += 2
            if pos + elen > len(frame):
                return False
            pos += elen
            last_eid, last_elen = eid, elen
        return pos == len(frame) and last_eid == 76 and last_elen in (16, 24)
    return False


def _md_escape(val):
    return (
        str(val)
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


class ConformanceAuditor:
    def __init__(self, burst_threshold=5, window=10.0):
        self.burst_threshold = burst_threshold
        self.window = window
        self.bss = {}
        self.unprot_events = defaultdict(list)  # (bssid, kind) -> [ts]
        self._unprot_event_total = 0
        self.unprot_counts = defaultdict(lambda: {"deauth": 0, "disassoc": 0, "action": 0})
        self.stats = {
            "records": 0,
            "beacons": 0,
            "probe_responses": 0,
            "bad_fcs": 0,
            "truncated_radiotap": 0,
            "truncated_records": 0,
            "parse_errors": 0,
        }

    def _record_unprot(self, bssid, kind, ts):
        if bssid in self.unprot_counts or len(self.unprot_counts) < MAX_BSS:
            self.unprot_counts[bssid][kind] += 1
        if self._unprot_event_total >= MAX_UNPROT_EVENTS:
            return
        bucket = self.unprot_events.get((bssid, kind))
        if bucket is None:
            bucket = []
            self.unprot_events[(bssid, kind)] = bucket
        if len(bucket) < MAX_UNPROT_EVENTS_PER_BSS:
            bucket.append(ts)
            self._unprot_event_total += 1

    def feed_pcap_record(self, ts, data):
        self.stats["records"] += 1
        rt_len, fields = parse_radiotap(data)
        if rt_len is None:
            self.stats["truncated_radiotap"] += 1
            return
        flags = fields["flags"]
        if flags & FLAG_F_BADFCS:
            self.stats["bad_fcs"] += 1
            return
        frame = data[rt_len:]
        if flags & FLAG_F_FCS:
            if len(frame) < 4:
                return
            frame = frame[:-4]
        if len(frame) < 22:
            return
        ftype = (frame[0] >> 2) & 0x3
        subtype = (frame[0] >> 4) & 0xF
        if ftype != 0:
            return
        bssid = mac_str(frame[16:22])
        protected = bool(frame[1] & 0x40)

        if subtype in (8, 5):  # Beacon / Probe Response
            if subtype == 8:
                self.stats["beacons"] += 1
            else:
                self.stats["probe_responses"] += 1
            if len(frame) < 36:
                return
            cap_info = struct.unpack_from("<H", frame, 34)[0]
            privacy = bool(cap_info & CAP_PRIVACY)
            ssid = ""
            channel = freq_to_channel(fields["freq"])
            rsn = None
            has_wpa1 = False
            has_rsnxe = False
            sae_h2e = False
            owe_transition = False

            ies = frame[36:]
            i = 0
            while i + 2 <= len(ies):
                eid, elen = ies[i], ies[i + 1]
                i += 2
                if i + elen > len(ies):
                    break
                body = ies[i:i + elen]
                i += elen
                if eid == 0 and body and any(body):
                    ssid = body.decode("utf-8", errors="replace")
                elif eid == 3 and elen >= 1:
                    channel = body[0]
                elif eid == 48:
                    parsed = parse_rsn_ie(body)
                    if parsed is not None:
                        rsn = parsed
                elif eid == 221 and elen >= 4:
                    if body[:3] == OUI_MSFT_WPA and body[3] == 1:
                        has_wpa1 = True
                    elif body[:3] == b"\x50\x6f\x9a" and body[3] == 0x1c:
                        owe_transition = True
                elif eid == 244 and elen >= 1:
                    has_rsnxe = True
                    sae_h2e = bool(body[0] & RSNXE_SAE_H2E)

            tier, pmf_status, findings = classify_bss_from_ies(privacy, rsn, has_wpa1, has_rsnxe, sae_h2e)
            prev = self.bss.get(bssid)
            if prev is None and len(self.bss) >= MAX_BSS:
                return
            frames = (prev["frames"] + 1) if prev else 1
            mfpc = rsn["mfpc"] if rsn else False
            mfpr = rsn["mfpr"] if rsn else False
            group_mgmt_cipher = rsn["group_mgmt_cipher"] if rsn else None
            if prev is not None:
                downgrades = []
                if prev["mfpr"] and not mfpr:
                    mfpr = True
                    downgrades.append("MFPR")
                if prev["mfpc"] and not mfpc:
                    mfpc = True
                    downgrades.append("MFPC")
                if prev["rsnxe_present"] and not has_rsnxe:
                    has_rsnxe = True
                    downgrades.append("RSNXE")
                if prev["sae_h2e"] and not sae_h2e:
                    sae_h2e = True
                    downgrades.append("SAE-H2E")
                if downgrades:
                    tier = prev["tier"]
                    pmf_status = prev["pmf"]
                    group_mgmt_cipher = group_mgmt_cipher or prev["group_mgmt_cipher"]
                    seen_codes = {f["code"] for f in prev["findings"]}
                    merged_findings = list(prev["findings"])
                    for f in findings:
                        if f["code"] not in seen_codes:
                            merged_findings.append(f)
                            seen_codes.add(f["code"])
                    if "capability_downgrade" not in seen_codes:
                        merged_findings.append({
                            "code": "capability_downgrade",
                            "severity": "high",
                            "message": f"Later beacon/probe-resp stripped previously seen {', '.join(downgrades)}",
                        })
                    findings = merged_findings
            self.bss[bssid] = {
                "bssid": bssid,
                "ssid": ssid or (prev["ssid"] if prev else ""),
                "channel": channel if channel is not None else (prev["channel"] if prev else None),
                "source": "pcap",
                "tier": tier,
                "pmf": pmf_status,
                "mfpc": mfpc,
                "mfpr": mfpr,
                "rsnxe_present": has_rsnxe,
                "sae_h2e": sae_h2e,
                "owe_transition": owe_transition or (prev["owe_transition"] if prev else False),
                "pairwise_ciphers": rsn["pairwise_ciphers"] if rsn else (prev["pairwise_ciphers"] if prev else []),
                "group_cipher": rsn["group_cipher"] if rsn else (prev["group_cipher"] if prev else None),
                "group_mgmt_cipher": group_mgmt_cipher,
                "akms": rsn["akms"] if rsn else (prev["akms"] if prev else []),
                "has_wpa1": has_wpa1,
                "frames": frames,
                "findings": findings,
            }
        elif subtype == 12 and not protected:
            if not has_bip_mme(frame, subtype, self.bss.get(bssid)):
                self._record_unprot(bssid, "deauth", ts)
        elif subtype == 10 and not protected:
            if not has_bip_mme(frame, subtype, self.bss.get(bssid)):
                self._record_unprot(bssid, "disassoc", ts)
        elif subtype == 13 and not protected and len(frame) >= 26:
            cat = frame[24]
            if cat in ROBUST_ACTION_CATEGORIES and not has_bip_mme(frame, subtype, self.bss.get(bssid)):
                self._record_unprot(bssid, "action", ts)

    def feed_ndjson_line(self, raw_line):
        line = raw_line.strip()
        if not line:
            return
        self.stats["records"] += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            self.stats["parse_errors"] += 1
            return
        if not isinstance(obj, dict) or obj.get("type") != "beacon":
            return
        raw_bssid = obj.get("bssid")
        if not isinstance(raw_bssid, str) or not MAC_RE.match(raw_bssid):
            return
        bssid = raw_bssid.lower()
        self.stats["beacons"] += 1
        tier, pmf_status, findings = classify_bss_from_ndjson(obj)
        prev = self.bss.get(bssid)
        if prev is None and len(self.bss) >= MAX_BSS:
            return
        frames = (prev["frames"] + 1) if prev else 1
        raw_ssid = obj.get("ssid")
        self.bss[bssid] = {
            "bssid": bssid,
            "ssid": "" if raw_ssid is None else str(raw_ssid),
            "channel": obj.get("channel"),
            "source": "ndjson",
            "tier": tier,
            "pmf": pmf_status,
            "mfpc": pmf_status in ("capable", "required"),
            "mfpr": pmf_status == "required",
            "rsnxe_present": None,
            "sae_h2e": None,
            "owe_transition": None,
            "pairwise_ciphers": [],
            "group_cipher": None,
            "group_mgmt_cipher": None,
            "akms": [],
            "has_wpa1": tier == "WPA1",
            "frames": frames,
            "findings": findings,
        }

    def finalize(self):
        bursts = []
        for (bssid, kind), times in sorted(self.unprot_events.items()):
            times.sort()
            i = 0
            n = len(times)
            bss_info = self.bss.get(bssid)
            pmf = bss_info["pmf"] if bss_info else "unknown"
            if pmf == "required":
                sev = "info"
            elif pmf == "capable":
                sev = "medium"
            else:
                sev = "high"
            while i < n:
                j = i
                while j < n and times[j] - times[i] <= self.window + 1e-9:
                    j += 1
                if j - i >= self.burst_threshold:
                    bursts.append({
                        "bssid": bssid,
                        "ssid": bss_info["ssid"] if bss_info else "",
                        "kind": kind,
                        "count": j - i,
                        "window_span": round(times[j - 1] - times[i], 6),
                        "protected": False,
                        "bss_pmf": pmf,
                        "severity": sev,
                        "note": (
                            "PMF-required BSS (compliant STAs should drop unprotected frames)"
                            if pmf == "required"
                            else "Non-PMF or optional-PMF BSS exposed to forged mgmt frames"
                        ),
                    })
                    i = j
                else:
                    i += 1

        tier_counts = defaultdict(int)
        for b in self.bss.values():
            tier_counts[b["tier"]] += 1

        unprot_summary = {
            bssid: dict(counts)
            for bssid, counts in sorted(self.unprot_counts.items())
        }
        return {
            "stats": dict(self.stats),
            "bss_count": len(self.bss),
            "tier_counts": dict(sorted(tier_counts.items())),
            "bss": [self.bss[k] for k in sorted(self.bss)],
            "unprotected_mgmt_counts": unprot_summary,
            "unprotected_mgmt_bursts": bursts,
        }


def analyze_pcap_stream(stream, auditor):
    gh = stream.read(24)
    if len(gh) < 24:
        raise AuditError("truncated PCAP global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise AuditError(f"unrecognized PCAP magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _, _, _, _, _, linktype = struct.unpack(endian + "HHIIII", gh[4:24])
    if linktype != 127:
        raise AuditError(f"unsupported PCAP linktype {linktype} (expected 127 DLT_IEEE802_11_RADIO)")
    scale = 1e-9 if is_ns else 1e-6
    while True:
        hdr = stream.read(16)
        if not hdr:
            break
        if len(hdr) < 16:
            auditor.stats["truncated_records"] += 1
            break
        ts_sec, ts_frac, incl_len, _orig = struct.unpack(endian + "IIII", hdr)
        if incl_len > MAX_INCL_LEN:
            auditor.stats["truncated_records"] += 1
            break
        body = stream.read(incl_len)
        if len(body) < incl_len:
            auditor.stats["truncated_records"] += 1
            break
        auditor.feed_pcap_record(round(ts_sec + ts_frac * scale, 6), body)


def render_markdown(report):
    lines = [
        "# 802.11 Conformance & Security Posture Audit",
        "",
        f"- BSS count: **{report['bss_count']}**",
        f"- Records processed: **{report['stats']['records']}** (beacons={report['stats']['beacons']}, bad_fcs={report['stats']['bad_fcs']})",
        f"- Unprotected mgmt bursts: **{len(report['unprotected_mgmt_bursts'])}**",
        "",
        "## Security Tiers",
        "",
        "| Tier | Count |",
        "|---|---|",
    ]
    for tier, cnt in report["tier_counts"].items():
        lines.append(f"| {_md_escape(tier)} | {cnt} |")
    if not report["tier_counts"]:
        lines.append("| (none) | 0 |")
    lines += [
        "",
        "## Observed BSSs",
        "",
        "| BSSID | SSID | CH | Tier | PMF | H2E | Findings |",
        "|---|---|---|---|---|---|---|",
    ]
    for b in report["bss"]:
        h2e = "n/a" if b["sae_h2e"] is None else ("yes" if b["sae_h2e"] else "no")
        fstr = _md_escape("; ".join(f["code"] for f in b["findings"]) or "none")
        ssid = _md_escape(b["ssid"] or "(hidden)")
        bssid = _md_escape(b["bssid"])
        tier = _md_escape(b["tier"])
        pmf = _md_escape(b["pmf"])
        lines.append(f"| `{bssid}` | {ssid} | {b['channel'] or '-'} | {tier} | {pmf} | {h2e} | {fstr} |")
    lines += ["", "## Unprotected Management Bursts", ""]
    if not report["unprotected_mgmt_bursts"]:
        lines.append("None detected.")
    else:
        for bu in report["unprotected_mgmt_bursts"]:
            lines.append(
                f"- **{_md_escape(bu['severity'].upper())}** `{_md_escape(bu['bssid'])}` "
                f"({_md_escape(bu['kind'])} x{bu['count']} "
                f"in {bu['window_span']}s, BSS PMF={_md_escape(bu['bss_pmf'])}): {_md_escape(bu['note'])}"
            )
    return "\n".join(lines) + "\n"


def render_text(report):
    lines = [
        f"BSS count: {report['bss_count']}  records: {report['stats']['records']}  "
        f"bursts: {len(report['unprotected_mgmt_bursts'])}",
        "Tiers: " + (", ".join(f"{k}={v}" for k, v in report["tier_counts"].items()) or "none"),
    ]
    for b in report["bss"]:
        h2e = "n/a" if b["sae_h2e"] is None else ("yes" if b["sae_h2e"] else "no")
        fstr = ", ".join(f["code"] for f in b["findings"]) or "ok"
        lines.append(
            f"  {b['bssid']} ch={b['channel'] or '-'} ssid={b['ssid']!r} "
            f"tier={b['tier']} pmf={b['pmf']} h2e={h2e} findings=[{fstr}]"
        )
    for bu in report["unprotected_mgmt_bursts"]:
        lines.append(
            f"  BURST [{bu['severity']}] {bu['bssid']} kind={bu['kind']} count={bu['count']} "
            f"span={bu['window_span']}s pmf={bu['bss_pmf']}"
        )
    return "\n".join(lines) + "\n"


def detect_format(fh):
    head = fh.peek(4)[:4]
    if head in PCAP_MAGICS:
        return "pcap"
    return "ndjson"


def build_parser():
    p = argparse.ArgumentParser(
        description="Passive RSN/802.11 security posture & conformance auditor."
    )
    p.add_argument("input", help="classic DLT 127 PCAP or t2u --json scan NDJSON")
    p.add_argument("--input-format", choices=("auto", "pcap", "ndjson"), default="auto")
    p.add_argument("--burst-threshold", type=int, default=5, help="unprotected mgmt burst threshold (>=1)")
    p.add_argument("--window", type=float, default=10.0, help="burst sliding window seconds (>0)")
    p.add_argument("--json", metavar="PATH", help="write JSON report to PATH")
    p.add_argument("--markdown", metavar="PATH", help="write Markdown report to PATH")
    p.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="stdout format")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.burst_threshold < 1 or not math.isfinite(args.window) or args.window <= 0:
        print("t2u-conformance-audit: error: invalid threshold or window", file=sys.stderr)
        return 2
    auditor = ConformanceAuditor(burst_threshold=args.burst_threshold, window=args.window)
    try:
        import io
        with open_regular_input(args.input, binary=True) as fh:
            fmt = detect_format(fh) if args.input_format == "auto" else args.input_format
            if fmt == "pcap":
                analyze_pcap_stream(fh, auditor)
            else:
                text_fh = io.TextIOWrapper(fh, encoding="utf-8", errors="replace")
                try:
                    for line in text_fh:
                        auditor.feed_ndjson_line(line)
                finally:
                    text_fh.detach()
        report = auditor.finalize()

        if args.json:
            with open_regular_output(args.json, 0o644) as out:
                json.dump(report, out, indent=2)
                out.write("\n")
        if args.markdown:
            with open_regular_output(args.markdown, 0o644) as out:
                out.write(render_markdown(report))

        if args.format == "json":
            print(json.dumps(report, indent=2))
        elif args.format == "markdown":
            sys.stdout.write(render_markdown(report))
        elif not args.json and not args.markdown:
            sys.stdout.write(render_text(report))
        return 0
    except AuditError as exc:
        print(f"t2u-conformance-audit: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"t2u-conformance-audit: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
