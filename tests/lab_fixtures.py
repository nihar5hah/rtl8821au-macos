"""Shared frame builders and independent WPA/WSC crypto helpers for lab tests.

Stdlib only. The crypto here is written from the IEEE 802.11i / WSC formulas
and is intentionally independent from the scripts under test.
"""

import hashlib
import hmac
import struct

AP_DEFAULT = bytes.fromhex("02aabbccdde1")
STA_DEFAULT = bytes.fromhex("02aabbccdde2")
LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

K_KEY_TYPE = 0x0008
K_INSTALL = 0x0040
K_ACK = 0x0080
K_MIC = 0x0100
K_SECURE = 0x0200
K_REQUEST = 0x0800
K_ENC_KEY_DATA = 0x1000


def wpa_pmk(passphrase, essid):
    return hashlib.pbkdf2_hmac("sha1", passphrase, essid, 4096, 32)


def _prf_sha1(key, label, data, length):
    out = b""
    i = 0
    while len(out) < length:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:length]


def wpa_ptk(pmk, ap, sta, anonce, snonce, bits=384):
    a_lo, a_hi = sorted((ap, sta))
    n_lo, n_hi = sorted((anonce, snonce))
    return _prf_sha1(pmk, b"Pairwise key expansion", a_lo + a_hi + n_lo + n_hi, bits // 8)


def wpa_mic(kck, eapol, kdv=2):
    buf = bytearray(eapol)
    buf[81:97] = b"\x00" * 16
    if kdv == 1:
        return hmac.new(kck[:16], bytes(buf), hashlib.md5).digest()
    return hmac.new(kck[:16], bytes(buf), hashlib.sha1).digest()[:16]


def eapol_key(key_info, replay=1, nonce=b"\x00" * 32, key_data=b"", kdv=2,
              descriptor_type=2, key_length=16, key_version=2):
    key_info = (key_info & ~0x7) | kdv
    body = (bytes([descriptor_type])
            + struct.pack(">HHQ", key_info, key_length, replay)
            + nonce + b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8
            + b"\x00" * 16
            + struct.pack(">H", len(key_data)) + key_data)
    assert len(body) == 95 + len(key_data)
    return bytes([key_version, 3]) + struct.pack(">H", len(body)) + body


def with_mic(eapol, kck, kdv=2):
    out = bytearray(eapol)
    out[81:97] = wpa_mic(kck, eapol, kdv)
    return bytes(out)


def pmkid_kde(pmkid):
    return b"\xdd\x14\x00\x0f\xac\x04" + pmkid


def eapol_logoff():
    return b"\x02\x02\x00\x00"


def eapol_start():
    return b"\x02\x01\x00\x00"


def data_frame(ap, sta, direction, payload, qos=False, seq=0, protected=False):
    """802.11 Data frame carrying LLC/SNAP + payload. direction: 'sta' or 'ap'."""
    fc1 = 0x01 if direction == "sta" else 0x02
    if protected:
        fc1 |= 0x40
    fc0 = 0x88 if qos else 0x08
    if direction == "sta":
        addr1, addr2, addr3 = ap, sta, ap
    else:
        addr1, addr2, addr3 = sta, ap, ap
    hdr = bytes([fc0, fc1]) + b"\x00\x00" + addr1 + addr2 + addr3 + struct.pack("<H", seq << 4)
    if qos:
        hdr += b"\x00\x00"
    return hdr + LLC_EAPOL + payload


def mgmt_frame(subtype, da, sa, bssid, body, flags=0):
    return bytes([(subtype << 4) | flags, 0]) + b"\x00\x00" + da + sa + bssid + b"\x00\x00" + body


def beacon_frame(ap, ssid, channel=6, extra_ies=b""):
    body = b"\x00" * 8 + struct.pack("<HH", 100, 0x0411) + bytes([0, len(ssid)]) + ssid
    body += bytes([1, 1, channel]) + extra_ies
    return mgmt_frame(8, b"\xff" * 6, ap, ap, body)


def assoc_req_frame(ap, sta, ssid, extra_ies=b""):
    body = struct.pack("<HH", 0x0411, 10) + bytes([0, len(ssid)]) + ssid + extra_ies
    return mgmt_frame(0, ap, sta, ap, body)


def radiotap(freq=2437, flags=0, rssi=-40, tsft=None):
    present = (1 << 1) | (1 << 3) | (1 << 5)
    rt = bytearray(b"\x00\x00\x00\x00" + struct.pack("<I", present))
    rt.append(flags)
    rt.append(0)
    ch_flags = 0x80 if freq < 3000 else 0x100
    rt += struct.pack("<HH", freq, ch_flags)
    rt += struct.pack("<b", rssi)
    rt.append(0)
    if len(rt) % 2:
        rt.append(0)
    struct.pack_into("<H", rt, 2, len(rt))
    return bytes(rt)


def pcap_bytes(records, linktype=127, endian="<", nano=False):
    """records: list of (ts_float, frame_bytes)."""
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype))
    for ts, frame in records:
        sec = int(ts)
        frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
        if frac >= (1000000000 if nano else 1000000):
            sec += 1
            frac = 0
        out += struct.pack(endian + "IIII", sec, frac, len(frame), len(frame)) + frame
    return bytes(out)


def build_4way(passphrase=b"correct horse battery staple", essid=b"LabNet",
               ap=AP_DEFAULT, sta=STA_DEFAULT, replay=7, kdv=2, descriptor_type=2,
               anonce=None, snonce=None, pmkid=None, m4_nonce=b"\x00" * 32,
               m1_key_data=None, m2_key_data=b"", m3_key_data=b"\x11" * 24,
               key_info_override=None, m4_mic_zero=False):
    """Return dict with pmk/kck and M1..M4 EAPOL frames (with valid MICs)."""
    anonce = anonce or bytes(range(32))
    snonce = snonce or bytes(range(32, 64))
    pmk = wpa_pmk(passphrase, essid)
    ptk = wpa_ptk(pmk, ap, sta, anonce, snonce, 512 if kdv == 1 else 384)
    kck = ptk[:16]
    if m1_key_data is None:
        m1_key_data = pmkid_kde(pmkid) if pmkid else b""
    m1 = eapol_key(K_ACK | K_KEY_TYPE, replay, anonce, m1_key_data, kdv, descriptor_type)
    m2 = with_mic(eapol_key(K_MIC | K_KEY_TYPE, replay, snonce, m2_key_data, kdv,
                            descriptor_type), kck, kdv)
    m3_info = K_ACK | K_MIC | K_INSTALL | K_SECURE | K_ENC_KEY_DATA | K_KEY_TYPE
    if key_info_override:
        m3_info = key_info_override(m3_info)
    m3 = with_mic(eapol_key(m3_info, replay, anonce, m3_key_data, kdv,
                            descriptor_type), kck, kdv)
    m4 = eapol_key(K_MIC | K_SECURE | K_KEY_TYPE, replay, m4_nonce, b"", kdv, descriptor_type)
    m4 = with_mic(m4, kck, kdv)
    if m4_mic_zero:
        m4 = m4[:81] + b"\x00" * 16 + m4[97:]
    return {"pmk": pmk, "ptk": ptk, "kck": kck, "m1": m1, "m2": m2, "m3": m3, "m4": m4,
            "anonce": anonce, "snonce": snonce}


def handshake_records(hs, ap=AP_DEFAULT, sta=STA_DEFAULT, with_beacon=True, ssid=b"LabNet",
                      base_ts=1000.0, m1_kw=None, m2_kw=None, m3_kw=None, m4_kw=None,
                      include_m4=True, frame_fn=None):
    """Wrap M1..M4 in 802.11 Data frames inside Radiotap; optional beacon first."""
    recs = []
    ts = base_ts
    if with_beacon:
        recs.append((ts, radiotap() + beacon_frame(ap, ssid)))
        ts += 0.01
    order = [("ap", hs["m1"], m1_kw), ("sta", hs["m2"], m2_kw), ("ap", hs["m3"], m3_kw)]
    if include_m4:
        order.append(("sta", hs["m4"], m4_kw))
    for direction, eapol, kw in order:
        kw = kw or {}
        mpdu = frame_fn(eapol, direction) if frame_fn else data_frame(ap, sta, direction, eapol, **kw)
        recs.append((ts, radiotap() + mpdu))
        ts += 0.01
    return recs
