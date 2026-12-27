#!/usr/bin/env python3
"""WPS (Wi-Fi Simple Configuration) toolkit: parse, build, PIN check, Pixie Dust check.

Stdlib-only, offline. Implements the WSC information element (vendor IE
00:50:f2:04 + TLVs), EAP-WSC over EAPOL (EAP Expanded, vendor 0x00372A,
vendor type 1), and the registration protocol messages M1..M8.

Subcommands:
  parse FILE | --hex HEX     decode WSC messages and attributes from a PCAP
                             (DLT 127 Radiotap / DLT 105 raw 802.11), EAPOL-EAP
                             frames inside 802.11 Data frames, WSC vendor IEs
                             in management frames, or raw hex input.
  build M1..M8               emit a syntactically valid WSC message as hex,
                             raw 802.11 Data MPDU (for `t2u inject`), WSC IE,
                             or association request. Odd messages (M1/M3/M5/M7)
                             are Enrollee -> Registrar (STA -> AP); even
                             messages (M2/M4/M6/M8) are Registrar -> Enrollee.
  pin-check PIN              validate an 8-digit WPS PIN checksum.
  pixie FILE | --hex HEX     offline Pixie Dust weakness check: degraded DH
                             public keys, static DH key reuse and nonce reuse
                             across sessions; when the DH shared secret is
                             forced by a degenerate peer key (0, 1, p-1) the
                             WSC key hierarchy is derived and a supplied PIN
                             is checked against visible E-Hash/R-Hash values.
                             No offline DH private-key search is attempted.

WSC message type values follow the WSC specification and hostap wps_defs.h:
M1=0x04, M2=0x05, M2D=0x06, M3=0x07, M4=0x08, M5=0x09, M6=0x0a, M7=0x0b,
M8=0x0c, ACK=0x0d, NACK=0x0e, Done=0x0f. EAP-WSC opcodes (the EAP Expanded
op-code byte) are separate: Start=0x01, ACK=0x02, NACK=0x03, MSG=0x04,
Done=0x05, FRAG_ACK=0x06.

The PIN checksum matches hostap wps_pin_checksum(): for the seven leading
digits d0..d6 (d0 = most significant), checksum = (10 - ((3*(d0+d2+d4+d6) +
(d1+d3+d5)) mod 10)) mod 10. WPS PIN "12345670" is valid.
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
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
DLT_IEEE802_11_RADIO = 127
DLT_IEEE802_11 = 105
RADIOTAP_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1),
    7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1),
    14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3),
    20: (4, 8), 21: (2, 12), 22: (8, 12),
}
FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40

LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
WSC_VENDOR_IE_PREFIX = b"\x00\x50\xf2\x04"
EAP_VENDOR_WFA = 0x00372A
EAP_VENDOR_TYPE_WSC = 1
EAP_TYPE_EXPANDED = 254
WSC_FLAGS_MF = 0x01
WSC_FLAGS_LF = 0x02

# WSC message type (attribute 0x1022), hostap wps_defs.h enum wps_msg_type.
WSC_BEACON = 0x01
WSC_PROBE_REQUEST = 0x02
WSC_PROBE_RESPONSE = 0x03
WSC_M1 = 0x04
WSC_M2 = 0x05
WSC_M2D = 0x06
WSC_M3 = 0x07
WSC_M4 = 0x08
WSC_M5 = 0x09
WSC_M6 = 0x0A
WSC_M7 = 0x0B
WSC_M8 = 0x0C
WSC_ACK_TYPE = 0x0D
WSC_NACK_TYPE = 0x0E
WSC_DONE_TYPE = 0x0F

WSC_MSG_NAMES = {
    0x01: "Beacon", 0x02: "ProbeRequest", 0x03: "ProbeResponse",
    0x04: "M1", 0x05: "M2", 0x06: "M2D", 0x07: "M3", 0x08: "M4",
    0x09: "M5", 0x0A: "M6", 0x0B: "M7", 0x0C: "M8",
    0x0D: "WSC_ACK", 0x0E: "WSC_NACK", 0x0F: "WSC_Done",
}
WSC_MSG_FOR_NAME = {v.upper(): k for k, v in WSC_MSG_NAMES.items()}

# EAP-WSC opcodes, hostap wps.h enum wsc_op_code.
OP_START, OP_ACK, OP_NACK, OP_MSG, OP_DONE, OP_FRAG_ACK = 1, 2, 3, 4, 5, 6
WSC_OPCODES = {OP_START: "WSC_Start", OP_ACK: "WSC_ACK", OP_NACK: "WSC_NACK",
               OP_MSG: "WSC_MSG", OP_DONE: "WSC_Done", OP_FRAG_ACK: "WSC_FRAG_ACK"}
WSC_OPCODE_FOR_NAME = {v.upper().replace("WSC_", ""): k for k, v in WSC_OPCODES.items()}
WSC_OPCODE_FOR_NAME["START"] = OP_START
WSC_OPCODE_FOR_NAME["MSG"] = OP_MSG
WSC_OPCODE_FOR_NAME["DONE"] = OP_DONE
WSC_OPCODE_FOR_NAME["FRAG-ACK"] = OP_FRAG_ACK

EAP_CODES = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}

# WSC attribute types, hostap wps_defs.h enum wps_attribute.
ATTR_AP_CHANNEL = 0x1001
ATTR_ASSOC_STATE = 0x1002
ATTR_AUTH_TYPE = 0x1003
ATTR_AUTH_TYPE_FLAGS = 0x1004
ATTR_AUTHENTICATOR = 0x1005
ATTR_CONFIG_METHODS = 0x1008
ATTR_CONFIG_ERROR = 0x1009
ATTR_CONFIRM_URL4 = 0x100A
ATTR_CONFIRM_URL6 = 0x100B
ATTR_CONN_TYPE = 0x100C
ATTR_CONN_TYPE_FLAGS = 0x100D
ATTR_CRED = 0x100E
ATTR_ENCR_TYPE = 0x100F
ATTR_ENCR_TYPE_FLAGS = 0x1010
ATTR_DEV_NAME = 0x1011
ATTR_DEV_PASSWORD_ID = 0x1012
ATTR_E_HASH1 = 0x1014
ATTR_E_HASH2 = 0x1015
ATTR_E_SNONCE1 = 0x1016
ATTR_E_SNONCE2 = 0x1017
ATTR_ENCR_SETTINGS = 0x1018
ATTR_ENROLLEE_NONCE = 0x101A
ATTR_FEATURE_ID = 0x101B
ATTR_IDENTITY = 0x101C
ATTR_IDENTITY_PROOF = 0x101D
ATTR_KEY_WRAP_AUTH = 0x101E
ATTR_KEY_ID = 0x101F
ATTR_MAC_ADDR = 0x1020
ATTR_MANUFACTURER = 0x1021
ATTR_MSG_TYPE = 0x1022
ATTR_MODEL_NAME = 0x1023
ATTR_MODEL_NUMBER = 0x1024
ATTR_NETWORK_INDEX = 0x1026
ATTR_NETWORK_KEY = 0x1027
ATTR_NETWORK_KEY_INDEX = 0x1028
ATTR_NEW_DEVICE_NAME = 0x1029
ATTR_NEW_PASSWORD = 0x102A
ATTR_OOB_DEVICE_PASSWORD = 0x102C
ATTR_OS_VERSION = 0x102D
ATTR_POWER_LEVEL = 0x102F
ATTR_PSK_CURRENT = 0x1030
ATTR_PSK_MAX = 0x1031
ATTR_PUBLIC_KEY = 0x1032
ATTR_RADIO_ENABLE = 0x1033
ATTR_REBOOT = 0x1034
ATTR_REGISTRAR_CURRENT = 0x1035
ATTR_REGISTRAR_ESTABLISHED = 0x1036
ATTR_REGISTRAR_LIST = 0x1037
ATTR_REGISTRAR_MAX = 0x1038
ATTR_REGISTRAR_NONCE = 0x1039
ATTR_REQUEST_TYPE = 0x103A
ATTR_RESPONSE_TYPE = 0x103B
ATTR_RF_BANDS = 0x103C
ATTR_R_HASH1 = 0x103D
ATTR_R_HASH2 = 0x103E
ATTR_R_SNONCE1 = 0x103F
ATTR_R_SNONCE2 = 0x1040
ATTR_SELECTED_REGISTRAR = 0x1041
ATTR_SERIAL_NUMBER = 0x1042
ATTR_WPS_STATE = 0x1044
ATTR_SSID = 0x1045
ATTR_TOTAL_NETWORKS = 0x1046
ATTR_UUID_E = 0x1047
ATTR_UUID_R = 0x1048
ATTR_VENDOR_EXT = 0x1049
ATTR_VERSION = 0x104A
ATTR_X509_CERT_REQ = 0x104B
ATTR_X509_CERT = 0x104C
ATTR_EAP_IDENTITY = 0x104D
ATTR_MSG_COUNTER = 0x104E
ATTR_PUBKEY_HASH = 0x104F
ATTR_REKEY_KEY = 0x1050
ATTR_KEY_LIFETIME = 0x1051
ATTR_PERMITTED_CFG_METHODS = 0x1052
ATTR_SELECTED_REGISTRAR_CONFIG_METHODS = 0x1053
ATTR_PRIMARY_DEV_TYPE = 0x1054
ATTR_SECONDARY_DEV_TYPE_LIST = 0x1055
ATTR_PORTABLE_DEV = 0x1056
ATTR_AP_SETUP_LOCKED = 0x1057
ATTR_APPLICATION_EXT = 0x1058
ATTR_EAP_TYPE = 0x1059
ATTR_IV = 0x1060
ATTR_KEY_PROVIDED_AUTO = 0x1061
ATTR_802_1X_ENABLED = 0x1062
ATTR_APPSESSIONKEY = 0x1063
ATTR_WEPTRANSMITKEY = 0x1064
ATTR_REQUESTED_DEV_TYPE = 0x106A
ATTR_EXTENSIBILITY_TEST = 0x10FA

# type: (name, kind, expected_length_or_None)
ATTR_DEFS = {
    0x1001: ("AP_CHANNEL", "u8", 1), 0x1002: ("ASSOC_STATE", "u16", 2),
    0x1003: ("AUTH_TYPE", "auth_type", 2), 0x1004: ("AUTH_TYPE_FLAGS", "auth_flags", 2),
    0x1005: ("AUTHENTICATOR", "bytes", 8), 0x1008: ("CONFIG_METHODS", "config_methods", 2),
    0x1009: ("CONFIG_ERROR", "u16", 2), 0x100A: ("CONFIRM_URL4", "string", None),
    0x100B: ("CONFIRM_URL6", "string", None), 0x100C: ("CONN_TYPE", "u8", 1),
    0x100D: ("CONN_TYPE_FLAGS", "u8", 1), 0x100E: ("CRED", "bytes", None),
    0x100F: ("ENCR_TYPE", "encr_type", 2), 0x1010: ("ENCR_TYPE_FLAGS", "encr_flags", 2),
    0x1011: ("DEV_NAME", "string", None), 0x1012: ("DEV_PASSWORD_ID", "dev_pw_id", 2),
    0x1014: ("E_HASH1", "bytes", 32), 0x1015: ("E_HASH2", "bytes", 32),
    0x1016: ("E_SNONCE1", "bytes", 16), 0x1017: ("E_SNONCE2", "bytes", 16),
    0x1018: ("ENCR_SETTINGS", "bytes", None), 0x101A: ("ENROLLEE_NONCE", "bytes", 16),
    0x101B: ("FEATURE_ID", "bytes", None), 0x101C: ("IDENTITY", "string", None),
    0x101D: ("IDENTITY_PROOF", "bytes", None), 0x101E: ("KEY_WRAP_AUTH", "bytes", 8),
    0x101F: ("KEY_ID", "bytes", None), 0x1020: ("MAC_ADDR", "mac", 6),
    0x1021: ("MANUFACTURER", "string", None), 0x1022: ("MSG_TYPE", "msg_type", 1),
    0x1023: ("MODEL_NAME", "string", None), 0x1024: ("MODEL_NUMBER", "string", None),
    0x1026: ("NETWORK_INDEX", "u8", 1), 0x1027: ("NETWORK_KEY", "bytes", None),
    0x1028: ("NETWORK_KEY_INDEX", "u8", 1), 0x1029: ("NEW_DEVICE_NAME", "string", None),
    0x102A: ("NEW_PASSWORD", "bytes", None), 0x102C: ("OOB_DEVICE_PASSWORD", "bytes", None),
    0x102D: ("OS_VERSION", "u32", 4), 0x102F: ("POWER_LEVEL", "u8", 1),
    0x1030: ("PSK_CURRENT", "u8", 1), 0x1031: ("PSK_MAX", "u8", 1),
    0x1032: ("PUBLIC_KEY", "public_key", None), 0x1033: ("RADIO_ENABLE", "u8", 1),
    0x1034: ("REBOOT", "u8", 1), 0x1035: ("REGISTRAR_CURRENT", "u8", 1),
    0x1036: ("REGISTRAR_ESTABLISHED", "u8", 1), 0x1037: ("REGISTRAR_LIST", "bytes", None),
    0x1038: ("REGISTRAR_MAX", "u8", 1), 0x1039: ("REGISTRAR_NONCE", "bytes", 16),
    0x103A: ("REQUEST_TYPE", "u8", 1), 0x103B: ("RESPONSE_TYPE", "u8", 1),
    0x103C: ("RF_BANDS", "rf_bands", 1), 0x103D: ("R_HASH1", "bytes", 32),
    0x103E: ("R_HASH2", "bytes", 32), 0x103F: ("R_SNONCE1", "bytes", 16),
    0x1040: ("R_SNONCE2", "bytes", 16), 0x1041: ("SELECTED_REGISTRAR", "bool", 1),
    0x1042: ("SERIAL_NUMBER", "string", None), 0x1044: ("WPS_STATE", "wps_state", 1),
    0x1045: ("SSID", "ssid", None), 0x1046: ("TOTAL_NETWORKS", "u8", 1),
    0x1047: ("UUID_E", "bytes", 16), 0x1048: ("UUID_R", "bytes", 16),
    0x1049: ("VENDOR_EXT", "bytes", None), 0x104A: ("VERSION", "version", 1),
    0x104B: ("X509_CERT_REQ", "bytes", None), 0x104C: ("X509_CERT", "bytes", None),
    0x104D: ("EAP_IDENTITY", "string", None), 0x104E: ("MSG_COUNTER", "bytes", 8),
    0x104F: ("PUBKEY_HASH", "bytes", None), 0x1050: ("REKEY_KEY", "bytes", None),
    0x1051: ("KEY_LIFETIME", "u32", 4), 0x1052: ("PERMITTED_CFG_METHODS", "config_methods", 2),
    0x1053: ("SELECTED_REGISTRAR_CONFIG_METHODS", "config_methods", 2),
    0x1054: ("PRIMARY_DEV_TYPE", "bytes", 8), 0x1055: ("SECONDARY_DEV_TYPE_LIST", "bytes", None),
    0x1056: ("PORTABLE_DEV", "bool", 1), 0x1057: ("AP_SETUP_LOCKED", "bool", 1),
    0x1058: ("APPLICATION_EXT", "bytes", None), 0x1059: ("EAP_TYPE", "bytes", None),
    0x1060: ("IV", "bytes", 16), 0x1061: ("KEY_PROVIDED_AUTO", "bool", 1),
    0x1062: ("802_1X_ENABLED", "bool", 1), 0x1063: ("APPSESSIONKEY", "bytes", None),
    0x1064: ("WEPTRANSMITKEY", "u8", 1), 0x106A: ("REQUESTED_DEV_TYPE", "bytes", None),
    0x10FA: ("EXTENSIBILITY_TEST", "bytes", None),
}
ATTR_NAMES = {k: v[0] for k, v in ATTR_DEFS.items()}

CONFIG_METHODS = [
    (0x0001, "USBA"), (0x0002, "Ethernet"), (0x0004, "Label"), (0x0008, "Display"),
    (0x0010, "ExtNFC"), (0x0020, "IntNFC"), (0x0040, "NFCInterface"),
    (0x0080, "PushButton"), (0x0100, "Keypad"), (0x1000, "P2PS"),
]
CONFIG_METHOD_COMPOSITES = {0x0280: "VirtualPushButton", 0x0480: "PhysicalPushButton",
                            0x2008: "VirtualDisplay", 0x4008: "PhysicalDisplay"}
AUTH_TYPES = [(0x0001, "Open"), (0x0002, "WPAPSK"), (0x0004, "Shared"),
              (0x0008, "WPA"), (0x0010, "WPA2"), (0x0020, "WPA2PSK")]
ENCR_TYPES = [(0x0001, "None"), (0x0002, "WEP"), (0x0004, "TKIP"), (0x0008, "AES")]
DEV_PW_IDS = {0x0000: "Default", 0x0001: "UserSpecified", 0x0002: "MachineSpecified",
              0x0003: "Rekey", 0x0004: "PushButton", 0x0005: "RegistrarSpecified",
              0x0007: "NfcConnectionHandover", 0x0008: "P2PS"}
WPS_STATES = {0x01: "NotConfigured", 0x02: "Configured"}
RF_BANDS = [(0x01, "2.4GHz"), (0x02, "5GHz"), (0x04, "60GHz")]
VERSIONS = {0x10: "1.0", 0x20: "2.0"}

MANAGEMENT_IE_OFFSETS = {8: 36, 5: 36, 4: 24, 0: 28, 1: 30, 2: 34, 3: 30}
MANAGEMENT_NAMES = {8: "Beacon", 5: "ProbeResponse", 4: "ProbeRequest", 0: "AssocRequest",
                    1: "AssocResponse", 2: "ReassocRequest", 3: "ReassocResponse"}

# WSC Diffie-Hellman group 5 (1536-bit MODP, RFC 3526), hostap dh_groups.c.
DH_P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0"
    "598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff", 16)
DH_G = 2
DH_LEN = 192


class WscError(Exception):
    pass


# -- small helpers -----------------------------------------------------------

def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_mac(text):
    parts = text.replace("-", ":").split(":")
    if len(parts) != 6 or any(len(p) not in (1, 2) for p in parts):
        raise WscError(f"invalid MAC address: {text}")
    try:
        return bytes(int(p, 16) for p in parts)
    except ValueError:
        raise WscError(f"invalid MAC address: {text}")


def parse_hex(text, what="value"):
    try:
        return bytes.fromhex(text.strip())
    except (ValueError, AttributeError):
        raise WscError(f"invalid hex for {what}")


def parse_int(text, what="number", lo=None, hi=None, base=0):
    try:
        val = int(text, base)
    except (ValueError, TypeError):
        raise WscError(f"invalid {what}: {text}")
    if (lo is not None and val < lo) or (hi is not None and val > hi):
        raise WscError(f"{what} out of range: {text}")
    return val


def open_regular_input(path):
    if not path:
        raise WscError("invalid input file path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WscError(f"refusing symlink input path: {path}")
        if exc.errno == errno.ENXIO:
            raise WscError(f"refusing non-regular input path (FIFO/device): {path}")
        raise WscError(f"cannot read input {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WscError(f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def open_regular_output(path, mode=0o600, binary=False):
    if not path or path == "-":
        raise WscError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WscError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise WscError(f"refusing non-regular output path (FIFO/device): {path}")
        raise WscError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WscError(f"refusing non-regular output path: {path}")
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


# -- TLV / IE encoding -------------------------------------------------------

def parse_tlvs(data):
    """Strictly parse WSC TLVs (big-endian type, big-endian length, value)."""
    if not isinstance(data, (bytes, bytearray)):
        raise WscError("TLV input must be bytes")
    attrs = []
    pos, n = 0, len(data)
    while pos < n:
        if n - pos < 4:
            raise WscError(f"truncated WSC attribute header at offset {pos} "
                           f"({n - pos} byte(s) left)")
        typ, length = struct.unpack_from(">HH", data, pos)
        pos += 4
        if length > n - pos:
            raise WscError(f"WSC attribute 0x{typ:04x} length {length} exceeds "
                           f"remaining {n - pos} byte(s)")
        attrs.append((typ, bytes(data[pos:pos + length])))
        pos += length
    return attrs


def build_tlv(typ, value):
    if not isinstance(typ, int) or not (0 <= typ <= 0xFFFF):
        raise WscError(f"invalid WSC attribute type: {typ!r}")
    if not isinstance(value, (bytes, bytearray)):
        raise WscError("WSC attribute value must be bytes")
    if len(value) > 0xFFFF:
        raise WscError("WSC attribute value too long")
    return struct.pack(">HH", typ, len(value)) + bytes(value)


def build_tlvs(attrs):
    return b"".join(build_tlv(t, v) for t, v in attrs)


def build_vendor_ie(wsc_payload):
    if len(wsc_payload) + 4 > 255:
        raise WscError("WSC payload too long for a vendor IE (max 251 bytes)")
    return b"\xdd" + bytes([len(wsc_payload) + 4]) + WSC_VENDOR_IE_PREFIX + wsc_payload


def iter_ies(tags):
    """Yield (tag, value); stops at the first truncated element."""
    i, n = 0, len(tags)
    while i + 2 <= n:
        tag, length = tags[i], tags[i + 1]
        i += 2
        if i + length > n:
            return
        yield tag, tags[i:i + length]
        i += length


# -- attribute decoding --------------------------------------------------------

def _flag_names(value, table):
    names = [name for bit, name in table if bit and (value & bit) == bit]
    return ", ".join(names) if names else f"0x{value:04x}"


def decode_attr(typ, value):
    name, kind, expected = ATTR_DEFS.get(typ, (f"ATTR_0x{typ:04x}", "bytes", None))
    out = {"type": f"0x{typ:04x}", "type_int": typ, "name": name, "len": len(value),
           "value": value.hex()}
    if expected is not None and len(value) != expected:
        out["warning"] = f"unexpected length {len(value)} (expected {expected})"
    decoded = None
    try:
        if kind == "bytes":
            decoded = value.hex()
        elif kind == "string":
            decoded = value.rstrip(b"\x00").decode("utf-8", errors="replace")
        elif kind == "ssid":
            decoded = value.decode("utf-8", errors="replace")
        elif kind == "u8" and len(value) == 1:
            decoded = f"{value[0]} (0x{value[0]:02x})"
        elif kind == "u16" and len(value) == 2:
            decoded = f"{struct.unpack('>H', value)[0]} (0x{struct.unpack('>H', value)[0]:04x})"
        elif kind == "u32" and len(value) == 4:
            decoded = f"0x{struct.unpack('>I', value)[0]:08x}"
        elif kind == "msg_type" and len(value) == 1:
            decoded = WSC_MSG_NAMES.get(value[0], f"unknown(0x{value[0]:02x})")
        elif kind == "version" and len(value) == 1:
            decoded = VERSIONS.get(value[0], f"0x{value[0]:02x}")
        elif kind == "bool" and len(value) == 1:
            decoded = "true" if value[0] else "false"
        elif kind == "mac" and len(value) == 6:
            decoded = mac_str(value)
        elif kind in ("config_methods", "auth_flags", "auth_type", "encr_flags", "encr_type",
                      "dev_pw_id") and len(value) == 2:
            val = struct.unpack(">H", value)[0]
            if kind == "config_methods":
                decoded = CONFIG_METHOD_COMPOSITES.get(val) or _flag_names(val, CONFIG_METHODS)
            elif kind in ("auth_flags", "auth_type"):
                decoded = _flag_names(val, AUTH_TYPES)
            elif kind in ("encr_flags", "encr_type"):
                decoded = _flag_names(val, ENCR_TYPES)
            else:
                decoded = DEV_PW_IDS.get(val, f"unknown(0x{val:04x})")
        elif kind == "wps_state" and len(value) == 1:
            decoded = WPS_STATES.get(value[0], f"0x{value[0]:02x}")
        elif kind == "rf_bands" and len(value) == 1:
            decoded = _flag_names(value[0], RF_BANDS)
        elif kind == "public_key":
            if len(value) == DH_LEN:
                y = int.from_bytes(value, "big")
                if y in (0, 1) or y == DH_P - 1 or y >= DH_P:
                    decoded = f"DH group 5 public key (DEGENERATE value {y if y < 10 else 'p-1/out-of-range'})"
                else:
                    decoded = "DH group 5 public key (192 bytes)"
            else:
                decoded = f"DH public key ({len(value)} bytes, expected {DH_LEN})"
    except (struct.error, IndexError):
        decoded = None
    if decoded is not None:
        out["decoded"] = decoded
    return out


# -- PCAP / radiotap -----------------------------------------------------------

def parse_radiotap(data):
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
            if g not in RADIOTAP_FIELDS:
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


def iter_pcap_records(stream):
    gh = stream.read(24)
    if len(gh) < 24:
        raise WscError("truncated or empty pcap global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise WscError(f"unrecognized pcap magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _, _, _, _, _, network = struct.unpack(endian + "HHIIII", gh[4:24])
    if network not in (DLT_IEEE802_11_RADIO, DLT_IEEE802_11):
        raise WscError(f"unsupported pcap linktype {network} (expected 127 or 105)")
    stats = {"truncated_records": 0, "linktype": network,
             "timestamps": "ns" if is_ns else "us"}
    return _pcap_gen(stream, endian, is_ns, network, stats), stats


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
        yield round(ts_sec + ts_frac * scale, digits), body, network


# -- WSC message extraction ------------------------------------------------------

def make_message(tlvs_bytes, **kw):
    rec = {
        "ts": kw.get("ts"), "source": kw.get("source", "tlv"),
        "frame_type": kw.get("frame_type"), "direction": kw.get("direction"),
        "ap": kw.get("ap"), "sta": kw.get("sta"), "opcode": kw.get("opcode"),
        "eap_code": kw.get("eap_code"), "eap_id": kw.get("eap_id"),
        "flags": kw.get("flags"), "fragmented": bool(kw.get("fragmented", False)),
        "total_length": kw.get("total_length"), "payload_len": len(tlvs_bytes),
        "msg_type": None, "msg_name": None, "attrs": [], "error": None,
        "_tlvs": [],
    }
    try:
        tlvs = parse_tlvs(tlvs_bytes)
    except WscError as exc:
        rec["error"] = str(exc)
        tlvs = []
    rec["_tlvs"] = tlvs
    rec["attrs"] = [decode_attr(t, v) for t, v in tlvs]
    for t, v in tlvs:
        if t == ATTR_MSG_TYPE and len(v) == 1:
            rec["msg_type"] = v[0]
            rec["msg_name"] = WSC_MSG_NAMES.get(v[0], f"Unknown(0x{v[0]:02x})")
            break
    return rec


def public_message(rec):
    return {k: v for k, v in rec.items() if not k.startswith("_")}


class WscAnalyzer:
    def __init__(self):
        self.messages = []
        self.stats = {
            "records": 0, "truncated_records": 0, "linktype": None, "timestamps": None,
            "bad_fcs": 0, "radiotap_skipped": 0, "wsc_ie_messages": 0,
            "eap_wsc_messages": 0, "eapol_other": 0, "malformed": 0, "eap_malformed": 0,
            "tlv_errors": 0,
        }
        self._frame_no = 0

    def _append(self, rec):
        if rec["error"]:
            self.stats["tlv_errors"] += 1
            self.stats["malformed"] += 1
        self.messages.append(rec)

    def feed_mpdu(self, ts, frame, source_override=None):
        self._frame_no += 1
        if len(frame) < 2:
            return
        ftype = (frame[0] >> 2) & 0x3
        subtype = (frame[0] >> 4) & 0xF
        if ftype == 0:
            self._feed_mgmt(ts, frame, subtype)
        elif ftype == 2:
            self._feed_data(ts, frame, subtype)

    def _feed_mgmt(self, ts, frame, subtype):
        if subtype not in MANAGEMENT_IE_OFFSETS or len(frame) < 24:
            return
        offset = MANAGEMENT_IE_OFFSETS[subtype]
        if len(frame) < offset:
            return
        ap = mac_str(frame[16:22])
        if subtype in (8, 5, 1, 3):     # from AP: DA=addr1, BSSID=addr3
            sta = mac_str(frame[4:10])
            direction = "AP->STA"
        else:                            # to AP: SA=addr2, BSSID=addr3
            sta = mac_str(frame[10:16])
            direction = "STA->AP"
        for tag, value in iter_ies(frame[offset:]):
            if tag != 221 or len(value) < 4 or value[:4] != WSC_VENDOR_IE_PREFIX:
                continue
            rec = make_message(value[4:], ts=ts, source="ie",
                               frame_type=MANAGEMENT_NAMES.get(subtype, f"Mgmt{subtype}"),
                               direction=direction, ap=ap, sta=sta)
            self.stats["wsc_ie_messages"] += 1
            self._append(rec)

    def _feed_data(self, ts, frame, subtype):
        ds = frame[1] & 0x3
        if ds == 0:
            bssid, sta, direction = frame[16:22], frame[10:16], "STA->AP"
        elif ds == 1:   # ToDS: STA -> AP
            bssid, sta, direction = frame[4:10], frame[10:16], "STA->AP"
        elif ds == 2:   # FromDS: AP -> STA
            bssid, sta, direction = frame[10:16], frame[4:10], "AP->STA"
        else:
            return
        hdr_len = 24
        if subtype & 0x8:
            if len(frame) < hdr_len + 2:
                return
            if frame[hdr_len] & 0x80:   # A-MSDU
                return
            hdr_len += 2
            if frame[1] & 0x80:         # +HTC/Order
                hdr_len += 4
        if frame[1] & 0x40:             # Protected data
            return
        if len(frame) < hdr_len + len(LLC_EAPOL) + 4:
            return
        if frame[hdr_len:hdr_len + len(LLC_EAPOL)] != LLC_EAPOL:
            return
        self._feed_eapol(ts, frame, hdr_len + len(LLC_EAPOL), mac_str(bssid),
                         mac_str(sta), direction)

    def _feed_eapol(self, ts, frame, off, ap, sta, direction):
        eapol_type = frame[off + 1]
        body_len = struct.unpack_from(">H", frame, off + 2)[0]
        if eapol_type != 0:             # EAPOL-EAP only
            self.stats["eapol_other"] += 1
            return
        if off + 4 + body_len > len(frame) or body_len < 4:
            self.stats["eap_malformed"] += 1
            return
        eap = frame[off + 4:off + 4 + body_len]
        eap_len = struct.unpack_from(">H", eap, 2)[0]
        if eap_len < 4 or eap_len > len(eap):
            self.stats["eap_malformed"] += 1
            return
        code, eap_id = eap[0], eap[1]
        data = eap[4:eap_len]
        if len(data) < 1:
            return
        if data[0] != EAP_TYPE_EXPANDED or len(data) < 10:
            self.stats["eapol_other"] += 1
            return
        vendor = int.from_bytes(data[1:4], "big")
        vendor_type = struct.unpack_from(">I", data, 4)[0]
        if vendor != EAP_VENDOR_WFA or vendor_type != EAP_VENDOR_TYPE_WSC:
            self.stats["eapol_other"] += 1
            return
        opcode, flags = data[8], data[9]
        pos, total_len = 10, None
        if flags & WSC_FLAGS_LF:
            if len(data) < 12:
                self.stats["eap_malformed"] += 1
                return
            total_len = struct.unpack_from(">H", data, 10)[0]
            pos = 12
        rec = make_message(
            data[pos:], ts=ts, source="eapol", frame_type="EAP-WSC",
            direction=direction, ap=ap, sta=sta,
            opcode=WSC_OPCODES.get(opcode, f"0x{opcode:02x}"),
            eap_code=EAP_CODES.get(code, f"0x{code:02x}"), eap_id=eap_id,
            flags=flags, fragmented=bool(flags & WSC_FLAGS_MF), total_length=total_len)
        self.stats["eap_wsc_messages"] += 1
        self._append(rec)

    def feed_capture_frame(self, ts, body, linktype):
        self.stats["records"] += 1
        if linktype == DLT_IEEE802_11_RADIO:
            rt_len, fields = parse_radiotap(body)
            if rt_len is None:
                self.stats["radiotap_skipped"] += 1
                return
            flags = fields["flags"] or 0
            if flags & FLAG_F_BADFCS:
                self.stats["bad_fcs"] += 1
                return
            frame = body[rt_len:]
            if flags & FLAG_F_FCS:
                if len(frame) < 4:
                    return
                frame = frame[:-4]
        else:
            frame = body
        self.feed_mpdu(ts, frame)

    def feed_hex(self, data, kind="auto"):
        """Parse hex input as a frame, WSC IE, EAPOL-EAP or standalone TLVs."""
        if not data:
            raise WscError("empty hex input")
        if kind == "frame":
            return self._hex_frame(data)
        if kind == "tlv":
            rec = make_message(data, source="tlv")
            self.stats["tlv_errors"] += 1 if rec["error"] else 0
            self._frame_no += 1
            self.messages.append(rec)
            return
        if kind == "ie":
            return self._hex_ie(data)
        if kind == "eapol":
            return self._hex_eapol(data)
        # auto detection: radiotap frame, standalone TLVs, raw 802.11 frame, IE, EAPOL
        if data[0] == 0 and len(data) >= 8:
            rt_len, _ = parse_radiotap(data)
            if rt_len is not None and len(data) > rt_len and ((data[rt_len] >> 2) & 3) in (0, 2):
                return self._hex_frame(data)
        if len(data) >= 4 and data[0] in (1, 2, 3) and data[1] in (0, 1, 2, 3) \
                and 4 + struct.unpack_from(">H", data, 2)[0] == len(data):
            return self._hex_eapol(data)
        if data[0] == 0x10 and len(data) >= 4:
            try:
                tlvs = parse_tlvs(data)
            except WscError:
                tlvs = None
            if tlvs and tlvs[0][0] in ATTR_DEFS:
                self._frame_no += 1
                self._append(make_message(data, source="tlv"))
                return
        if len(data) >= 24 and ((data[0] >> 2) & 3) in (0, 2) and (data[1] & 0x03) in (0, 1, 2):
            return self._hex_frame(data)
        if data[0] == 0xDD and len(data) >= 6 and data[1] == len(data) - 2:
            return self._hex_ie(data)
        if len(data) >= 4 and data[0] in (1, 2, 3) and data[1] in (0, 3):
            return self._hex_eapol(data)
        self._frame_no += 1
        self._append(make_message(data, source="tlv"))

    def _hex_frame(self, data):
        self.stats["records"] += 1
        rt_len, fields = parse_radiotap(data)
        if rt_len is not None:
            flags = fields["flags"] or 0
            if flags & FLAG_F_BADFCS:
                self.stats["bad_fcs"] += 1
                return
            frame = data[rt_len:]
            if flags & FLAG_F_FCS:
                frame = frame[:-4] if len(frame) >= 4 else b""
            self.feed_mpdu(0.0, frame)
        else:
            self.feed_mpdu(0.0, data)

    def _hex_ie(self, data):
        self.stats["records"] += 1
        found = False
        for tag, value in iter_ies(data):
            if tag == 221 and len(value) >= 4 and value[:4] == WSC_VENDOR_IE_PREFIX:
                rec = make_message(value[4:], ts=0.0, source="ie", frame_type="IE")
                self.stats["wsc_ie_messages"] += 1
                self._append(rec)
                found = True
        if not found:
            raise WscError("no WSC vendor IE (dd .. 00 50 f2 04) found in hex input")

    def _hex_eapol(self, data):
        self.stats["records"] += 1
        self._frame_no += 1
        if data[1] != 0 or len(data) < 8:
            raise WscError("hex input is not an EAPOL-EAP frame")
        body_len = struct.unpack_from(">H", data, 2)[0]
        if 4 + body_len > len(data):
            raise WscError("truncated EAPOL-EAP frame")
        self._feed_eapol(0.0, data, 0, None, None, None)

    def report(self):
        by_type = {}
        for m in self.messages:
            name = m["msg_name"] or "none"
            by_type[name] = by_type.get(name, 0) + 1
        return {"stats": dict(self.stats), "message_count": len(self.messages),
                "by_message_type": by_type,
                "messages": [public_message(m) for m in self.messages]}


def analyze_pcap_stream(stream):
    az = WscAnalyzer()
    gen, stats = iter_pcap_records(stream)
    az.stats["linktype"] = stats["linktype"]
    az.stats["timestamps"] = stats["timestamps"]
    for ts, body, linktype in gen:
        az.feed_capture_frame(ts, body, linktype)
    az.stats["truncated_records"] = stats["truncated_records"]
    return az


def analyze_pcap_bytes(data):
    import io
    return analyze_pcap_stream(io.BytesIO(data))


# -- text formatting -------------------------------------------------------------

def format_parse_text(az):
    lines = []
    for i, m in enumerate(az.messages, 1):
        head = f"#{i} "
        if m["ts"]:
            head += f"t={m['ts']} "
        if m["source"] == "eapol":
            head += (f"[EAPOL-EAP {m['eap_code']} id={m['eap_id']} opcode={m['opcode']} "
                     f"flags=0x{(m['flags'] or 0):02x}] ")
        elif m["source"] == "ie":
            head += f"[WSC IE in {m['frame_type']}] "
        else:
            head += "[TLV] "
        if m["ap"] or m["sta"]:
            head += f"{m['direction']} ap={m['ap']} sta={m['sta']} "
        head += f"msg={m['msg_name'] or '?'}"
        if m["fragmented"]:
            head += " (fragment)"
        if m["error"]:
            head += f" ERROR: {m['error']}"
        lines.append(head)
        for a in m["attrs"]:
            val = a.get("decoded", a["value"])
            if a["name"] in ("AUTHENTICATOR", "E_HASH1", "E_HASH2", "R_HASH1", "R_HASH2",
                             "UUID_E", "UUID_R", "E_SNONCE1", "E_SNONCE2", "R_SNONCE1",
                             "R_SNONCE2", "ENROLLEE_NONCE", "REGISTRAR_NONCE"):
                val = val[:32] + (".." if len(val) > 32 else "")
            warn = f"  [warning: {a['warning']}]" if a.get("warning") else ""
            lines.append(f"   {a['type']} {a['name']:<32} len={a['len']:<4} {val}{warn}")
    s = az.stats
    lines.append(f"summary: {len(az.messages)} WSC message(s) "
                 f"(eap-wsc={s['eap_wsc_messages']} wsc-ie={s['wsc_ie_messages']} "
                 f"tlv_errors={s['tlv_errors']})")
    return "\n".join(lines) + "\n"


# -- build ---------------------------------------------------------------------

def _opt_bytes(opts, name, default_len=0, what=None):
    val = getattr(opts, name, None)
    if val is None:
        return b"\x00" * default_len
    data = parse_hex(val, what or f"--{name.replace('_', '-')}")
    return data


def _require_len(data, length, what):
    if len(data) != length:
        raise WscError(f"{what} must be {length} bytes (got {len(data)})")
    return data


def decode_msg_name(text):
    key = text.upper()
    if key == "M2D":
        return WSC_M2D
    if key in WSC_MSG_FOR_NAME and key.startswith("M"):
        return WSC_MSG_FOR_NAME[key]
    try:
        val = int(text, 0)
    except ValueError:
        raise WscError(f"unknown WSC message type: {text} (use M1..M8, M2D or a number)")
    if not 0 <= val <= 0xFF:
        raise WscError(f"WSC message type out of range: {text}")
    return val


def build_message_tlvs(msg_type, opts, ap_mac, sta_mac):
    """Return the WSC TLV payload for one M1..M8 message."""
    enrollee = msg_type in (WSC_M1, WSC_M3, WSC_M5, WSC_M7)
    nonce_e = _require_len(_opt_bytes(opts, "enrollee_nonce", 16), 16, "--enrollee-nonce")
    nonce_r = _require_len(_opt_bytes(opts, "registrar_nonce", 16), 16, "--registrar-nonce")
    pub_e = _opt_bytes(opts, "public_key", DH_LEN)
    pub_r = _opt_bytes(opts, "public_key_r", DH_LEN)
    for label, pk in (("--public-key", pub_e), ("--public-key-r", pub_r)):
        if len(pk) != DH_LEN:
            raise WscError(f"{label} must be {DH_LEN} bytes (got {len(pk)})")
    uuid_e = _require_len(_opt_bytes(opts, "uuid_e", 16), 16, "--uuid-e")
    uuid_r = _require_len(_opt_bytes(opts, "uuid_r", 16), 16, "--uuid-r")
    e_hash1 = _require_len(_opt_bytes(opts, "e_hash1", 32), 32, "--e-hash1")
    e_hash2 = _require_len(_opt_bytes(opts, "e_hash2", 32), 32, "--e-hash2")
    r_hash1 = _require_len(_opt_bytes(opts, "r_hash1", 32), 32, "--r-hash1")
    r_hash2 = _require_len(_opt_bytes(opts, "r_hash2", 32), 32, "--r-hash2")
    auth = _opt_bytes(opts, "authenticator", 8)
    _require_len(auth, 8, "--authenticator")
    encr = _opt_bytes(opts, "encr_settings", 16)
    version = parse_int(opts.wsc_version, "--wsc-version", 0, 255, 16) if opts.wsc_version else 0x10
    cfg_methods = parse_int(opts.config_methods, "--config-methods", 0, 0xFFFF, 0)
    dev_pw_id = parse_int(opts.dev_password_id, "--dev-password-id", 0, 0xFFFF, 0)
    auth_flags = parse_int(opts.auth_type_flags, "--auth-type-flags", 0, 0xFFFF, 0)
    encr_flags = parse_int(opts.encr_type_flags, "--encr-type-flags", 0, 0xFFFF, 0)
    manufacturer = (opts.manufacturer or "t2u-lab").encode("utf-8")
    model_name = (opts.model_name or "t2u-wps").encode("utf-8")
    model_number = (opts.model_number or "1").encode("utf-8")
    dev_name = (opts.device_name or "t2u-lab").encode("utf-8")
    primary_dev_type = parse_hex(opts.primary_dev_type or "00010050f2040001", "--primary-dev-type")
    _require_len(primary_dev_type, 8, "--primary-dev-type")

    attrs = []

    def add(typ, value):
        attrs.append((typ, value))

    def device_attrs():
        add(ATTR_MANUFACTURER, manufacturer)
        add(ATTR_MODEL_NAME, model_name)
        add(ATTR_MODEL_NUMBER, model_number)
        add(ATTR_DEV_NAME, dev_name)
        add(ATTR_PRIMARY_DEV_TYPE, primary_dev_type)

    add(ATTR_VERSION, bytes([version]))
    add(ATTR_MSG_TYPE, bytes([msg_type]))

    if msg_type == WSC_M1:
        add(ATTR_UUID_E, uuid_e)
        add(ATTR_MAC_ADDR, sta_mac)
        add(ATTR_ENROLLEE_NONCE, nonce_e)
        add(ATTR_PUBLIC_KEY, pub_e)
        add(ATTR_AUTH_TYPE_FLAGS, struct.pack(">H", auth_flags))
        add(ATTR_ENCR_TYPE_FLAGS, struct.pack(">H", encr_flags))
        add(ATTR_CONN_TYPE_FLAGS, b"\x01")
        add(ATTR_CONFIG_METHODS, struct.pack(">H", cfg_methods))
        add(ATTR_WPS_STATE, b"\x01")
        device_attrs()
        add(ATTR_RF_BANDS, b"\x01")
        add(ATTR_ASSOC_STATE, b"\x00\x01")
        add(ATTR_DEV_PASSWORD_ID, struct.pack(">H", dev_pw_id))
        add(ATTR_CONFIG_ERROR, b"\x00\x00")
        add(ATTR_OS_VERSION, b"\x80\x00\x00\x00")
    elif msg_type == WSC_M2:
        add(ATTR_ENROLLEE_NONCE, nonce_e)
        add(ATTR_REGISTRAR_NONCE, nonce_r)
        add(ATTR_UUID_R, uuid_r)
        add(ATTR_PUBLIC_KEY, pub_r)
        add(ATTR_AUTH_TYPE_FLAGS, struct.pack(">H", auth_flags))
        add(ATTR_ENCR_TYPE_FLAGS, struct.pack(">H", encr_flags))
        add(ATTR_CONN_TYPE_FLAGS, b"\x01")
        add(ATTR_CONFIG_METHODS, struct.pack(">H", cfg_methods))
        device_attrs()
        add(ATTR_RF_BANDS, b"\x01")
        add(ATTR_ASSOC_STATE, b"\x00\x01")
        add(ATTR_CONFIG_ERROR, b"\x00\x00")
        add(ATTR_DEV_PASSWORD_ID, struct.pack(">H", dev_pw_id))
        add(ATTR_OS_VERSION, b"\x80\x00\x00\x00")
    elif msg_type == WSC_M3:
        add(ATTR_REGISTRAR_NONCE, nonce_r)
        add(ATTR_E_HASH1, e_hash1)
        add(ATTR_E_HASH2, e_hash2)
        add(ATTR_AUTHENTICATOR, auth)
    elif msg_type == WSC_M4:
        add(ATTR_ENROLLEE_NONCE, nonce_e)
        add(ATTR_R_HASH1, r_hash1)
        add(ATTR_R_HASH2, r_hash2)
        add(ATTR_ENCR_SETTINGS, encr)
        add(ATTR_AUTHENTICATOR, auth)
        if opts.r_s1:
            add(ATTR_R_SNONCE1, _require_len(parse_hex(opts.r_s1, "--r-s1"), 16, "--r-s1"))
    elif msg_type == WSC_M5:
        add(ATTR_REGISTRAR_NONCE, nonce_r)
        add(ATTR_ENCR_SETTINGS, encr)
        add(ATTR_AUTHENTICATOR, auth)
        if opts.e_s1:
            add(ATTR_E_SNONCE1, _require_len(parse_hex(opts.e_s1, "--e-s1"), 16, "--e-s1"))
    elif msg_type == WSC_M6:
        add(ATTR_ENROLLEE_NONCE, nonce_e)
        add(ATTR_ENCR_SETTINGS, encr)
        add(ATTR_AUTHENTICATOR, auth)
        if opts.r_s2:
            add(ATTR_R_SNONCE2, _require_len(parse_hex(opts.r_s2, "--r-s2"), 16, "--r-s2"))
    elif msg_type == WSC_M7:
        add(ATTR_REGISTRAR_NONCE, nonce_r)
        add(ATTR_ENCR_SETTINGS, encr)
        add(ATTR_AUTHENTICATOR, auth)
        if opts.e_s2:
            add(ATTR_E_SNONCE2, _require_len(parse_hex(opts.e_s2, "--e-s2"), 16, "--e-s2"))
        if opts.ssid:
            ssid_bytes = opts.ssid.encode("utf-8")
            if len(ssid_bytes) > 32:
                raise WscError("--ssid must be at most 32 UTF-8 bytes")
            add(ATTR_SSID, ssid_bytes)
    elif msg_type == WSC_M8:
        add(ATTR_ENROLLEE_NONCE, nonce_e)
        add(ATTR_ENCR_SETTINGS, encr)
        add(ATTR_AUTHENTICATOR, auth)
    else:
        # Other message types: just Version + Msg Type (+ extra --attr).
        pass

    # --attr TYPE=HEX overrides or appends attributes, preserving order.
    for spec in opts.attr or []:
        if "=" not in spec:
            raise WscError(f"--attr expects TYPE=HEX, got: {spec}")
        tname, hval = spec.split("=", 1)
        tname = tname.strip()
        try:
            typ = int(tname, 16) if tname.lower().startswith("0x") else int(tname, 0)
        except ValueError:
            raise WscError(f"invalid --attr type: {tname}") from None
        if not 0 <= typ <= 0xFFFF:
            raise WscError(f"--attr type out of range: {tname}")
        val = parse_hex(hval, "--attr")
        replaced = False
        for i, (t, _v) in enumerate(attrs):
            if t == typ:
                attrs[i] = (typ, val)
                replaced = True
                break
        if not replaced:
            attrs.append((typ, val))
    if not any(t == ATTR_MSG_TYPE for t, _ in attrs):
        attrs.insert(1, (ATTR_MSG_TYPE, bytes([msg_type])))
    return attrs


def eapol_eap_wsc_frame(msg_type, tlvs, opts):
    enrollee = msg_type in (WSC_M1, WSC_M3, WSC_M5, WSC_M7)
    eap_code = parse_int(opts.eap_code, "--eap-code", 1, 2, 0) if opts.eap_code else (2 if enrollee else 1)
    eap_id = parse_int(opts.eap_id, "--eap-id", 0, 255, 0) if opts.eap_id else 1
    opcode = OP_MSG
    if opts.opcode:
        key = opts.opcode.upper().replace("WSC_", "")
        if key in WSC_OPCODE_FOR_NAME:
            opcode = WSC_OPCODE_FOR_NAME[key]
        else:
            opcode = parse_int(opts.opcode, "--opcode", 1, 6, 0)
    flags = parse_int(opts.flags, "--flags", 0, 255, 0) if opts.flags else 0
    lf = struct.pack(">H", len(tlvs)) if (flags & WSC_FLAGS_LF) else b""
    expanded = (bytes([EAP_TYPE_EXPANDED])
                + EAP_VENDOR_WFA.to_bytes(3, "big")
                + struct.pack(">I", EAP_VENDOR_TYPE_WSC)
                + bytes([opcode, flags]) + lf + tlvs)
    eap_len = 4 + len(expanded)
    if eap_len > 0xFFFF or len(tlvs) > 0xFFF0:
        raise WscError("WSC message too long for EAP")
    eap = bytes([eap_code, eap_id]) + struct.pack(">H", eap_len) + expanded
    return b"\x02\x00" + struct.pack(">H", eap_len) + eap


def data_mpdu(msg_type, eapol, ap_mac, sta_mac):
    enrollee = msg_type in (WSC_M1, WSC_M3, WSC_M5, WSC_M7)
    if enrollee:   # STA -> AP (ToDS)
        fc0, fc1 = 0x08, 0x01
        addr1, addr2, addr3 = ap_mac, sta_mac, ap_mac
    else:          # AP -> STA (FromDS)
        fc0, fc1 = 0x08, 0x02
        addr1, addr2, addr3 = sta_mac, ap_mac, ap_mac
    header = bytes([fc0, fc1, 0, 0]) + addr1 + addr2 + addr3 + b"\x00\x00"
    return header + LLC_EAPOL + eapol


def assoc_req_mpdu(tlvs, ap_mac, sta_mac, ssid):
    if len(ssid) > 32:
        raise WscError("--ssid must be at most 32 UTF-8 bytes")
    body = struct.pack("<HH", 0x0411, 10)
    body += bytes([0, len(ssid)]) + ssid
    body += bytes([1, 4, 0x82, 0x84, 0x8B, 0x96])
    body += build_vendor_ie(tlvs)
    return bytes([0x00, 0x00, 0, 0]) + ap_mac + sta_mac + ap_mac + b"\x00\x00" + body


def cmd_build(args):
    msg_type = decode_msg_name(args.message)
    ap_mac = parse_mac(args.ap_mac)
    sta_mac = parse_mac(args.sta_mac)
    if args.ssid is not None and len(args.ssid.encode("utf-8")) > 32:
        raise WscError("--ssid must be at most 32 UTF-8 bytes")
    for name in ("e_s1", "e_s2", "r_s1", "r_s2"):
        val = getattr(args, name, None)
        if val is not None:
            opt = f"--{name.replace('_', '-')}"
            _require_len(parse_hex(val, opt), 16, opt)
    tlvs = build_message_tlvs(msg_type, args, ap_mac, sta_mac)
    payload = build_tlvs(tlvs)
    transport = args.transport
    if transport == "eapol":
        frame = eapol_eap_wsc_frame(msg_type, payload, args)
    elif transport == "data":
        frame = data_mpdu(msg_type, eapol_eap_wsc_frame(msg_type, payload, args), ap_mac, sta_mac)
    elif transport == "wsc-ie":
        frame = build_vendor_ie(payload)
    elif transport == "assoc-req":
        frame = assoc_req_mpdu(payload, ap_mac, sta_mac,
                               (args.ssid or "WPSLab").encode("utf-8"))
    else:
        raise WscError(f"unknown transport: {transport}")
    msg_name = WSC_MSG_NAMES.get(msg_type, f"0x{msg_type:02x}")
    decoded = [decode_attr(t, v) for t, v in tlvs]
    if args.out and args.out != "-":
        with open_regular_output(args.out, 0o600, binary=True) as out:
            out.write(frame)
        if not args.quiet:
            print(f"wrote {len(frame)} bytes ({msg_name}, {transport}) to {args.out}",
                  file=sys.stderr)
        if args.json:
            print(json.dumps({"message": msg_name, "transport": transport,
                              "length": len(frame), "out": args.out, "attrs": decoded}))
        return 0
    if args.json:
        print(json.dumps({"message": msg_name, "transport": transport, "length": len(frame),
                          "hex": frame.hex(), "attrs": decoded}, indent=2))
    else:
        print(frame.hex())
    return 0


# -- PIN checksum ----------------------------------------------------------------

def pin_checksum(pin7):
    """hostap wps_pin_checksum(): seven-digit PIN -> checksum digit."""
    pin7 = int(pin7)
    if pin7 < 0 or pin7 > 9999999:
        raise WscError("PIN prefix must be 7 digits")
    accum = 0
    while pin7:
        accum += 3 * (pin7 % 10)
        pin7 //= 10
        accum += pin7 % 10
        pin7 //= 10
    return (10 - accum % 10) % 10


def check_pin(pin):
    ascii_digits = pin.isascii() and pin.isdigit()
    res = {"pin": pin, "length": len(pin), "digits": ascii_digits, "checksum": None,
           "checksum_valid": False, "reserved_pbc": pin == "00000000", "usable": False}
    if len(pin) != 8 or not ascii_digits:
        res["note"] = "a WPS PIN must be exactly 8 ASCII digits"
        return res
    expected = pin_checksum(int(pin[:7]))
    res["checksum"] = expected
    res["checksum_valid"] = int(pin[7]) == expected
    res["usable"] = res["checksum_valid"] and not res["reserved_pbc"]
    if res["reserved_pbc"]:
        res["note"] = "checksum valid, but 00000000 is reserved for push-button mode"
    elif not res["checksum_valid"]:
        res["note"] = f"last digit should be {expected}"
    return res


def cmd_pin_check(args):
    res = check_pin(args.pin)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = "checksum OK" if res["checksum_valid"] else "checksum INVALID"
        print(f"PIN {res['pin']}: {status}" +
              (f" (expected last digit {res['checksum']})" if res["checksum"] is not None else "") +
              (f" - {res['note']}" if res.get("note") else ""))
    return 0 if res["checksum_valid"] else 1


# -- Pixie Dust offline check -----------------------------------------------------

def wps_kdf(key, label, res_len):
    """hostap wps_kdf() with an empty label prefix."""
    key_bits = struct.pack(">I", res_len * 8)
    label_b = label.encode("ascii")
    out = b""
    i = 1
    while len(out) < res_len:
        out += hmac.new(key, struct.pack(">I", i) + label_b + key_bits,
                        hashlib.sha256).digest()
        i += 1
    return out[:res_len]


def wps_derive_keys(shared_secret_int, nonce_e, mac_e, nonce_r):
    """Return (dhkey, kdk, authkey, keywrapkey, emsk) from g^AB mod p."""
    shared = (shared_secret_int % DH_P).to_bytes(DH_LEN, "big")
    dhkey = hashlib.sha256(shared).digest()
    kdk = hmac.new(dhkey, nonce_e + mac_e + nonce_r, hashlib.sha256).digest()
    keys = wps_kdf(kdk, "Wi-Fi Easy and Secure Key Derivation", 80)
    return dhkey, kdk, keys[:32], keys[32:48], keys[48:80]


def wps_derive_psk(authkey, device_password):
    n = len(device_password)
    half = (n + 1) // 2
    psk1 = hmac.new(authkey, device_password[:half], hashlib.sha256).digest()[:16]
    psk2 = hmac.new(authkey, device_password[half:], hashlib.sha256).digest()[:16]
    return psk1, psk2


def wps_hash(authkey, snonce, psk, pk_e, pk_r):
    return hmac.new(authkey, snonce + psk + pk_e + pk_r, hashlib.sha256).digest()


def _msg_attr(msg, typ):
    for t, v in msg["_tlvs"]:
        if t == typ:
            return v
    return None


def _session_attr(sess, typ):
    return sess["attrs"].get(typ)


def group_wsc_sessions(messages):
    """Group M1..M8 messages into registration sessions.

    A session starts at M1, or when the Enrollee Nonce changes, or when a
    previous session has already reached M8. Within a session the Enrollee
    Nonce and Registrar Nonce are constant (their reuse across sessions is the
    weak-RNG signal).
    """
    sessions = []
    current = {}
    for msg in messages:
        mtype = msg.get("msg_type")
        if mtype is None or not (WSC_M1 <= mtype <= WSC_M8):
            continue
        key = (msg.get("ap"), msg.get("sta"))
        en = _msg_attr(msg, ATTR_ENROLLEE_NONCE)
        sess = current.get(key)
        new = (sess is None or mtype == WSC_M1
               or (en is not None and sess["enrollee_nonce"] is not None
                   and en != sess["enrollee_nonce"])
               or (sess and sess["msg_types"] and sess["msg_types"][-1] == WSC_M8
                   and mtype not in (WSC_M8,)))
        if new:
            sess = {"id": len(sessions) + 1, "ap": msg.get("ap"), "sta": msg.get("sta"),
                    "messages": [], "msg_types": [], "attrs": {},
                    "enrollee_nonce": None, "registrar_nonce": None,
                    "public_key_e": None, "public_key_r": None}
            sessions.append(sess)
            current[key] = sess
        sess["messages"].append(msg)
        sess["msg_types"].append(mtype)
        for t, v in msg["_tlvs"]:
            sess["attrs"].setdefault(t, v)
            if t == ATTR_ENROLLEE_NONCE and sess["enrollee_nonce"] is None:
                sess["enrollee_nonce"] = v
            elif t == ATTR_REGISTRAR_NONCE and sess["registrar_nonce"] is None:
                sess["registrar_nonce"] = v
            elif t == ATTR_PUBLIC_KEY:
                if mtype in (WSC_M1, WSC_M3, WSC_M5, WSC_M7) and sess["public_key_e"] is None:
                    sess["public_key_e"] = v
                elif mtype in (WSC_M2, WSC_M4, WSC_M6, WSC_M8) and sess["public_key_r"] is None:
                    sess["public_key_r"] = v
    return sessions


def _degenerate_secrets(pk, role):
    """Known DH shared secrets forced by a degenerate peer public key."""
    y = int.from_bytes(pk, "big")
    cands = []
    if y % DH_P in (0,):
        cands.append((f"{role}_public_key_zero", 0))
    elif y % DH_P == 1:
        cands.append((f"{role}_public_key_one", 1))
    elif y % DH_P == DH_P - 1:
        # (p-1)^x is 1 for even x and p-1 for odd x.
        cands.append((f"{role}_public_key_minus_one", 1))
        cands.append((f"{role}_public_key_minus_one", DH_P - 1))
    return cands


def pixie_analyze(az, pin=None, device_password=None, dh_private=None, dh_role="enrollee",
                  extra=None):
    """Offline Pixie Dust weakness check over parsed WSC messages.

    extra: optional dict overriding E-S1/E-S2/R-S1/R-S2 (hex bytes) for
    hash verification when those secret nonces are not in the capture.
    """
    extra = extra or {}
    sessions = group_wsc_sessions(az.messages)
    findings = []
    pk_e_first, pk_r_first = {}, {}
    nonce_e_first, nonce_r_first = {}, {}
    secret_seen = {}
    devpw = None
    if pin is not None:
        if len(pin) != 8 or not (pin.isascii() and pin.isdigit()):
            raise WscError("--pin must be exactly 8 ASCII digits")
        devpw = pin.encode("ascii")
    elif device_password is not None:
        devpw = device_password
    if devpw is not None and not (1 <= len(devpw) <= 32):
        raise WscError("device password must be 1..32 bytes")

    out_sessions = []
    recoverable_any = False
    pin_verified_any = None

    for sess in sessions:
        sid = sess["id"]
        nonce_e = sess["enrollee_nonce"]
        nonce_r = sess["registrar_nonce"]
        mac_raw = sess["attrs"].get(ATTR_MAC_ADDR)
        if mac_raw is None and sess.get("sta"):
            try:
                mac_raw = parse_mac(sess["sta"])
            except WscError:
                mac_raw = None
        pk_e, pk_r = sess["public_key_e"], sess["public_key_r"]
        info = {
            "id": sid, "ap": sess["ap"], "sta": sess["sta"],
            "messages": [WSC_MSG_NAMES.get(t, f"0x{t:02x}") for t in sess["msg_types"]],
            "enrollee_nonce": nonce_e.hex() if nonce_e is not None else None,
            "registrar_nonce": nonce_r.hex() if nonce_r is not None else None,
            "public_key_e": pk_e.hex() if pk_e is not None else None,
            "public_key_r": pk_r.hex() if pk_r is not None else None,
            "findings": [], "recoverable": False, "authkey_derived": False,
            "pin_verified": None, "hash_checks": {}, "reason": None,
        }

        def add(code, severity, detail):
            f = {"code": code, "severity": severity, "session": sid, "detail": detail}
            findings.append(f)
            info["findings"].append(code)

        # Nonce checks.
        for label, n in (("enrollee_nonce", nonce_e), ("registrar_nonce", nonce_r)):
            if n is None:
                add(f"missing_{label}", "info", f"session {sid} has no {label}")
            elif not any(n):
                add(f"zero_{label}", "high",
                    f"session {sid} uses an all-zero {label} (weak RNG)")
        # Public key checks.
        for role, pk in (("enrollee", pk_e), ("registrar", pk_r)):
            if pk is None:
                add(f"missing_{role}_public_key", "info",
                    f"session {sid} has no {role} DH public key")
                continue
            if len(pk) != DH_LEN:
                add("invalid_public_key_length", "medium",
                    f"session {sid} {role} public key is {len(pk)} bytes (expected {DH_LEN})")
                continue
            y = int.from_bytes(pk, "big")
            if y == 0 or y == 1 or y == DH_P - 1:
                add("degenerate_public_key", "critical",
                    f"session {sid} {role} DH public key is {y if y < 10 else 'p-1'}; "
                    "shared secret is forced regardless of the other private key")
            elif y >= DH_P:
                add("out_of_range_public_key", "high",
                    f"session {sid} {role} DH public key is not reduced mod p")
            elif y in (2, DH_P - 2):
                add("small_public_key", "info",
                    f"session {sid} {role} DH public key is a tiny group element ({y})")

        # Cross-session maps (distinct sessions only).
        if nonce_e is not None and any(nonce_e):
            lst = nonce_e_first.setdefault(nonce_e, [])
            if sid not in lst:
                lst.append(sid)
        if nonce_r is not None and any(nonce_r):
            lst = nonce_r_first.setdefault(nonce_r, [])
            if sid not in lst:
                lst.append(sid)
        if pk_e is not None and len(pk_e) == DH_LEN:
            lst = pk_e_first.setdefault(pk_e, [])
            if sid not in lst:
                lst.append(sid)
        if pk_r is not None and len(pk_r) == DH_LEN:
            lst = pk_r_first.setdefault(pk_r, [])
            if sid not in lst:
                lst.append(sid)
        for typ, label in ((ATTR_E_SNONCE1, "e_s1"), (ATTR_E_SNONCE2, "e_s2"),
                           (ATTR_R_SNONCE1, "r_s1"), (ATTR_R_SNONCE2, "r_s2")):
            val = sess["attrs"].get(typ)
            if val is not None:
                lst = secret_seen.setdefault((label, val), [])
                if sid not in lst:
                    lst.append(sid)

        # Recovery candidates.
        cands = []
        for role, pk in (("registrar", pk_r), ("enrollee", pk_e)):
            if pk is not None and len(pk) == DH_LEN:
                for source, z in _degenerate_secrets(pk, role):
                    cands.append((source, z))
        if dh_private:
            x = int.from_bytes(dh_private, "big")
            if x <= 1 or x >= DH_P - 1:
                raise WscError("--dh-private must be in [2, p-2]")
            if dh_role == "enrollee":
                if pk_r is not None and len(pk_r) == DH_LEN:
                    cands.append(("enrollee_private_key", pow(int.from_bytes(pk_r, "big"), x, DH_P)))
            else:
                if pk_e is not None and len(pk_e) == DH_LEN:
                    cands.append(("registrar_private_key", pow(int.from_bytes(pk_e, "big"), x, DH_P)))

        info["candidate_sources"] = sorted({c[0] for c in cands})
        if not cands:
            info["reason"] = ("no degenerate DH public key, known DH private key or "
                              "recoverable shared secret source")
        elif nonce_e is None or len(nonce_e) != 16 or nonce_r is None or len(nonce_r) != 16 \
                or mac_raw is None or len(mac_raw) != 6:
            info["reason"] = ("degenerate key material found, but the session lacks the "
                              "Enrollee/Registrar nonces or Enrollee MAC needed for KDK")
        else:
            seen_z = {}
            for source, z in cands:
                seen_z.setdefault(z % DH_P, source)
            keys_ok = (pk_e is not None and pk_r is not None
                       and len(pk_e) == DH_LEN and len(pk_r) == DH_LEN)
            e_s1 = extra.get("e_s1") or sess["attrs"].get(ATTR_E_SNONCE1)
            e_s2 = extra.get("e_s2") or sess["attrs"].get(ATTR_E_SNONCE2)
            r_s1 = extra.get("r_s1") or sess["attrs"].get(ATTR_R_SNONCE1)
            r_s2 = extra.get("r_s2") or sess["attrs"].get(ATTR_R_SNONCE2)
            e_hash1 = sess["attrs"].get(ATTR_E_HASH1)
            e_hash2 = sess["attrs"].get(ATTR_E_HASH2)
            r_hash1 = sess["attrs"].get(ATTR_R_HASH1)
            r_hash2 = sess["attrs"].get(ATTR_R_HASH2)
            best = None
            for z, source in seen_z.items():
                _dhkey, _kdk, authkey, _kwk, _emsk = wps_derive_keys(z, nonce_e, mac_raw, nonce_r)
                info["authkey_derived"] = True
                if devpw is None or not keys_ok:
                    continue
                psk1, psk2 = wps_derive_psk(authkey, devpw)
                checks = {}
                for label, snonce, psk, hash_attr in (
                        ("e_hash1", e_s1, psk1, e_hash1),
                        ("e_hash2", e_s2, psk2, e_hash2),
                        ("r_hash1", r_s1, psk1, r_hash1),
                        ("r_hash2", r_s2, psk2, r_hash2)):
                    if snonce is None or hash_attr is None or len(snonce) != 16 or len(hash_attr) != 32:
                        checks[label] = "not_checked"
                        continue
                    calc = wps_hash(authkey, snonce, psk, pk_e, pk_r)
                    checks[label] = "valid" if hmac.compare_digest(calc, hash_attr) else "invalid"
                checked = [v for v in checks.values() if v != "not_checked"]
                cand_result = {
                    "source": source,
                    "hash_checks": checks,
                    "any_valid": "valid" in checked,
                    "all_checked_valid": bool(checked) and all(v == "valid" for v in checked),
                }
                if best is None or (cand_result["any_valid"] and not best["any_valid"]) \
                        or (cand_result["all_checked_valid"] and not best["all_checked_valid"]):
                    best = cand_result
            if devpw is None:
                info["reason"] = ("DH shared secret is known and WSC AuthKey can be derived, "
                                  "but no PIN was supplied for hash verification (pass --pin)")
            elif not keys_ok:
                info["reason"] = ("DH shared secret is known and WSC AuthKey can be derived, "
                                  "but both 192-byte DH public key attributes are needed for "
                                  "hash verification")
            elif best is None:
                info["reason"] = "no hash checks were possible"
            else:
                info["hash_checks"] = best["hash_checks"]
                info["secret_source"] = best["source"]
                checked = [v for v in best["hash_checks"].values() if v != "not_checked"]
                if not checked:
                    info["pin_verified"] = None
                    info["reason"] = ("DH shared secret and AuthKey derived, but PIN verification "
                                      "needs E-S1/E-S2/R-S1/R-S2 and the matching hash attributes "
                                      "(pass --e-s1/--e-s2/--r-s1/--r-s2 when not in plaintext)")
                elif best["any_valid"] and best["all_checked_valid"]:
                    info["pin_verified"] = True
                    info["reason"] = ("degenerate DH key forced the shared secret; WSC AuthKey "
                                      "derived and the supplied PIN verified against the hashes")
                    findings.append({"code": "pin_verified", "severity": "critical",
                                     "session": sid,
                                     "detail": f"session {sid}: DH secret forced by {best['source']} "
                                               "and supplied PIN matches the WSC hashes"})
                elif best["any_valid"]:
                    info["pin_verified"] = False
                    info["pin_partial_match"] = True
                    info["reason"] = ("supplied device password matches one half of the WSC "
                                      "hashes but not the other (the PIN is split into two "
                                      "halves); not verified as a whole")
                else:
                    info["pin_verified"] = False
                    info["reason"] = "supplied PIN does not match the visible WSC hashes"
        info["recoverable"] = bool(info["authkey_derived"])
        recoverable_any = recoverable_any or info["recoverable"]
        if info["pin_verified"] is True:
            pin_verified_any = True
        elif info["pin_verified"] is False and pin_verified_any is None:
            pin_verified_any = False
        out_sessions.append(info)

    # Cross-session findings.
    for nonce, ids in nonce_e_first.items():
        if len(ids) > 1:
            findings.append({"code": "nonce_e_reuse", "severity": "high", "session": ids,
                             "detail": f"Enrollee Nonce reused across sessions {ids} "
                                       f"({nonce.hex()})"})
    for nonce, ids in nonce_r_first.items():
        if len(ids) > 1:
            findings.append({"code": "nonce_r_reuse", "severity": "high", "session": ids,
                             "detail": f"Registrar Nonce reused across sessions {ids} "
                                       f"({nonce.hex()})"})
    for pk, ids in pk_e_first.items():
        if len(ids) > 1:
            findings.append({"code": "static_enrollee_public_key", "severity": "high",
                             "session": ids,
                             "detail": f"Enrollee DH public key reused across sessions {ids}"})
            for info in out_sessions:
                if info["id"] in ids:
                    info["static_public_key"] = True
    for pk, ids in pk_r_first.items():
        if len(ids) > 1:
            findings.append({"code": "static_registrar_public_key", "severity": "high",
                             "session": ids,
                             "detail": f"Registrar DH public key reused across sessions {ids}"})
            for info in out_sessions:
                if info["id"] in ids:
                    info["static_public_key"] = True
    for (label, val), ids in secret_seen.items():
        if len(ids) > 1:
            findings.append({"code": f"secret_nonce_reuse_{label}", "severity": "critical",
                             "session": ids,
                             "detail": f"{label.upper()} reused across sessions {ids}"})

    # Reasons for non-recoverable sessions that had static key reuse.
    for info in out_sessions:
        if not info["recoverable"] and info.get("static_public_key") and info["reason"] == (
                "no degenerate DH public key, known DH private key or recoverable shared secret source"):
            info["reason"] = ("static DH public key reuse detected; the shared secret is not "
                              "computable without the peer's DH private key (offline DH search "
                              "is not performed by this tool)")

    codes = {}
    for f in findings:
        codes[f["code"]] = codes.get(f["code"], 0) + 1
    return {
        "sessions": out_sessions,
        "findings": findings,
        "finding_counts": codes,
        "recoverable": recoverable_any,
        "pin_verified": pin_verified_any,
        "summary": {
            "sessions": len(out_sessions),
            "findings": len(findings),
            "recoverable_sessions": [i["id"] for i in out_sessions if i["recoverable"]],
            "pin_verified_sessions": [i["id"] for i in out_sessions if i["pin_verified"] is True],
            "scope": ("degenerate DH public keys (0, 1, p-1), static DH key reuse, zero/reused "
                      "nonces, optional --dh-private; no offline DH private-key search and no "
                      "AES key-unwrap of ENCR_SETTINGS"),
        },
    }


def format_pixie_text(res):
    lines = []
    for s in res["sessions"]:
        lines.append(f"session {s['id']}: ap={s['ap']} sta={s['sta']} msgs={','.join(s['messages'])} "
                     f"recoverable={'yes' if s['recoverable'] else 'no'} "
                     f"pin_verified={s['pin_verified']}")
        if s["findings"]:
            lines.append(f"  findings: {', '.join(s['findings'])}")
        if s.get("candidate_sources"):
            lines.append(f"  candidate secret sources: {', '.join(s['candidate_sources'])}")
        if s.get("hash_checks"):
            lines.append("  hash checks: " + " ".join(
                f"{k}={v}" for k, v in s["hash_checks"].items()))
            if s.get("secret_source"):
                lines.append(f"  secret source: {s['secret_source']}")
        if s.get("reason"):
            lines.append(f"  reason: {s['reason']}")
    if res["findings"]:
        lines.append("findings:")
        for f in res["findings"]:
            lines.append(f"  [{f['severity']}] {f['code']}: {f['detail']}")
    lines.append(f"summary: sessions={len(res['sessions'])} findings={len(res['findings'])} "
                 f"recoverable={'yes' if res['recoverable'] else 'no'} "
                 f"pin_verified={res['pin_verified']}")
    return "\n".join(lines) + "\n"


# -- CLI ---------------------------------------------------------------------------

def load_analyzer(args):
    if args.hex is not None:
        az = WscAnalyzer()
        az.feed_hex(parse_hex(args.hex, "--hex"), args.hex_kind)
        return az
    if not args.file:
        raise WscError("give a PCAP file (or -) or --hex")
    if args.file == "-":
        return analyze_pcap_stream(sys.stdin.buffer)
    try:
        with open_regular_input(args.file) as fh:
            return analyze_pcap_stream(fh)
    except WscError:
        raise
    except OSError as exc:
        raise WscError(f"cannot read input {args.file}: {exc.strerror or exc}")


def cmd_parse(args):
    az = load_analyzer(args)
    if args.json:
        print(json.dumps(az.report(), indent=2))
    else:
        text = format_parse_text(az)
        if args.out and args.out != "-":
            with open_regular_output(args.out, 0o600) as out:
                out.write(text)
            if not args.quiet:
                print(f"wrote {len(az.messages)} message(s) to {args.out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
    return 0


def cmd_pixie(args):
    az = load_analyzer(args)
    extra = {}
    for name in ("e_s1", "e_s2", "r_s1", "r_s2"):
        val = getattr(args, name, None)
        if val is not None:
            data = parse_hex(val, f"--{name.replace('_', '-')}")
            if len(data) != 16:
                raise WscError(f"--{name.replace('_', '-')} must be 16 bytes")
            extra[name] = data
    dh_private = None
    if args.dh_private:
        dh_private = parse_hex(args.dh_private, "--dh-private")
        if len(dh_private) < 1 or len(dh_private) > DH_LEN:
            raise WscError("--dh-private must be 1..192 bytes")
    res = pixie_analyze(az, pin=args.pin, device_password=parse_hex(args.device_password, "--device-password")
                        if args.device_password else None,
                        dh_private=dh_private, dh_role=args.dh_role, extra=extra)
    res["pcap"] = args.file if args.hex is None else None
    if args.out and args.out != "-":
        with open_regular_output(args.out, 0o600) as out:
            out.write(json.dumps(res, indent=2) + "\n")
        if not args.quiet:
            print(format_pixie_text(res).rstrip().splitlines()[-1], file=sys.stderr)
    elif args.json:
        print(json.dumps(res, indent=2))
    else:
        sys.stdout.write(format_pixie_text(res))
    return 0 if not (args.strict and not res["recoverable"]) else 1


def build_parser():
    p = argparse.ArgumentParser(
        description="WPS / WSC toolkit: parse messages, build frames, PIN checksum, Pixie Dust check")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_input(sp):
        sp.add_argument("file", nargs="?", help="PCAP (DLT 127/105), or - for stdin")
        sp.add_argument("--hex", help="hex input instead of a PCAP (frame, WSC IE, EAPOL or TLVs)")
        sp.add_argument("--hex-kind", choices=("auto", "frame", "ie", "tlv", "eapol"),
                        default="auto")

    sp = sub.add_parser("parse", help="parse WSC messages from a PCAP or hex input")
    add_input(sp)
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--out", metavar="FILE", help="write text report to FILE (0600, O_NOFOLLOW)")
    sp.add_argument("--quiet", action="store_true")
    sp.set_defaults(func=cmd_parse)

    bp = sub.add_parser("build", help="build a WSC message or frame")
    bp.add_argument("message", help="M1..M8, M2D or numeric message type")
    bp.add_argument("--transport", choices=("eapol", "data", "wsc-ie", "assoc-req"),
                    default="eapol")
    bp.add_argument("--out", metavar="FILE", help="write raw binary to FILE (0600, O_NOFOLLOW)")
    bp.add_argument("--json", action="store_true")
    bp.add_argument("--quiet", action="store_true")
    bp.add_argument("--ap-mac", default="02:00:00:00:00:01")
    bp.add_argument("--sta-mac", default="02:00:00:00:00:02")
    bp.add_argument("--enrollee-nonce", help="16 bytes hex (default zeros)")
    bp.add_argument("--registrar-nonce", help="16 bytes hex (default zeros)")
    bp.add_argument("--public-key", help="Enrollee DH public key hex (192 bytes; default zeros)")
    bp.add_argument("--public-key-r", help="Registrar DH public key hex (192 bytes; default zeros)")
    bp.add_argument("--uuid-e", help="16 bytes hex")
    bp.add_argument("--uuid-r", help="16 bytes hex")
    bp.add_argument("--e-hash1", help="32 bytes hex")
    bp.add_argument("--e-hash2", help="32 bytes hex")
    bp.add_argument("--r-hash1", help="32 bytes hex")
    bp.add_argument("--r-hash2", help="32 bytes hex")
    bp.add_argument("--e-s1", help="16 bytes hex; appended as plaintext attr 0x1016 on M5")
    bp.add_argument("--e-s2", help="16 bytes hex; appended as plaintext attr 0x1017 on M7")
    bp.add_argument("--r-s1", help="16 bytes hex; appended as plaintext attr 0x103f on M4")
    bp.add_argument("--r-s2", help="16 bytes hex; appended as plaintext attr 0x1040 on M6")
    bp.add_argument("--authenticator", help="8 bytes hex (default zeros)")
    bp.add_argument("--encr-settings", help="ENCR_SETTINGS bytes hex (default 16 zero bytes)")
    bp.add_argument("--ssid", help="SSID (M7 attr 0x1045 and assoc-req transport)")
    bp.add_argument("--eap-id", help="EAP identifier (default 1)")
    bp.add_argument("--eap-code", help="EAP code 1=Request, 2=Response (default auto)")
    bp.add_argument("--opcode", help="EAP-WSC opcode name (start/ack/nack/msg/done/frag-ack)")
    bp.add_argument("--flags", help="EAP-WSC flags byte (default 0)")
    bp.add_argument("--wsc-version", help="WSC Version attribute byte, hex (default 0x10)")
    bp.add_argument("--config-methods", default="0x0108", help="Config Methods u16 (default 0x0108: Display+Keypad)")
    bp.add_argument("--dev-password-id", default="0x0000", help="Device Password ID u16")
    bp.add_argument("--auth-type-flags", default="0x0020", help="Auth Type Flags u16")
    bp.add_argument("--encr-type-flags", default="0x0008", help="Encryption Type Flags u16")
    bp.add_argument("--manufacturer", help="Manufacturer string")
    bp.add_argument("--model-name", help="Model Name string")
    bp.add_argument("--model-number", help="Model Number string")
    bp.add_argument("--device-name", help="Device Name string")
    bp.add_argument("--primary-dev-type", help="Primary Device Type 8 bytes hex")
    bp.add_argument("--attr", action="append", metavar="TYPE=HEX",
                    help="override/append a TLV (repeatable), e.g. --attr 0x1047=0011..")
    bp.set_defaults(func=cmd_build)

    pp = sub.add_parser("pin-check", help="validate an 8-digit WPS PIN checksum")
    pp.add_argument("pin")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_pin_check)

    xp = sub.add_parser("pixie", help="offline Pixie Dust weakness check")
    add_input(xp)
    xp.add_argument("--json", action="store_true")
    xp.add_argument("--out", metavar="FILE", help="write JSON report to FILE (0600, O_NOFOLLOW)")
    xp.add_argument("--quiet", action="store_true")
    xp.add_argument("--pin", help="8-digit PIN to verify against visible WSC hashes")
    xp.add_argument("--device-password", help="raw device password hex (alternative to --pin)")
    xp.add_argument("--dh-private", help="known/guessed DH private key hex (1..192 bytes)")
    xp.add_argument("--dh-role", choices=("enrollee", "registrar"), default="enrollee",
                    help="whose private key --dh-private is (default enrollee)")
    xp.add_argument("--e-s1", help="E-S1 hex when not present in plaintext")
    xp.add_argument("--e-s2", help="E-S2 hex when not present in plaintext")
    xp.add_argument("--r-s1", help="R-S1 hex when not present in plaintext")
    xp.add_argument("--r-s2", help="R-S2 hex when not present in plaintext")
    xp.add_argument("--strict", action="store_true", help="exit 1 when nothing is recoverable")
    xp.set_defaults(func=cmd_pixie)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except WscError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
