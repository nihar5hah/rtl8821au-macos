#!/usr/bin/env python3
"""Convert classic t2u DLT 127 PCAPs to PCAPNG with optional Decryption Secrets Block.

Stdlib-only, offline utility. Converts classic PCAP files (little or big endian,
microsecond or nanosecond timestamps, linktype 127 Radiotap) into standards-
compliant PCAPNG:
  - Section Header Block (SHB, 0x0a0d0d0a)
  - Interface Description Block (IDB, 0x00000001, LinkType 127, if_tsresol)
  - Optional Decryption Secrets Block (DSB, 0x0000000a)
  - Enhanced Packet Blocks (EPB, 0x00000006)

DSB Secrets Type note:
  IETF PCAPNG / Wireshark wiretap/secrets-types.h defines:
    0x544c534b ("TLSK") TLS Key Log (NSS format)
    0x5353484b ("SSHK") SSH Key Log
    0x57474b4c ("WGKL") WireGuard Key Log
    0x5a4e574b ("ZNWK") Zigbee Network Key
    0x5a415053 ("ZAPS") Zigbee APS Key
    0x55414b4c ("UAKL") OPC UA Key Log
    0x45535053 ("ESPS") IPsec ESP SA Keys
    0x4b524235 ("KRB5") Kerberos Key Log
  There is currently no officially registered IETF/Wireshark SECRETS_TYPE_*
  constant for IEEE 802.11 / Wi-Fi keylogs (Wireshark loads 802.11 keys from
  its 80211_keys UAT file). This tool defaults to 0x57494649 ("WIFI") as a
  custom/experimental DSB Secrets Type for own-session 80211_keys lines. Both
  tcpdump and Wireshark safely skip unrecognized DSB types. Use --secrets-type
  to select tls/ssh/wg/wifi or an explicit 0xHEX uint32.

Never prints secret key material to stdout or stderr. Output files containing
a DSB are written with mode 0600 (O_NOFOLLOW | O_NONBLOCK + S_ISREG check).
"""

import argparse
import contextlib
import errno
import fcntl
import json
import os
import re
import stat
import struct
import sys
import tempfile

BLOCK_SHB = 0x0A0D0D0A
BLOCK_IDB = 0x00000001
BLOCK_EPB = 0x00000006
BLOCK_DSB = 0x0000000A

BYTE_ORDER_MAGIC = 0x1A2B3C4D
OPT_ENDOFOPT = 0
OPT_COMMENT = 1
OPT_IF_NAME = 2
OPT_IF_TSRESOL = 9
OPT_SHB_USERAPPL = 4

SECRETS_TYPE_WIFI = 0x57494649  # "WIFI" (custom/experimental; not yet IETF-registered)
SECRETS_TYPE_TLS = 0x544C534B   # "TLSK" (official)
SECRETS_TYPE_SSH = 0x5353484B   # "SSHK" (official)
SECRETS_TYPE_WG = 0x57474B4C    # "WGKL" (official)

KNOWN_SECRETS_TYPES = {
    "wifi": SECRETS_TYPE_WIFI,
    "tls": SECRETS_TYPE_TLS,
    "ssh": SECRETS_TYPE_SSH,
    "wg": SECRETS_TYPE_WG,
}

SECRETS_TYPE_NAMES = {
    SECRETS_TYPE_WIFI: "WIFI (experimental 802.11 keylog; not IETF-registered)",
    SECRETS_TYPE_TLS: "TLSK (TLS Key Log)",
    SECRETS_TYPE_SSH: "SSHK (SSH Key Log)",
    SECRETS_TYPE_WG: "WGKL (WireGuard Key Log)",
    0x5A4E574B: "ZNWK (Zigbee NWK Key)",
    0x5A415053: "ZAPS (Zigbee APS Key)",
    0x55414B4C: "UAKL (OPC UA Key Log)",
    0x45535053: "ESPS (IPsec ESP SA Keys)",
    0x4B524235: "KRB5 (Kerberos Key Log)",
}

BLOCK_NAMES = {
    BLOCK_SHB: "SHB",
    BLOCK_IDB: "IDB",
    BLOCK_EPB: "EPB",
    BLOCK_DSB: "DSB",
}

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

MAX_PACKET_LEN = 4 * 1024 * 1024
MAX_KEYLOG_BYTES = 4 * 1024 * 1024
MAX_BLOCK_LEN = 16 * 1024 * 1024
MAX_INSPECT_BLOCKS = 4096
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
WPA_PSK_RE = re.compile(r'^"wpa-psk","([0-9a-fA-F]{64})"$')
# Matches quoted Wireshark UAT wpa-pwd line allowing \" or \\ escapes inside value.
WPA_PWD_RE = re.compile(r'^"wpa-pwd","((?:\\.|[^"\\])+)"$')


class ToolError(Exception):
    pass


def pad4(data):
    rem = len(data) & 3
    return data if rem == 0 else data + (b"\x00" * (4 - rem))


def encode_options(options):
    """Encode list of (code, raw_bytes) options, appending opt_endofopt if non-empty."""
    if not options:
        return b""
    parts = []
    for code, value in options:
        if len(value) > 0xFFFF:
            raise ToolError(f"PCAPNG option {code} too long ({len(value)} > 65535 bytes)")
        parts.append(struct.pack("<HH", code, len(value)))
        parts.append(pad4(value))
    parts.append(struct.pack("<HH", OPT_ENDOFOPT, 0))
    return b"".join(parts)


def wrap_block(block_type, body):
    """Wrap body in a 32-bit aligned PCAPNG block with leading and trailing total length."""
    padded = pad4(body)
    total_len = 12 + len(padded)
    return struct.pack("<II", block_type, total_len) + padded + struct.pack("<I", total_len)


def build_shb(comment=None, userappl="t2u-pcapng-dsb"):
    options = []
    if comment:
        options.append((OPT_COMMENT, comment.encode("utf-8")))
    if userappl:
        options.append((OPT_SHB_USERAPPL, userappl.encode("utf-8")))
    body = struct.pack("<IHHq", BYTE_ORDER_MAGIC, 1, 0, -1) + encode_options(options)
    return wrap_block(BLOCK_SHB, body)


def build_idb(linktype=127, snaplen=65535, is_ns=False, if_name="t2u-radiotap"):
    options = []
    if if_name:
        options.append((OPT_IF_NAME, if_name.encode("utf-8")))
    options.append((OPT_IF_TSRESOL, bytes([9 if is_ns else 6])))
    body = struct.pack("<HHI", linktype, 0, snaplen or 65535) + encode_options(options)
    return wrap_block(BLOCK_IDB, body)


def build_dsb(secrets_type, secrets_bytes, comment=None):
    options = []
    if comment:
        options.append((OPT_COMMENT, comment.encode("utf-8")))
    body = (
        struct.pack("<II", secrets_type, len(secrets_bytes))
        + pad4(secrets_bytes)
        + encode_options(options)
    )
    return wrap_block(BLOCK_DSB, body)


def build_epb(interface_id, ts_sec, ts_frac, is_ns, payload, orig_len=None):
    if orig_len is None:
        orig_len = len(payload)
    scale = 1_000_000_000 if is_ns else 1_000_000
    ts_total = ts_sec * scale + ts_frac
    ts_high = (ts_total >> 32) & 0xFFFFFFFF
    ts_low = ts_total & 0xFFFFFFFF
    body = (
        struct.pack("<IIIII", interface_id, ts_high, ts_low, len(payload), orig_len)
        + pad4(payload)
    )
    return wrap_block(BLOCK_EPB, body)


@contextlib.contextmanager
def open_regular_output_atomic(path, mode):
    """Write regular output atomically via temp file + os.replace to prevent input truncation."""
    if not path or path == "-":
        raise ToolError("invalid output file path")
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ToolError(f"refusing symlink output path: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ToolError(f"refusing non-regular output path: {path}")
    parent = os.path.dirname(os.path.abspath(path)) or "."
    if not os.path.isdir(parent):
        raise ToolError(f"parent directory does not exist: {parent}")
    fd, tmp = tempfile.mkstemp(dir=parent, suffix=".tmp")
    fh = None
    try:
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "wb")
        fd = -1
        yield fh
        fh.flush()
        os.fsync(fh.fileno())
        fh.close()
        fh = None
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ToolError(f"refusing non-regular output path: {path}")
        os.replace(tmp, path)
        tmp = None
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None and os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def open_regular_output(path, mode):
    """Open regular output file safely with O_NOFOLLOW | O_NONBLOCK and exact mode."""
    if not path or path == "-":
        raise ToolError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ToolError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise ToolError(f"refusing non-regular output path (FIFO/device): {path}")
        raise ToolError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ToolError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "wb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def open_regular_input(path):
    """Open a regular input file safely, refusing symlinks and FIFOs."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ToolError(f"refusing symlink input path: {path}")
        raise ToolError(f"cannot open input {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ToolError(f"refusing non-regular input path: {path}")
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_regular_input(path, max_bytes=None):
    """Read a regular file safely, refusing symlinks and FIFOs."""
    with open_regular_input(path) as fh:
        if max_bytes is not None:
            st = os.fstat(fh.fileno())
            if st.st_size > max_bytes:
                raise ToolError(f"input file too large ({st.st_size} > {max_bytes} bytes): {path}")
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ToolError(f"input file exceeded limit ({max_bytes} bytes): {path}")
            return data
        return fh.read()


def parse_secrets_type(spec):
    low = spec.strip().lower()
    if low in KNOWN_SECRETS_TYPES:
        return KNOWN_SECRETS_TYPES[low]
    try:
        val = int(low, 0)
    except ValueError:
        raise ToolError(
            f"unknown --secrets-type {spec!r} (expected wifi, tls, ssh, wg, or 0xHEX)"
        )
    if not (0 <= val <= 0xFFFFFFFF):
        raise ToolError(f"--secrets-type out of uint32 range: {spec!r}")
    return val


def load_keylog(path, secrets_type):
    """Read and validate keylog file. Never includes secret content in exceptions."""
    raw = read_regular_input(path, MAX_KEYLOG_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ToolError(f"keylog is not valid UTF-8: {path}")
    if secrets_type != SECRETS_TYPE_WIFI:
        if not text.strip():
            raise ToolError(f"keylog is empty: {path}")
        return text.encode("utf-8") if text.endswith("\n") else (text + "\n").encode("utf-8")

    normalized = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if WPA_PSK_RE.match(line):
            normalized.append(line)
        elif HEX64_RE.match(line):
            normalized.append(f'"wpa-psk","{line.lower()}"')
        elif WPA_PWD_RE.match(line):
            normalized.append(line)
        else:
            # Never echo secret material into error messages.
            raise ToolError(
                f"invalid Wi-Fi keylog entry at {path}:{lineno} "
                '(expected "wpa-psk","<64 hex>", bare 64-hex PMK, or "wpa-pwd","<passphrase[:ssid]>")'
            )
    if not normalized:
        raise ToolError(f"no valid keylog entries found in {path}")
    return ("\n".join(normalized) + "\n").encode("utf-8")


def convert_pcap_to_pcapng(in_fh, out_fh, keylog_bytes=None, secrets_type=SECRETS_TYPE_WIFI,
                           keylog_comment=None, shb_comment=None):
    """Convert classic DLT 127 PCAP stream to PCAPNG stream; return stats dict."""
    gh = in_fh.read(24)
    if len(gh) < 24:
        raise ToolError("truncated classic PCAP global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise ToolError(f"unsupported classic PCAP magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _, major, minor, _tz, _sf, snaplen, linktype = struct.unpack(endian + "IHHIIII", gh)
    if major != 2:
        raise ToolError(f"unsupported PCAP version {major}.{minor}")
    if linktype != 127:
        raise ToolError(f"unsupported PCAP linktype {linktype} (expected 127 DLT_IEEE802_11_RADIO)")

    out_fh.write(build_shb(comment=shb_comment))
    out_fh.write(build_idb(linktype=127, snaplen=snaplen or 65535, is_ns=is_ns))
    has_dsb = keylog_bytes is not None
    if has_dsb:
        out_fh.write(build_dsb(secrets_type, keylog_bytes, comment=keylog_comment))

    packets = 0
    truncated = 0
    limit = 1_000_000_000 if is_ns else 1_000_000
    while True:
        rh = in_fh.read(16)
        if not rh:
            break
        if len(rh) < 16:
            truncated += 1
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", rh)
        if incl_len > MAX_PACKET_LEN:
            truncated += 1
            break
        payload = in_fh.read(incl_len)
        if len(payload) < incl_len:
            truncated += 1
            break
        if ts_frac >= limit:
            ts_sec += ts_frac // limit
            ts_frac %= limit
        out_fh.write(build_epb(0, ts_sec, ts_frac, is_ns, payload, orig_len))
        packets += 1
    out_fh.flush()
    return {
        "packets": packets,
        "truncated_tail": truncated,
        "resolution": "nanosecond" if is_ns else "microsecond",
        "linktype": linktype,
        "dsb_written": has_dsb,
        "dsb_secrets_type": f"0x{secrets_type:08x}" if has_dsb else None,
        "dsb_secrets_bytes": len(keylog_bytes) if has_dsb else 0,
    }


def parse_options(data, endian):
    """Parse PCAPNG option list into list of (code, raw_bytes)."""
    opts = []
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        code, length = struct.unpack_from(endian + "HH", data, pos)
        pos += 4
        if code == OPT_ENDOFOPT:
            break
        if pos + length > n:
            raise ToolError(f"truncated PCAPNG option {code} (need {length} bytes)")
        opts.append((code, data[pos:pos + length]))
        pos += (length + 3) & ~3
    return opts


def inspect_pcapng(in_fh):
    """Parse and validate PCAPNG blocks. Never exposes raw DSB secret bytes."""
    blocks = []
    block_count = 0
    endian = "<"
    shb_count = 0
    idb_count = 0
    section_idb_id = 0
    dsb_count = 0
    epb_count = 0
    offset = 0
    ts_meta = {}

    while True:
        hdr = in_fh.read(8)
        if not hdr:
            break
        if len(hdr) < 8:
            raise ToolError(f"truncated PCAPNG block header at offset {offset}")
        # SHB block type is palindromic (0x0a0d0d0a) so endianness comes from its magic.
        btype_le = struct.unpack("<I", hdr[:4])[0]
        if btype_le == BLOCK_SHB:
            magic_bytes = in_fh.read(4)
            if len(magic_bytes) < 4:
                raise ToolError(f"truncated SHB byte-order magic at offset {offset}")
            if magic_bytes == struct.pack("<I", BYTE_ORDER_MAGIC):
                endian = "<"
            elif magic_bytes == struct.pack(">I", BYTE_ORDER_MAGIC):
                endian = ">"
            else:
                raise ToolError(f"invalid SHB byte-order magic {magic_bytes.hex()} at offset {offset}")
            btype = BLOCK_SHB
            total_len = struct.unpack(endian + "I", hdr[4:8])[0]
            if total_len < 28 or (total_len & 3) or total_len > MAX_BLOCK_LEN:
                raise ToolError(f"invalid SHB total_len={total_len} at offset {offset}")
            rest = in_fh.read(total_len - 12)
            if len(rest) < total_len - 12:
                raise ToolError(f"truncated SHB body at offset {offset}")
            body = magic_bytes + rest[:-4]
            trail_len = struct.unpack(endian + "I", rest[-4:])[0]
        else:
            btype, total_len = struct.unpack(endian + "II", hdr)
            if total_len < 12 or (total_len & 3) or total_len > MAX_BLOCK_LEN:
                raise ToolError(f"invalid block total_len={total_len} for 0x{btype:08x} at offset {offset}")
            rest = in_fh.read(total_len - 8)
            if len(rest) < total_len - 8:
                raise ToolError(f"truncated block 0x{btype:08x} at offset {offset}")
            body = rest[:-4]
            trail_len = struct.unpack(endian + "I", rest[-4:])[0]

        if trail_len != total_len:
            raise ToolError(
                f"mismatched trailing block length ({trail_len} != {total_len}) "
                f"for 0x{btype:08x} at offset {offset}"
            )

        info = {
            "index": block_count,
            "offset": offset,
            "type": f"0x{btype:08x}",
            "name": BLOCK_NAMES.get(btype, "UNKNOWN"),
            "total_len": total_len,
        }

        if btype == BLOCK_SHB:
            shb_count += 1
            section_idb_id = 0
            ts_meta = {}
            _, major, minor, sec_len = struct.unpack_from(endian + "IHHq", body, 0)
            opts = parse_options(body[16:], endian)
            info["endian"] = "little" if endian == "<" else "big"
            info["version"] = f"{major}.{minor}"
            info["section_length"] = sec_len
            for code, val in opts:
                if code == OPT_COMMENT:
                    info["comment"] = val.decode("utf-8", errors="replace")
                elif code == OPT_SHB_USERAPPL:
                    info["userappl"] = val.decode("utf-8", errors="replace")
        elif btype == BLOCK_IDB:
            if len(body) < 8:
                raise ToolError(f"truncated IDB at offset {offset}")
            linktype, _res, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            opts = parse_options(body[8:], endian)
            tsresol = 6
            info["interface_id"] = section_idb_id
            info["linktype"] = linktype
            info["snaplen"] = snaplen
            for code, val in opts:
                if code == OPT_IF_NAME:
                    info["if_name"] = val.decode("utf-8", errors="replace")
                elif code == OPT_IF_TSRESOL and len(val) == 1:
                    tsresol = val[0]
                elif code == OPT_COMMENT:
                    info["comment"] = val.decode("utf-8", errors="replace")
            info["tsresol"] = tsresol
            scale = 10 ** tsresol if (tsresol & 0x80) == 0 else 2 ** (tsresol & 0x7F)
            ts_meta[section_idb_id] = (scale, tsresol)
            section_idb_id += 1
            idb_count += 1
        elif btype == BLOCK_DSB:
            dsb_count += 1
            if len(body) < 8:
                raise ToolError(f"truncated DSB at offset {offset}")
            stype, slen = struct.unpack_from(endian + "II", body, 0)
            padded_slen = (slen + 3) & ~3
            if 8 + padded_slen > len(body):
                raise ToolError(f"truncated DSB secrets payload at offset {offset}")
            raw_secrets = body[8:8 + slen]
            opts = parse_options(body[8 + padded_slen:], endian)
            info["secrets_type"] = f"0x{stype:08x}"
            info["secrets_type_name"] = SECRETS_TYPE_NAMES.get(stype, "unknown")
            info["secrets_length"] = slen
            info["entry_lines"] = sum(1 for ln in raw_secrets.splitlines() if ln.strip())
            info["secrets_redacted"] = True
            for code, val in opts:
                if code == OPT_COMMENT:
                    info["comment"] = val.decode("utf-8", errors="replace")
        elif btype == BLOCK_EPB:
            epb_count += 1
            if len(body) < 20:
                raise ToolError(f"truncated EPB at offset {offset}")
            iface_id, ts_hi, ts_lo, caplen, origlen = struct.unpack_from(endian + "IIIII", body, 0)
            padded_cap = (caplen + 3) & ~3
            if 20 + padded_cap > len(body):
                raise ToolError(f"truncated EPB packet data at offset {offset}")
            scale, resol = ts_meta.get(iface_id, (1_000_000, 6))
            ts_raw = (ts_hi << 32) | ts_lo
            sec, rem = divmod(ts_raw, scale)
            if (resol & 0x80) == 0:
                ts_str = f"{sec}.{rem:0{resol}d}" if resol > 0 else f"{sec}"
                nsec = rem if resol == 9 else (rem * 1_000_000_000) // scale
            else:
                nsec = (rem * 1_000_000_000) // scale
                ts_str = f"{sec}.{nsec:09d}"
            info["interface_id"] = iface_id
            info["timestamp"] = round(sec + rem / scale, 9)
            info["timestamp_sec"] = sec
            info["timestamp_nsec"] = nsec
            info["timestamp_str"] = ts_str
            info["caplen"] = caplen
            info["origlen"] = origlen

        block_count += 1
        if len(blocks) < MAX_INSPECT_BLOCKS:
            blocks.append(info)
        offset += total_len

    if shb_count == 0:
        raise ToolError("not a valid PCAPNG file (no Section Header Block found)")

    return {
        "valid": True,
        "bytes": offset,
        "block_count": block_count,
        "blocks_truncated": block_count > len(blocks),
        "shb_count": shb_count,
        "idb_count": idb_count,
        "dsb_count": dsb_count,
        "epb_count": epb_count,
        "blocks": blocks,
    }


def build_parser():
    p = argparse.ArgumentParser(
        description="Convert classic DLT 127 PCAP to PCAPNG with optional Decryption Secrets Block."
    )
    p.add_argument("input", nargs="?", help="classic PCAP input path (or - for stdin)")
    p.add_argument("-o", "--output", help="PCAPNG output path (mode 0600 when --keylog is set)")
    p.add_argument("--keylog", help="own-session keylog file to embed in DSB")
    p.add_argument(
        "--secrets-type",
        default="wifi",
        help="DSB secrets type: wifi (0x57494649, default), tls (0x544c534b), ssh, wg, or 0xHEX",
    )
    p.add_argument("--keylog-comment", help="opt_comment string attached to the DSB")
    p.add_argument("--comment", help="opt_comment string attached to the SHB")
    p.add_argument("--inspect", metavar="FILE", help="inspect and verify a PCAPNG file")
    p.add_argument("--json", action="store_true", help="emit JSON output for --inspect or summary")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.inspect:
            with open_regular_input(args.inspect) as in_fh:
                report = inspect_pcapng(in_fh)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(
                    f"PCAPNG valid: bytes={report['bytes']} blocks={report['block_count']} "
                    f"SHB={report['shb_count']} IDB={report['idb_count']} "
                    f"DSB={report['dsb_count']} EPB={report['epb_count']}"
                )
                for b in report["blocks"]:
                    extra = ""
                    if b["name"] == "SHB":
                        extra = f" endian={b['endian']} v{b['version']}"
                        if "userappl" in b:
                            extra += f" userappl={b['userappl']!r}"
                    elif b["name"] == "IDB":
                        resol = b["tsresol"]
                        resol_str = f"2^-{resol & 0x7F}" if (resol & 0x80) else f"10^-{resol}"
                        extra = (
                            f" linktype={b['linktype']} snaplen={b['snaplen']} "
                            f"tsresol={resol_str}"
                        )
                    elif b["name"] == "DSB":
                        extra = (
                            f" secrets_type={b['secrets_type']} ({b['secrets_type_name']}) "
                            f"secrets_len={b['secrets_length']} lines={b['entry_lines']} [redacted]"
                        )
                    elif b["name"] == "EPB":
                        extra = (
                            f" iface={b['interface_id']} ts={b['timestamp_str']} "
                            f"cap={b['caplen']} orig={b['origlen']}"
                        )
                    if "comment" in b:
                        extra += f" comment={b['comment']!r}"
                    print(f"  [{b['index']}] {b['name']} ({b['type']}) len={b['total_len']} off={b['offset']}{extra}")
            return 0

        if not args.input or not args.output:
            raise ToolError("input PCAP and -o/--output PCAPNG are required (or use --inspect)")

        secrets_type = parse_secrets_type(args.secrets_type)
        keylog_bytes = load_keylog(args.keylog, secrets_type) if args.keylog else None
        out_mode = 0o600 if keylog_bytes is not None else 0o644

        if args.input == "-":
            in_ctx = None
            in_fh = sys.stdin.buffer
        else:
            in_ctx = open_regular_input(args.input)
            in_fh = in_ctx

        try:
            with open_regular_output_atomic(args.output, out_mode) as out_fh:
                stats = convert_pcap_to_pcapng(
                    in_fh,
                    out_fh,
                    keylog_bytes=keylog_bytes,
                    secrets_type=secrets_type,
                    keylog_comment=args.keylog_comment,
                    shb_comment=args.comment,
                )
        finally:
            if in_ctx is not None:
                in_ctx.close()

        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            dsb_note = (
                f" DSB={stats['dsb_secrets_type']} ({stats['dsb_secrets_bytes']} bytes, mode 0600)"
                if stats["dsb_written"]
                else " DSB=none"
            )
            print(
                f"wrote {args.output}: packets={stats['packets']} "
                f"truncated={stats['truncated_tail']} res={stats['resolution']}{dsb_note}"
            )
        return 0
    except ToolError as exc:
        print(f"t2u-pcapng-dsb: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"t2u-pcapng-dsb: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
