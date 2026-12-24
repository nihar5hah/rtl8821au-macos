#!/usr/bin/env python3
"""Merge DLT 127 (IEEE 802.11 + radiotap) PCAP files in timestamp order.

Pure stdlib, offline. Reads classic PCAP inputs (little or big endian,
microsecond or nanosecond timestamps), validates that every input has
linktype 127, and writes one merged little-endian PCAP whose records are in
non-decreasing timestamp order. Radiotap headers and 802.11 frame bytes are
copied verbatim; only the per-record timestamp header is rewritten when the
input precision differs from the output precision.

Ties (and slightly out-of-order records inside one input) are ordered
deterministically by (timestamp, input index, packet index in that input).

Usage:
  t2u-pcap-merge.py [-o OUT.pcap] [--nano] [--stats] IN1.pcap IN2.pcap ...

  -o -        write the merged PCAP to stdout (default)
  --nano      write nanosecond timestamps (default: microsecond)
  --stats     print a JSON statistics object to stderr (never stdout)
"""

import argparse
import heapq
import json
import os
import struct
import sys

MAX_RECORD_LEN = 4 * 1024 * 1024
GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16

# file magic bytes -> (struct endianness, nanosecond resolution)
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

MAGIC_US_LE = 0xA1B2C3D4
MAGIC_NS_LE = 0xA1B23C4D


class MergeError(Exception):
    pass


def parse_global_header(raw, path):
    """Validate a 24-byte pcap global header and return its fields."""
    if len(raw) < GLOBAL_HEADER_LEN:
        raise MergeError(
            "%s: truncated pcap global header (%d of %d bytes)"
            % (path, len(raw), GLOBAL_HEADER_LEN)
        )
    magic = raw[:4]
    if magic not in PCAP_MAGICS:
        raise MergeError(
            "%s: unsupported pcap magic %s (expected classic pcap)" % (path, magic.hex())
        )
    endian, is_ns = PCAP_MAGICS[magic]
    _, major, minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
        endian + "IHHIIII", raw
    )
    if major != 2:
        raise MergeError("%s: unsupported pcap version %d.%d" % (path, major, minor))
    if linktype != 127:
        raise MergeError(
            "%s: linktype %d is not 127 (DLT_IEEE802_11_RADIO); "
            "only radiotap 802.11 captures can be merged" % (path, linktype)
        )
    return {
        "endian": endian,
        "is_ns": is_ns,
        "snaplen": snaplen,
        "linktype": linktype,
        "magic": magic.hex(),
    }


def convert_frac(frac, in_ns, out_ns):
    if in_ns == out_ns:
        return frac
    if in_ns and not out_ns:
        return frac // 1000
    return frac * 1000


def iter_records(fh, info, out_ns, file_idx, stats):
    """Yield ((ts_sec, ts_frac_out, file_idx, pkt_idx), raw_record_bytes).

    Stats records_read / truncated_tail / out_of_order are updated in place
    as the generator is consumed.  Each input is sorted by its merge key
    before yielding so slightly out-of-order records inside one capture are
    still merged correctly (a plain heapq.merge over unsorted per-file
    streams would hold back an earlier timestamp that follows a later one).
    """
    # ponytail: one input is buffered and sorted in memory; stream lazily if
    # multi-GB captures ever need merging.
    pending = []
    pkt_idx = 0
    prev_ts = None
    in_ns = info["is_ns"]
    endian = info["endian"]
    read = fh.read
    while True:
        head = read(RECORD_HEADER_LEN)
        if not head:
            break
        if len(head) < RECORD_HEADER_LEN:
            stats["truncated_tail"] += 1
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", head)
        if incl_len > MAX_RECORD_LEN:
            stats["truncated_tail"] += 1
            break
        payload = read(incl_len)
        if len(payload) < incl_len:
            stats["truncated_tail"] += 1
            break
        frac_out = convert_frac(ts_frac, in_ns, out_ns)
        cur_ts = (ts_sec, frac_out)
        if prev_ts is not None and cur_ts < prev_ts:
            stats["out_of_order"] += 1
        prev_ts = cur_ts
        if stats["min_ts"] is None or cur_ts < tuple(stats["min_ts"]):
            stats["min_ts"] = list(cur_ts)
        if stats["max_ts"] is None or cur_ts > tuple(stats["max_ts"]):
            stats["max_ts"] = list(cur_ts)
        stats["records_read"] += 1
        out_head = struct.pack("<IIII", ts_sec, frac_out, incl_len, orig_len)
        pending.append(((ts_sec, frac_out, file_idx, pkt_idx), out_head + payload))
        pkt_idx += 1
    pending.sort(key=lambda item: item[0])
    for item in pending:
        yield item


def check_inputs(inputs):
    """Validate all input headers without writing any output."""
    for path in inputs:
        try:
            with open(path, "rb") as fh:
                raw = fh.read(GLOBAL_HEADER_LEN)
        except OSError as exc:
            raise MergeError("cannot open %s: %s" % (path, exc.strerror or exc))
        parse_global_header(raw, path)


def merge(inputs, out_fh, out_ns):
    """Merge input paths into out_fh. Returns the stats dict."""
    handles = []
    infos = []
    try:
        # Validate every input before writing a single byte of output.
        for path in inputs:
            try:
                fh = open(path, "rb")
            except OSError as exc:
                raise MergeError("cannot open %s: %s" % (path, exc.strerror or exc))
            handles.append(fh)
            try:
                raw = fh.read(GLOBAL_HEADER_LEN)
            except OSError as exc:
                raise MergeError("cannot read %s: %s" % (path, exc.strerror or exc))
            infos.append(parse_global_header(raw, path))

        snaplen = max([inf["snaplen"] for inf in infos] + [0]) or 65535
        stats_inputs = []
        for path, info in zip(inputs, infos):
            stats_inputs.append(
                {
                    "path": path,
                    "magic": info["magic"],
                    "endian": "little" if info["endian"] == "<" else "big",
                    "resolution": "nanosecond" if info["is_ns"] else "microsecond",
                    "linktype": info["linktype"],
                    "snaplen": info["snaplen"],
                    "records_read": 0,
                    "records_merged": 0,
                    "truncated_tail": 0,
                    "out_of_order": 0,
                    "min_ts": None,
                    "max_ts": None,
                }
            )

        magic_out = MAGIC_NS_LE if out_ns else MAGIC_US_LE
        out_fh.write(struct.pack("<IHHIIII", magic_out, 2, 4, 0, 0, snaplen, 127))

        gens = [
            iter_records(fh, info, out_ns, idx, stats_inputs[idx])
            for idx, (fh, info) in enumerate(zip(handles, infos))
        ]
        merged = 0
        for key, raw_record in heapq.merge(*gens):
            out_fh.write(raw_record)
            stats_inputs[key[2]]["records_merged"] += 1
            merged += 1
        out_fh.flush()
    finally:
        for fh in handles:
            try:
                fh.close()
            except OSError:
                pass

    return {
        "tool": "t2u-pcap-merge",
        "nano": bool(out_ns),
        "input_count": len(inputs),
        "records_read": sum(s["records_read"] for s in stats_inputs),
        "records_merged": merged,
        "truncated_tail": sum(s["truncated_tail"] for s in stats_inputs),
        "out_of_order": sum(s["out_of_order"] for s in stats_inputs),
        "inputs": stats_inputs,
    }


def build_parser():
    p = argparse.ArgumentParser(
        prog="t2u-pcap-merge",
        description=(
            "Merge two or more DLT 127 radiotap PCAP files into one "
            "timestamp-ordered PCAP. Inputs may be little/big endian and "
            "microsecond/nanosecond; output is little-endian and records "
            "are emitted in non-decreasing timestamp order."
        ),
        epilog=(
            "examples:\n"
            "  t2u-pcap-merge.py -o merged.pcap ch1.pcap ch6.pcap ch11.pcap\n"
            "  t2u-pcap-merge.py --nano --stats a.pcap b.pcap > merged.pcap\n"
            "  nc host 9000 | t2u-pcap-merge.py --stats - out.pcap > /dev/null\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-o", "--output", default="-", metavar="PATH",
                   help="output PCAP path ('-' or omitted = stdout)")
    p.add_argument("--nano", action="store_true",
                   help="write nanosecond timestamps (default: microseconds)")
    p.add_argument("--stats", action="store_true",
                   help="print JSON merge statistics to stderr")
    p.add_argument("inputs", nargs="+", metavar="INPUT.pcap",
                   help="DLT 127 PCAP files to merge")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    out_fh = None
    close_out = False
    try:
        # Reject bad inputs before creating/truncating an output file.
        check_inputs(args.inputs)
        if args.output == "-":
            out_fh = sys.stdout.buffer
        else:
            try:
                out_fh = open(args.output, "wb")
            except OSError as exc:
                raise MergeError(
                    "cannot open output %s: %s" % (args.output, exc.strerror or exc)
                )
            close_out = True
        stats = merge(args.inputs, out_fh, args.nano)
        if close_out:
            out_fh.close()
            close_out = False
        else:
            out_fh.flush()
        if args.stats:
            stats["output"] = args.output
            sys.stderr.write(json.dumps(stats, sort_keys=True) + "\n")
            sys.stderr.flush()
        return 0
    except BrokenPipeError:
        # Downstream consumer closed the pipe (e.g. `| head`); not an error.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return 0
    except MergeError as exc:
        sys.stderr.write("t2u-pcap-merge: error: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("t2u-pcap-merge: error: %s\n" % exc)
        return 2
    finally:
        if close_out and out_fh is not None:
            try:
                out_fh.close()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
