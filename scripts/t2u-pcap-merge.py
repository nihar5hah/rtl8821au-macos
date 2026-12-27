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
import errno
import fcntl
import heapq
import json
import os
import stat
import struct
import sys
import tempfile

MAX_RECORD_LEN = 4 * 1024 * 1024
RUN_MAX_BYTES = 32 * 1024 * 1024
GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16
SPILL_HEADER_STRUCT = struct.Struct("<IIQQI")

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
    limit = 1_000_000_000 if in_ns else 1_000_000
    if frac < 0 or frac >= limit:
        raise MergeError("timestamp fraction %d out of range [0, %d)" % (frac, limit))
    if in_ns == out_ns:
        return frac
    if in_ns and not out_ns:
        return frac // 1000
    return frac * 1000


def _spill_run(run):
    run.sort(key=lambda item: item[0])
    tf = tempfile.TemporaryFile()
    for (ts_sec, frac_out, file_idx, pkt_idx), raw_rec in run:
        tf.write(SPILL_HEADER_STRUCT.pack(ts_sec, frac_out, file_idx, pkt_idx, len(raw_rec)))
        tf.write(raw_rec)
    tf.flush()
    tf.seek(0)
    return tf


def _iter_spilled_run(tf):
    try:
        while True:
            hdr = tf.read(SPILL_HEADER_STRUCT.size)
            if not hdr:
                break
            ts_sec, frac_out, file_idx, pkt_idx, rec_len = SPILL_HEADER_STRUCT.unpack(hdr)
            raw_rec = tf.read(rec_len)
            if len(raw_rec) < rec_len:
                raise MergeError("corrupt temporary merge run")
            yield ((ts_sec, frac_out, file_idx, pkt_idx), raw_rec)
    finally:
        tf.close()


def iter_records(fh, info, out_ns, file_idx, stats, run_max_bytes=RUN_MAX_BYTES):
    """Yield ((ts_sec, ts_frac_out, file_idx, pkt_idx), raw_record_bytes).

    Stats records_read / truncated_tail / out_of_order are updated in place
    as the generator is consumed.  Each input is sorted by its merge key
    before yielding so out-of-order records inside one capture are still
    merged correctly; runs larger than run_max_bytes spill to temp files.
    """
    pending = []
    pending_bytes = 0
    spilled = []
    pkt_idx = 0
    prev_ts = None
    in_ns = info["is_ns"]
    endian = info["endian"]
    read = fh.read
    try:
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
            frac_limit = 1_000_000_000 if in_ns else 1_000_000
            if ts_frac >= frac_limit:
                ts_sec += ts_frac // frac_limit
                ts_frac %= frac_limit
                if ts_sec > 0xFFFFFFFF:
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
            raw_rec = struct.pack("<IIII", ts_sec, frac_out, incl_len, orig_len) + payload
            pending.append(((ts_sec, frac_out, file_idx, pkt_idx), raw_rec))
            pending_bytes += len(raw_rec)
            pkt_idx += 1
            if pending_bytes >= run_max_bytes:
                spilled.append(_spill_run(pending))
                pending.clear()
                pending_bytes = 0
        pending.sort(key=lambda item: item[0])
        if not spilled:
            for item in pending:
                yield item
            return
        if pending:
            spilled.append(_spill_run(pending))
            pending.clear()
        run_iters = [_iter_spilled_run(tf) for tf in spilled]
        for item in heapq.merge(*run_iters):
            yield item
    finally:
        for tf in spilled:
            try:
                tf.close()
            except OSError:
                pass


def open_inputs(inputs):
    """Open and validate every input header once. Returns [(fh, info, should_close)]."""
    opened = []
    seen_stdin = False
    try:
        for path in inputs:
            if path == "-":
                if seen_stdin:
                    raise MergeError("stdin '-' may only be specified once")
                seen_stdin = True
                fh = sys.stdin.buffer
                should_close = False
            else:
                try:
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                    if hasattr(os, "O_CLOEXEC"):
                        flags |= os.O_CLOEXEC
                    fd = os.open(path, flags)
                    try:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            raise MergeError("refusing non-regular input %s" % path)
                        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
                        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
                        fh = os.fdopen(fd, "rb")
                    except Exception:
                        os.close(fd)
                        raise
                except OSError as exc:
                    raise MergeError("cannot open %s: %s" % (path, exc.strerror or exc))
                should_close = True
            try:
                raw = fh.read(GLOBAL_HEADER_LEN)
            except OSError as exc:
                if should_close:
                    fh.close()
                raise MergeError("cannot read %s: %s" % (path, exc.strerror or exc))
            if should_close:
                opened.append((fh, None, True))
                info = parse_global_header(raw, path)
                opened[-1] = (fh, info, True)
            else:
                info = parse_global_header(raw, "<stdin>")
                opened.append((fh, info, False))
    except Exception:
        close_opened(opened)
        raise
    return opened


def close_opened(opened):
    for fh, _info, should_close in opened:
        if should_close:
            try:
                fh.close()
            except OSError:
                pass


def merge(inputs, out_fh, out_ns, opened=None):
    """Merge input paths (or pre-opened handles) into out_fh. Returns the stats dict."""
    owns_handles = opened is None
    if owns_handles:
        opened = open_inputs(inputs)
    try:
        handles = [item[0] for item in opened]
        infos = [item[1] for item in opened]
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
        if owns_handles:
            close_opened(opened)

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
    opened = []
    out_fh = None
    close_out = False
    tmp_path = None
    try:
        # Open and validate every input once before creating/replacing output.
        opened = open_inputs(args.inputs)
        if args.output == "-":
            out_fh = sys.stdout.buffer
        else:
            if os.path.lexists(args.output):
                st = os.lstat(args.output)
                if stat.S_ISLNK(st.st_mode):
                    raise MergeError("refusing symlink output %s" % args.output)
                if not stat.S_ISREG(st.st_mode):
                    raise MergeError("refusing non-regular output %s" % args.output)
            parent = os.path.dirname(os.path.abspath(args.output)) or "."
            try:
                fd, tmp_path = tempfile.mkstemp(dir=parent, suffix=".tmp")
            except OSError as exc:
                raise MergeError(
                    "cannot open output %s: %s" % (args.output, exc.strerror or exc)
                )
            try:
                # Respect the caller's umask (mkstemp creates 0600; do not force 0644).
                old_umask = os.umask(0)
                os.umask(old_umask)
                os.fchmod(fd, 0o666 & ~old_umask)
                out_fh = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
            close_out = True
        stats = merge(args.inputs, out_fh, args.nano, opened=opened)
        if close_out:
            os.fsync(out_fh.fileno())
            out_fh.close()
            close_out = False
            close_opened(opened)
            opened = []
            os.replace(tmp_path, args.output)
            tmp_path = None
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
        close_opened(opened)
        if close_out and out_fh is not None:
            try:
                out_fh.close()
            except OSError:
                pass
        if tmp_path is not None and os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
