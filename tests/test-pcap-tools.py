#!/usr/bin/env python3
"""Offline tests for scripts/t2u-pcap-merge.py and scripts/t2u-remote-pcap.py.

Stdlib only; no USB, no sudo, no firewall changes. Every network test binds
127.0.0.1 on an ephemeral port and reaps its servers/sockets in tearDown.
"""

import json
import os
from pathlib import Path
import queue
import re
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MERGE = ROOT / "scripts" / "t2u-pcap-merge.py"
REMOTE = ROOT / "scripts" / "t2u-remote-pcap.py"

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}


def global_header(endian="<", nano=False, linktype=127, snaplen=65535, magic=None):
    if magic is None:
        magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, snaplen, linktype)


def record_bytes(payload, ts_sec, ts_frac, endian="<", orig_len=None):
    if orig_len is None:
        orig_len = len(payload)
    return struct.pack(endian + "IIII", ts_sec, ts_frac, len(payload), orig_len) + payload


def make_pcap(entries, endian="<", nano=False, linktype=127, snaplen=65535):
    out = bytearray(global_header(endian, nano, linktype, snaplen))
    for payload, sec, frac in entries:
        out += record_bytes(payload, sec, frac, endian)
    return bytes(out)


def parse_pcap(data):
    assert len(data) >= 24, "short pcap: %d" % len(data)
    magic = bytes(data[:4])
    assert magic in PCAP_MAGICS, "bad magic %s" % magic.hex()
    endian, nano = PCAP_MAGICS[magic]
    _m, major, minor, _tz, _sf, snaplen, linktype = struct.unpack(
        endian + "IHHIIII", data[:24]
    )
    recs = []
    off = 24
    while off < len(data):
        sec, frac, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        payload = bytes(data[off + 16:off + 16 + incl])
        assert len(payload) == incl, "truncated record in output"
        recs.append({"sec": sec, "frac": frac, "incl": incl, "orig": orig,
                     "payload": payload})
        off += 16 + incl
    assert off == len(data)
    return {"magic": magic, "endian": endian, "nano": nano, "major": major,
            "minor": minor, "snaplen": snaplen, "linktype": linktype,
            "records": recs}


def F(tag, extra=0):
    """A deterministic radiotap-prefixed payload guaranteed unique per tag."""
    return b"\x00\x00\x08\x00\x00\x00\x00\x00" + tag + bytes(range(12 + extra))


def run_tool(script, args, timeout=30):
    return subprocess.run(
        [sys.executable, str(script)] + [str(a) for a in args],
        capture_output=True,
        timeout=timeout,
    )


def parse_json_stderr(stderr_bytes):
    text = stderr_bytes.decode("utf-8", "replace").strip()
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, "empty stderr (expected JSON stats)"
    return json.loads(lines[-1])


# ===========================================================================
# t2u-pcap-merge.py
# ===========================================================================

class MergeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_interleaved_ties_and_out_of_order_sorted_stably(self):
        a0, a1, a2 = F(b"A0"), F(b"A1", 3), F(b"A2", 7)
        b0, b1, b2 = F(b"B0", 1), F(b"B1", 5), F(b"B2", 2)
        c0, c1 = F(b"C0", 9), F(b"C1", 4)

        # File A: A1 at t=101 then A2 back at t=100 (one inversion in-file).
        pa = self.put("a.pcap", make_pcap([
            (a0, 100, 0), (a1, 101, 0), (a2, 100, 0),
        ]))
        # File B: B0 at t=100 (tie with A0/A2/C0), B1 back at t=99, B2 at 101.5.
        pb = self.put("b.pcap", make_pcap([
            (b0, 100, 0), (b1, 99, 0), (b2, 101, 500000),
        ]))
        pc = self.put("c.pcap", make_pcap([
            (c0, 100, 0), (c1, 102, 0),
        ]))
        out = self.dir / "merged.pcap"

        r = run_tool(MERGE, ["-o", out, "--stats", pa, pb, pc])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stdout, b"")
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["nano"], False)
        self.assertEqual(stats["input_count"], 3)
        self.assertEqual(stats["records_read"], 8)
        self.assertEqual(stats["records_merged"], 8)
        self.assertEqual(stats["truncated_tail"], 0)
        self.assertEqual(stats["out_of_order"], 2)
        self.assertEqual([s["records_merged"] for s in stats["inputs"]], [3, 3, 2])
        self.assertEqual([s["out_of_order"] for s in stats["inputs"]], [1, 1, 0])
        self.assertEqual([s["truncated_tail"] for s in stats["inputs"]], [0, 0, 0])
        self.assertEqual(stats["output"], str(out))

        raw = out.read_bytes()
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")  # LE microsecond magic
        parsed = parse_pcap(raw)
        self.assertEqual(parsed["linktype"], 127)
        self.assertFalse(parsed["nano"])
        self.assertEqual(parsed["endian"], "<")

        # Expected order: timestamp ascending; ties by (file_index, packet_index).
        expected = [
            (b1, 99, 0),
            (a0, 100, 0),
            (a2, 100, 0),
            (b0, 100, 0),
            (c0, 100, 0),
            (a1, 101, 0),
            (b2, 101, 500000),
            (c1, 102, 0),
        ]
        got = [(rec["payload"], rec["sec"], rec["frac"]) for rec in parsed["records"]]
        self.assertEqual(got, expected)
        stamps = [(rec["sec"], rec["frac"]) for rec in parsed["records"]]
        self.assertEqual(stamps, sorted(stamps))
        for rec in parsed["records"]:
            self.assertEqual(rec["incl"], len(rec["payload"]))
            self.assertEqual(rec["orig"], len(rec["payload"]))

    def test_big_endian_and_nanosecond_inputs_both_output_modes(self):
        be_us, le_ns, be_ns = F(b"BE_US"), F(b"LE_NS", 2), F(b"BE_NS", 5)
        f_us = self.put("be_us.pcap", make_pcap(
            [(be_us, 200, 123456)], endian=">", nano=False))
        f_ns_le = self.put("le_ns.pcap", make_pcap(
            [(le_ns, 200, 123000999)], endian="<", nano=True))
        f_ns_be = self.put("be_ns.pcap", make_pcap(
            [(be_ns, 200, 123000500)], endian=">", nano=True))
        inputs = [f_us, f_ns_le, f_ns_be]

        out_us = self.dir / "out_us.pcap"
        r = run_tool(MERGE, ["-o", out_us, *inputs])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stderr, b"")
        p = parse_pcap(out_us.read_bytes())
        self.assertFalse(p["nano"])
        self.assertEqual(p["magic"], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(
            [(rec["sec"], rec["frac"], rec["payload"]) for rec in p["records"]],
            [(200, 123000, le_ns), (200, 123000, be_ns), (200, 123456, be_us)],
        )

        out_ns = self.dir / "out_ns.pcap"
        r = run_tool(MERGE, ["--nano", "-o", out_ns, *inputs])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        p = parse_pcap(out_ns.read_bytes())
        self.assertTrue(p["nano"])
        self.assertEqual(p["magic"], b"\x4d\x3c\xb2\xa1")
        self.assertEqual(
            [(rec["sec"], rec["frac"], rec["payload"]) for rec in p["records"]],
            [(200, 123000500, be_ns), (200, 123000999, le_ns), (200, 123456000, be_us)],
        )

    def test_rejects_bad_inputs_with_exit_2_and_no_output(self):
        good = self.put("good.pcap", make_pcap([(F(b"G0"), 10, 0)]))
        bad_lt = self.put("bad_lt.pcap", make_pcap([(F(b"X0"), 10, 0)], linktype=105))
        truncated_hdr = self.put("short.pcap", global_header()[:10])
        bad_magic = self.put("magic.pcap", b"\x00" * 24)
        missing = self.dir / "does-not-exist.pcap"

        for path, needle in (
            (bad_lt, "linktype 105"),
            (truncated_hdr, "truncated pcap global header"),
            (bad_magic, "unsupported pcap magic"),
            (missing, "cannot open"),
        ):
            out = self.dir / ("out_%s.pcap" % path.stem)
            r = run_tool(MERGE, ["-o", out, "--stats", good, path])
            self.assertEqual(r.returncode, 2, (path, r.stderr))
            self.assertIn(needle, r.stderr.decode())
            self.assertIn("127", r.stderr.decode()) if path == bad_lt else None
            self.assertEqual(r.stdout, b"")
            self.assertFalse(out.exists(), "output created despite bad input: %s" % path)

        # stdout mode: valid first input still must not leak partial output.
        r = run_tool(MERGE, ["--stats", good, bad_lt])
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, b"")
        self.assertIn(b"linktype 105", r.stderr)

    def test_truncated_tail_records_skipped_and_counted(self):
        a0, a1 = F(b"A0"), F(b"A1", 2)
        b0 = F(b"B0", 4)
        c0, c1 = F(b"C0", 6), F(b"C1")
        pa = self.put("a.pcap", make_pcap([(a0, 400, 0), (a1, 402, 0)]))
        # B: one good record, then a full record header promising 25 bytes but
        # only 6 payload bytes present.
        pb = self.put(
            "b.pcap",
            make_pcap([(b0, 401, 0)])
            + struct.pack("<IIII", 403, 0, 25, 25) + b"short!",
        )
        # C: one good record followed by a 3-byte partial record header.
        pc = self.put("c.pcap", make_pcap([(c0, 404, 0)]) + b"\x01\x02\x03")
        # D: should not be reached? Add a valid record after the truncated C tail
        # is impossible; instead add a fourth clean input with a tie.
        pd = self.put("d.pcap", make_pcap([(c1, 400, 0)]))
        out = self.dir / "out.pcap"

        r = run_tool(MERGE, ["-o", out, "--stats", pa, pb, pc, pd])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records_read"], 5)
        self.assertEqual(stats["records_merged"], 5)
        self.assertEqual(stats["truncated_tail"], 2)
        self.assertEqual([s["truncated_tail"] for s in stats["inputs"]], [0, 1, 1, 0])
        p = parse_pcap(out.read_bytes())
        self.assertEqual(
            [rec["payload"] for rec in p["records"]],
            [a0, c1, b0, a1, c0],  # c1 ties a0 at 400 us; file 0 sorts before file 3
        )

    def test_identity_stdout_orig_len_and_binary_clean(self):
        p0, p1 = F(b"P0", 3), F(b"P1", 9)
        # orig_len deliberately larger than incl_len (snaplen-truncated frame).
        data = (
            global_header()
            + record_bytes(p0, 500, 111, orig_len=len(p0) + 64)
            + record_bytes(p1, 501, 222, orig_len=len(p1) + 12)
        )
        src = self.put("one.pcap", data)
        out = self.dir / "one_out.pcap"

        r = run_tool(MERGE, ["-o", out, "--stats", src])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), data)  # byte-identical passthrough
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records_merged"], 2)
        self.assertEqual(stats["output"], str(out))

        # stdout mode with --stats: stdout is pure pcap, stderr is stats JSON.
        r = run_tool(MERGE, ["-o", "-", "--stats", src])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stdout, data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["output"], "-")
        self.assertEqual(stats["records_merged"], 2)

        # default output (no -o) and no --stats: silent stderr.
        r = run_tool(MERGE, [src])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, data)
        self.assertEqual(r.stderr, b"")

    def test_merge_into_stdout_two_inputs(self):
        a = F(b"SA", 1)
        b = F(b"SB", 2)
        pa = self.put("sa.pcap", make_pcap([(a, 700, 5)]))
        pb = self.put("sb.pcap", make_pcap([(b, 700, 1)], endian=">"))
        r = run_tool(MERGE, ["--stats", pa, pb])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        p = parse_pcap(r.stdout)
        self.assertEqual([rec["payload"] for rec in p["records"]], [b, a])
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records_merged"], 2)
        self.assertEqual(stats["records_read"], 2)

    def test_stdin_merge_frac_normalization_and_symlink_refusal(self):
        a = F(b"ST0", 1)
        b = F(b"FL0", 2)
        stdin_pcap = make_pcap([(a, 100, 2_500_000)])  # normalizes to 102.5s
        fb = self.put("b.pcap", make_pcap([(b, 102, 100_000)]))
        out = self.dir / "stdin_merged.pcap"
        r = subprocess.run(
            [sys.executable, str(MERGE), "-o", str(out), "--nano", "-", str(fb)],
            input=stdin_pcap, capture_output=True, timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        p = parse_pcap(out.read_bytes())
        self.assertEqual(
            [(rec["sec"], rec["frac"], rec["payload"]) for rec in p["records"]],
            [(102, 100_000_000, b), (102, 500_000_000, a)],
        )

        # Duplicate stdin '-' rejected with exit 2
        r_dup = subprocess.run(
            [sys.executable, str(MERGE), "-", "-"],
            input=stdin_pcap, capture_output=True, timeout=30,
        )
        self.assertEqual(r_dup.returncode, 2)
        self.assertIn(b"once", r_dup.stderr)

        # Output symlink refused (O_NOFOLLOW)
        target = self.put("real.pcap", b"untouched")
        sym = self.dir / "sym.pcap"
        os.symlink(target, sym)
        r_sym = run_tool(MERGE, ["-o", sym, fb])
        self.assertEqual(r_sym.returncode, 2)
        self.assertEqual(target.read_bytes(), b"untouched")

    def test_inplace_hardlink_and_spill_merge(self):
        orig = make_pcap([(F(b"H2", 2), 200, 0), (F(b"H0", 0), 100, 0), (F(b"H1", 1), 150, 0)])
        src = self.put("src.pcap", orig)
        link = self.dir / "hard.pcap"
        os.link(src, link)

        # Output aliasing input directly or via hardlink must not truncate input.
        r = run_tool(MERGE, ["-o", link, src])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        parsed = parse_pcap(link.read_bytes())
        self.assertEqual([rec["sec"] for rec in parsed["records"]], [100, 150, 200])

        # Spilled external-sort runs preserve exact order when run_max_bytes is tiny.
        import importlib.util, io
        spec = importlib.util.spec_from_file_location("t2u_pcap_merge", MERGE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        entries = [(F(bytes([i]), i % 3), 500 - i, 0) for i in range(12)]
        raw = make_pcap(entries)
        fh = io.BytesIO(raw[24:])
        info = mod.parse_global_header(raw[:24], "mem")
        stats = {"records_read": 0, "truncated_tail": 0, "out_of_order": 0, "min_ts": None, "max_ts": None}
        items = list(mod.iter_records(fh, info, False, 0, stats, run_max_bytes=64))
        self.assertEqual([k[0] for k, _ in items], list(range(489, 501)))
        self.assertEqual(stats["records_read"], 12)
        self.assertEqual(stats["out_of_order"], 11)


# ===========================================================================
# t2u-remote-pcap.py
# ===========================================================================

class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._procs = []
        self._sockets = []
        self._threads = []

    def tearDown(self):
        for s in self._sockets:
            try:
                s.close()
            except OSError:
                pass
        for p in self._procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
            if p.stderr is not None:
                try:
                    p.stderr.close()
                except OSError:
                    pass
        self.tmp.cleanup()

    # ---- helpers ----

    def put(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def spawn_server(self, args):
        proc = subprocess.Popen(
            [sys.executable, str(REMOTE)] + [str(a) for a in args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._procs.append(proc)
        lines = []
        q = queue.Queue()

        def reader():
            try:
                for line in proc.stderr:
                    lines.append(line)
                    q.put(line)
            except (ValueError, OSError):
                pass
            finally:
                q.put(None)

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        self._threads.append(t)
        return proc, q, lines

    def wait_listening(self, proc, q, lines, timeout=10):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                line = q.get(timeout=remaining)
            except queue.Empty:
                break
            if line is None:
                break
            m = re.search(r"listening on (\S+):(\d+)\s*$", line.strip())
            if m:
                return m.group(1), int(m.group(2))
        self.fail(
            "server did not report listening (rc=%r)\nstderr: %s"
            % (proc.poll(), "".join(lines))
        )

    def start_replay_server(self, replay_path, *extra):
        proc, q, lines = self.spawn_server(
            ["--listen", "127.0.0.1:0", "--replay", replay_path] + list(extra)
        )
        host, port = self.wait_listening(proc, q, lines)
        self.assertEqual(host, "127.0.0.1")
        return proc, port

    def run_client(self, *args, timeout=25):
        return subprocess.run(
            [sys.executable, str(REMOTE), "--connect"] + [str(a) for a in args],
            capture_output=True,
            timeout=timeout,
        )

    def raw_server(self, chunks, chunk_delay=0.0, hold_open=0.0):
        """One-shot raw TCP server on 127.0.0.1; returns (port, state)."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        self._sockets.append(srv)
        state = {"error": None, "done": threading.Event()}

        def serve():
            try:
                conn, _ = srv.accept()
                self._sockets.append(conn)
                try:
                    for chunk in chunks:
                        if chunk:
                            conn.sendall(chunk)
                        if chunk_delay:
                            time.sleep(chunk_delay)
                    if hold_open:
                        time.sleep(hold_open)
                finally:
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    try:
                        conn.close()
                    except OSError:
                        pass
            except Exception as exc:  # recorded for assertions if relevant
                state["error"] = exc
            finally:
                state["done"].set()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self._threads.append(t)
        return port, state

    # ---- tests ----

    def test_replay_to_file_and_stdout_byte_exact(self):
        data = make_pcap([
            (F(b"R0", 1), 1000, 1),
            (F(b"R1", 5), 1000, 200000),
            (F(b"R2", 9), 1001, 500000),
        ])
        src = self.put("replay.pcap", data)

        # 1) -w FILE
        proc, port = self.start_replay_server(src, "--max-clients", "1")
        out = self.dir / "out1.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stdout, b"")
        self.assertEqual(out.read_bytes(), data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["connections"], 1)
        self.assertEqual(stats["records"], 3)
        self.assertEqual(stats["truncated_tail"], 0)
        self.assertEqual(stats["bytes_written"], len(data))
        self.assertEqual(proc.wait(timeout=10), 0)

        # 2) stdout (no -w): binary stdout is exactly the pcap, stats on stderr
        proc, port = self.start_replay_server(src, "--max-clients", "1")
        r = self.run_client("127.0.0.1:%d" % port)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stdout, data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records"], 3)
        self.assertEqual(stats["output"], "-")
        self.assertEqual(proc.wait(timeout=10), 0)

        # 3) explicit -w -
        proc, port = self.start_replay_server(src, "--max-clients", "1")
        r = self.run_client("127.0.0.1:%d" % port, "-w", "-")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(r.stdout, data)
        self.assertEqual(proc.wait(timeout=10), 0)

    def test_slow_one_byte_tcp_writes_reassemble_cleanly(self):
        data = make_pcap([
            (F(b"S0", 2), 2000, 7),
            (F(b"S1", 4), 2000, 99),
        ])
        src = self.put("small.pcap", data)
        proc, port = self.start_replay_server(
            src, "--max-clients", "1", "--chunk-size", "1", "--chunk-delay", "0.0005"
        )
        out = self.dir / "slow_out.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records"], 2)
        self.assertEqual(stats["connections"], 1)
        self.assertEqual(proc.wait(timeout=10), 0)

    def test_reconnect_across_server_restarts_single_global_header(self):
        recs_a = [(F(b"RA0", 1), 3000, 10), (F(b"RA1", 3), 3000, 20)]
        recs_b = [(F(b"RB0", 5), 3001, 30), (F(b"RB1", 7), 3001, 40),
                  (F(b"RB2", 9), 3002, 50)]
        data_a = make_pcap(recs_a)
        data_b = make_pcap(recs_b)
        fa = self.put("a.pcap", data_a)
        fb = self.put("b.pcap", data_b)

        srv1, q1, lines1 = self.spawn_server(
            ["--listen", "127.0.0.1:0", "--replay", fa, "--max-clients", "1"]
        )
        host, port = self.wait_listening(srv1, q1, lines1)
        self.assertEqual(host, "127.0.0.1")
        out = self.dir / "reconnected.pcap"

        client = subprocess.Popen(
            [sys.executable, str(REMOTE), "--connect", "127.0.0.1:%d" % port,
             "-w", str(out), "--reconnect", "--reconnect-attempts", "16",
             "--reconnect-delay", "0.04", "--reconnect-max-delay", "0.1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self._procs.append(client)
        self.assertEqual(srv1.wait(timeout=10), 0)

        # Restart a server on the same port with a different capture.
        srv2, q2, lines2 = self.spawn_server(
            ["--listen", "127.0.0.1:%d" % port, "--replay", fb, "--max-clients", "1"]
        )
        self.wait_listening(srv2, q2, lines2)
        self.assertEqual(srv2.wait(timeout=10), 0)

        _cout, cerr = client.communicate(timeout=25)
        self.assertEqual(client.returncode, 0, cerr.decode())
        expected = data_a + data_b[24:]
        self.assertEqual(out.read_bytes(), expected)
        self.assertEqual(out.read_bytes().count(b"\xd4\xc3\xb2\xa1"), 1)
        stats = parse_json_stderr(cerr)
        self.assertEqual(stats["connections"], 2)
        self.assertEqual(stats["reconnects"], 1)
        self.assertEqual(stats["records"], 5)
        self.assertEqual(stats["truncated_tail"], 0)
        self.assertEqual(stats["resync_bytes_dropped"], 0)

    def test_client_resyncs_mid_header_garbage_with_byte_split_reads(self):
        header = global_header()
        payloads = [F(b"M0", 2), F(b"M1", 6)]
        recs = make_pcap([(payloads[0], 4000, 1), (payloads[1], 4000, 2)])[24:]
        # Stream starts with the tail of a header (as if joined mid-header)
        # plus two junk bytes, then the real global header and records.
        prefix = header[10:] + b"\x00\x00"
        self.assertEqual(len(prefix), 16)
        wire = prefix + header + recs
        port, state = self.raw_server([bytes([b]) for b in wire], chunk_delay=0.0005)
        out = self.dir / "resync.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out, timeout=20)
        state["done"].wait(timeout=10)
        self.assertIsNone(state["error"])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), header + recs)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["resync_bytes_dropped"], 16)
        self.assertEqual(stats["records"], 2)
        self.assertEqual(stats["connections"], 1)

    def test_client_rejects_wrong_linktype_and_truncated_server_clean_exit(self):
        bad = global_header(linktype=105) + record_bytes(F(b"X"), 1, 0)
        port, state = self.raw_server([bad])
        out_bad = self.dir / "bad.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out_bad, timeout=15)
        state["done"].wait(timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn("linktype 105", r.stderr.decode())
        self.assertIn("127", r.stderr.decode())
        self.assertFalse(out_bad.exists())
        self.assertEqual(r.stdout, b"")

        # Existing output file must not be clobbered on bad linktype / connect failure
        keep = self.put("keep.pcap", b"existing")
        port2, state2 = self.raw_server([bad])
        r2 = self.run_client("127.0.0.1:%d" % port2, "-w", keep, timeout=15)
        state2["done"].wait(timeout=10)
        self.assertEqual(r2.returncode, 2)
        self.assertEqual(keep.read_bytes(), b"existing")

        # Server drops mid-record: exit 0, valid prefix written, stats clean.
        good_rec = record_bytes(F(b"K0", 3), 5000, 10)
        partial = struct.pack("<IIII", 5000, 20, 40, 40) + b"only-a-few"
        port, state = self.raw_server([global_header() + good_rec + partial])
        out_drop = self.dir / "drop.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out_drop, timeout=15)
        state["done"].wait(timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out_drop.read_bytes(), global_header() + good_rec)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records"], 1)
        self.assertEqual(stats["truncated_tail"], 1)
        self.assertEqual(stats["connections"], 1)
        self.assertEqual(stats["exit_reason"], "truncated_tail")

    def test_connect_refused_without_reconnect_exits_2(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        r = self.run_client("127.0.0.1:%d" % port, "-w", self.dir / "never.pcap", timeout=15)
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot connect", r.stderr.decode())

    def test_replay_loop_repeats_header_once(self):
        header = global_header()
        recs = [
            (F(b"L0", 1), 6000, 5),
            (F(b"L1", 2), 6000, 10),
        ]
        rec_blob = make_pcap(recs)[24:]
        src = self.put("loop.pcap", header + rec_blob)
        proc, port = self.start_replay_server(src, "--loop", "--max-clients", "1")
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self._sockets.append(s)
        s.settimeout(5)
        want = len(header) + 3 * len(rec_blob)
        buf = bytearray()
        while len(buf) < want:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        s.close()
        self.assertEqual(bytes(buf[:want]), header + rec_blob * 3)
        self.assertEqual(proc.wait(timeout=10), 0)

    def test_fifo_live_source_streams_to_client(self):
        data = make_pcap([
            (F(b"Q0", 1), 7000, 1),
            (F(b"Q1", 2), 7000, 2),
        ])
        header = data[:24]
        r0 = record_bytes(F(b"Q0", 1), 7000, 1)
        r1 = record_bytes(F(b"Q1", 2), 7000, 2)
        self.assertEqual(header + r0 + r1, data)
        fifo = self.dir / "live.fifo"
        os.mkfifo(fifo)
        proc, q, lines = self.spawn_server(
            ["--listen", "127.0.0.1:0", "--fifo", fifo, "--max-clients", "1"]
        )
        host, port = self.wait_listening(proc, q, lines)
        writer_error = []

        def writer():
            try:
                with open(fifo, "wb", buffering=0) as w:
                    w.write(header)
                    time.sleep(0.05)
                    w.write(r0)
                    time.sleep(0.05)
                    w.write(r1)
            except OSError as exc:
                writer_error.append(exc)

        wt = threading.Thread(target=writer, daemon=True)
        wt.start()
        out = self.dir / "fifo_out.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out, timeout=20)
        wt.join(timeout=5)
        self.assertEqual(writer_error, [])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records"], 2)
        self.assertEqual(proc.wait(timeout=10), 0)

    def test_cmd_live_source_streams_to_client(self):
        data = make_pcap([
            (F(b"C0", 3), 8000, 100),
            (F(b"C1", 4), 8000, 200),
        ])
        helper = self.dir / "emit.py"
        helper.write_text(
            "import sys\nsys.stdout.buffer.write(bytes.fromhex(%r))\n"
            "sys.stdout.buffer.flush()\n" % data.hex()
        )
        cmd = shlex.join([sys.executable, str(helper)])
        proc, q, lines = self.spawn_server(
            ["--listen", "127.0.0.1:0", "--cmd", cmd, "--max-clients", "1"]
        )
        host, port = self.wait_listening(proc, q, lines)
        out = self.dir / "cmd_out.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), data)
        stats = parse_json_stderr(r.stderr)
        self.assertEqual(stats["records"], 2)
        self.assertEqual(proc.wait(timeout=10), 0)

    def test_replay_server_rejects_bad_linktype_before_listening(self):
        bad = self.put("bad.pcap", make_pcap([(F(b"Z"), 1, 0)], linktype=105))
        r = run_tool(REMOTE, ["--listen", "127.0.0.1:0", "--replay", bad], timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn("linktype 105", r.stderr.decode())
        self.assertNotIn("listening on", r.stderr.decode())

    def test_kismet_notes_and_arg_validation(self):
        r = run_tool(REMOTE, ["--kismet-notes"], timeout=10)
        self.assertEqual(r.returncode, 0)
        text = r.stdout.decode()
        self.assertIn("wireshark -k -i -", text)
        self.assertIn("nc CAPTURE_HOST 9000", text)
        self.assertIn("pcapfile:", text)
        self.assertIn("kismet -c", text)
        r = run_tool(REMOTE, ["-h"], timeout=10)
        self.assertEqual(r.returncode, 0)
        self.assertIn("wireshark -k -i -", r.stdout.decode())
        r = run_tool(REMOTE, [], timeout=10)
        self.assertEqual(r.returncode, 2)
        r = run_tool(REMOTE, ["--listen", "127.0.0.1:0"], timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--replay", r.stderr.decode())

    def test_bad_cmd_quotes_unbracketed_ipv6_symlink_and_write_error(self):
        # Unbalanced --cmd quotes -> clean exit 2 (no traceback)
        r = run_tool(REMOTE, ["--listen", "127.0.0.1:0", "--cmd", "echo 'unterminated"], timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"invalid --cmd quoting", r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)

        # Unbracketed IPv6 rejected
        r = run_tool(REMOTE, ["--connect", "::1"], timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"bracket IPv6", r.stderr)

        # Symlink target refused (O_NOFOLLOW) after valid header arrives
        good = make_pcap([(F(b"S0", 1), 9000, 1)])
        port, state = self.raw_server([good])
        target = self.put("real_remote.pcap", b"untouched")
        sym = self.dir / "sym_remote.pcap"
        os.symlink(target, sym)
        r = self.run_client("127.0.0.1:%d" % port, "-w", sym, timeout=15)
        state["done"].wait(timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(target.read_bytes(), b"untouched")

        # Write error in stream_client_records propagates instead of looking like peer drop
        import importlib.util
        spec = importlib.util.spec_from_file_location("t2u_remote_pcap", REMOTE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rec = record_bytes(F(b"W0", 1), 1, 0)
        stream = mod.ByteStream(lambda _n: b"")
        stream.buf.extend(rec)

        class FullDisk:
            def write(self, _data):
                raise OSError(28, "No space left on device")
            def flush(self):
                pass

        with self.assertRaises(mod.RemotePcapError):
            mod.stream_client_records(
                stream, {"endian": "<", "is_ns": False}, FullDisk(),
                {"endian": "<", "is_ns": False},
                {"records": 0, "bytes_written": 0, "truncated_tail": 0}, False,
            )

    def test_resync_skips_midstream_wrong_linktype_and_validation(self):
        # Garbage followed by a magic+v2+linktype=105 collision, then real DLT 127 header.
        real_hdr = global_header(linktype=127)
        rec = record_bytes(F(b"OK", 1), 123, 0)
        fake_hdr = global_header(linktype=105)
        wire = b"\xaa\xbb\xcc" + fake_hdr + b"\xde\xad" + real_hdr + rec
        port, state = self.raw_server([wire])
        out = self.dir / "mid_resync.pcap"
        r = self.run_client("127.0.0.1:%d" % port, "-w", out, timeout=15)
        state["done"].wait(timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(out.read_bytes(), real_hdr + rec)

        # Port 0 rejected for --connect, NaN/Inf rejected on float flags.
        for bad_args in (
            ["--connect", "127.0.0.1:0"],
            ["--connect", "127.0.0.1:9999", "--connect-timeout", "inf"],
            ["--listen", "127.0.0.1:0", "--replay", self.put("x.pcap", real_hdr), "--speed", "nan"],
        ):
            r = run_tool(REMOTE, bad_args, timeout=10)
            self.assertEqual(r.returncode, 2, bad_args)

        # LiveHub.stream_to exits cleanly (no deadlock) if hub closes before header.
        import importlib.util
        spec = importlib.util.spec_from_file_location("t2u_remote_pcap", REMOTE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        hub = mod.LiveHub(16)
        done = threading.Event()
        threading.Thread(target=lambda: (hub.stream_to(None), done.set()), daemon=True).start()
        time.sleep(0.05)
        hub.close()
        self.assertTrue(done.wait(timeout=2.0), "LiveHub.stream_to deadlocked on early close")

    def test_replay_serves_multiple_clients_concurrently(self):
        data = make_pcap([(F(b"M0", 1), 1000, 0), (F(b"M1", 2), 1000, 100)])
        src = self.put("multi.pcap", data)
        proc, port = self.start_replay_server(src, "--loop", "--max-clients", "2", "--max-active-clients", "4")
        c1 = socket.create_connection(("127.0.0.1", port), timeout=5)
        self._sockets.append(c1)
        # Keep c1 connected and idle while c2 connects and receives full replay stream.
        c2 = socket.create_connection(("127.0.0.1", port), timeout=5)
        self._sockets.append(c2)
        c2.settimeout(5)
        buf = bytearray()
        while len(buf) < len(data):
            chunk = c2.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        self.assertEqual(bytes(buf[:len(data)]), data)
        c1.close()
        c2.close()
        self.assertEqual(proc.wait(timeout=10), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
