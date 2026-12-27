#!/usr/bin/env python3
"""Stream DLT 127 (radiotap 802.11) PCAP over TCP for remote capture.

Pure stdlib, offline. Two halves that speak the same classic PCAP stream:

  --listen [HOST:]PORT   Serve a capture as a pcap byte stream on TCP.
                         Source is one of:
                           --replay FILE   recorded pcap (optionally --loop, --speed)
                           --fifo PATH     live pcap byte stream from a FIFO/file/stdin
                           --cmd "CMD"     run CMD (e.g. t2u monitor ... -) and read stdout
  --connect HOST:PORT    Receive a pcap byte stream and write -w FILE (or stdout).
                         Resynchronises on the pcap global header (skips leading
                         garbage / mid-header starts), rejoins partial TCP reads,
                         and with --reconnect survives server restarts while
                         keeping exactly one global header in the output.

Kismet / Wireshark usage notes: see --kismet-notes or the KISMET_NOTES text.
"""

import argparse
import errno
import fcntl
import ipaddress
import json
import math
import os
import shlex
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import deque

GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16
MAX_RECORD_LEN = 4 * 1024 * 1024
DEFAULT_HOST = "127.0.0.1"
DLT_IEEE802_11_RADIO = 127

# file magic bytes -> (struct endianness, nanosecond resolution)
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

KISMET_NOTES = """\
t2u-remote-pcap: Kismet / remote Wireshark notes
================================================
This tool serves and consumes classic libpcap over a plain TCP stream
(DLT 127, radiotap 802.11). Kismet's own remote protocol is not implemented;
feed Kismet a local growing pcap file or FIFO instead.

Serve a capture from the machine with the adapter:

  t2u-remote-pcap.py --listen 0.0.0.0:9000 --replay capture.pcap --loop
  t2u-remote-pcap.py --listen 0.0.0.0:9000 --fifo /tmp/t2u-live.pcap
  t2u-remote-pcap.py --listen 0.0.0.0:9000 --cmd "t2u monitor FW 1,6,11 0 -"

Consume in Wireshark / tshark on another machine:

  nc CAPTURE_HOST 9000 | wireshark -k -i -
  nc CAPTURE_HOST 9000 | tshark -i -

Check Wireshark's "Pipe" interface if it does not open automatically:
  wireshark -k -i - reads the pcap stream from stdin.

Pull the stream into a local file (survives server restarts, one header):

  t2u-remote-pcap.py --connect CAPTURE_HOST:9000 -w /tmp/t2u-live.pcap --reconnect

Feed Kismet from the local file/FIFO that --connect keeps growing:

  t2u-remote-pcap.py --connect CAPTURE_HOST:9000 -w /tmp/t2u-live.pcap --reconnect &
  kismet -c pcapfile:/tmp/t2u-live.pcap

Kismet opens a pcapfile: datasource and follows newly appended packets, so
start it once the file exists with its global header and some packets.
For direct Kismet capture from a FIFO, point the same pcapfile: datasource
at the FIFO path.  For local (non-remote) captures, scripts/t2u-extcap.py
remains the Wireshark extcap plugin.
"""


class RemotePcapError(Exception):
    """Fatal configuration, protocol, or I/O error (exit code 2)."""


class NoHeaderError(RemotePcapError):
    """The peer closed before sending any valid PCAP global header."""


def log(message):
    sys.stderr.write("t2u-remote-pcap: %s\n" % message)
    sys.stderr.flush()


def _open_regular(path, flags, mode=0o644, truncate=False):
    """Open a regular file safely with O_NOFOLLOW | O_NONBLOCK and S_ISREG check."""
    open_flags = flags | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        open_flags |= os.O_CLOEXEC
    fd = os.open(path, open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if truncate:
            os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return fd
    except Exception:
        os.close(fd)
        raise


def parse_hostport(text, default_host=DEFAULT_HOST, allow_port_zero=True):
    """Parse 'HOST:PORT', '[v6]:PORT', or 'PORT' into (host, port)."""
    text = text.strip()
    if not text:
        raise RemotePcapError("empty address")
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or not text[end + 1:].startswith(":"):
            raise RemotePcapError("invalid address %r (expected [HOST]:PORT)" % text)
        host = text[1:end]
        port_text = text[end + 2:]
    elif ":" in text:
        if text.count(":") > 1:
            raise RemotePcapError(
                "invalid address %r (bracket IPv6 addresses as [HOST]:PORT)" % text
            )
        host, port_text = text.rsplit(":", 1)
        host = host or default_host
    else:
        host, port_text = default_host, text
    try:
        port = int(port_text, 10)
    except ValueError:
        raise RemotePcapError("invalid port in %r" % text)
    min_port = 0 if allow_port_zero else 1
    if not min_port <= port <= 65535:
        raise RemotePcapError("port %d out of range in %r" % (port, text))
    return host, port


def parse_global_header(raw, source="stream"):
    """Strictly validate a 24-byte global header, returning its format info."""
    if len(raw) < GLOBAL_HEADER_LEN:
        raise RemotePcapError(
            "%s: truncated pcap global header (%d of %d bytes)"
            % (source, len(raw), GLOBAL_HEADER_LEN)
        )
    magic = bytes(raw[:4])
    if magic not in PCAP_MAGICS:
        raise RemotePcapError(
            "%s: not a classic pcap stream (magic %s)" % (source, magic.hex())
        )
    endian, is_ns = PCAP_MAGICS[magic]
    _, major, minor, _tz, _sf, snaplen, linktype = struct.unpack(
        endian + "IHHIIII", bytes(raw[:GLOBAL_HEADER_LEN])
    )
    if major != 2:
        raise RemotePcapError(
            "%s: unsupported pcap version %d.%d" % (source, major, minor)
        )
    if linktype != DLT_IEEE802_11_RADIO:
        raise RemotePcapError(
            "%s: linktype %d is not 127 (DLT_IEEE802_11_RADIO)" % (source, linktype)
        )
    return {
        "magic": magic.hex(),
        "endian": endian,
        "is_ns": is_ns,
        "snaplen": snaplen,
        "linktype": linktype,
    }


def convert_frac(frac, in_ns, out_ns):
    if in_ns == out_ns:
        return frac
    if in_ns and not out_ns:
        return frac // 1000
    return frac * 1000


class ByteStream:
    """Buffered exact-read stream over a socket or file read(n) callable."""

    def __init__(self, read_fn):
        self._read = read_fn
        self.buf = bytearray()
        self.eof = False

    def fill(self):
        try:
            data = self._read(65536)
        except (OSError, ValueError):
            data = b""
        if not data:
            self.eof = True
            return False
        self.buf.extend(data)
        return True

    def read_exact(self, n):
        while len(self.buf) < n:
            if not self.fill():
                return None
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def read_global_header(stream):
    """Find and consume the next valid DLT 127 global header in stream.

    Leading bytes that do not form a valid global header (for example the
    tail of a header from a mid-stream join, or junk) are discarded and
    counted in the returned dropped count.  Raises NoHeaderError on EOF before
    a header is found, and RemotePcapError for a coherent header that is not
    DLT 127 / pcap 2.x.
    """
    dropped = 0
    keep = GLOBAL_HEADER_LEN - 1
    while True:
        buf = stream.buf
        if len(buf) >= GLOBAL_HEADER_LEN:
            limit = len(buf) - GLOBAL_HEADER_LEN
            i = 0
            while i <= limit:
                if bytes(buf[i:i + 4]) in PCAP_MAGICS:
                    endian, is_ns = PCAP_MAGICS[bytes(buf[i:i + 4])]
                    _, major, minor, _tz, _sf, snaplen, linktype = struct.unpack_from(
                        endian + "IHHIIII", buf, i
                    )
                    if major == 2:
                        if linktype != DLT_IEEE802_11_RADIO:
                            # Reject a coherent wrong-linktype header at stream start;
                            # skip magic collisions encountered mid-stream while resyncing.
                            if dropped == 0 and i == 0:
                                raise RemotePcapError(
                                    "stream linktype %d is not 127 "
                                    "(DLT_IEEE802_11_RADIO)" % linktype
                                )
                            i += 1
                            continue
                        if i:
                            dropped += i
                            del buf[:i]
                        raw = bytes(buf[:GLOBAL_HEADER_LEN])
                        del buf[:GLOBAL_HEADER_LEN]
                        info = {
                            "magic": bytes(raw[:4]).hex(),
                            "endian": endian,
                            "is_ns": is_ns,
                            "snaplen": snaplen,
                            "linktype": linktype,
                        }
                        return raw, info, dropped
                i += 1
            # No valid header here: keep only a possible partial header tail.
            if len(buf) > keep:
                drop = len(buf) - keep
                dropped += drop
                del buf[:drop]
        if not stream.fill():
            raise NoHeaderError(
                "stream ended before a valid DLT 127 pcap global header was found"
            )


# ---------------------------------------------------------------------------
# Listen: replay source
# ---------------------------------------------------------------------------

def load_replay(path):
    """Load and validate a pcap file for replay. Returns header+raw records."""
    try:
        fd = _open_regular(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise RemotePcapError(
            "cannot open replay file %s: %s" % (path, exc.strerror or exc)
        )
    if len(data) < GLOBAL_HEADER_LEN:
        raise RemotePcapError(
            "%s: truncated pcap global header (%d of %d bytes)"
            % (path, len(data), GLOBAL_HEADER_LEN)
        )
    header = data[:GLOBAL_HEADER_LEN]
    info = parse_global_header(header, path)
    records = []
    offsets = []
    off = GLOBAL_HEADER_LEN
    while off < len(data):
        if len(data) - off < RECORD_HEADER_LEN:
            raise RemotePcapError(
                "%s: truncated record header at offset %d" % (path, off)
            )
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(
            info["endian"] + "IIII", data, off
        )
        if incl_len > MAX_RECORD_LEN:
            raise RemotePcapError(
                "%s: record length %d exceeds limit at offset %d"
                % (path, incl_len, off)
            )
        end = off + RECORD_HEADER_LEN + incl_len
        if end > len(data):
            raise RemotePcapError(
                "%s: truncated record data at offset %d" % (path, off)
            )
        rec = data[off:end]
        records.append(rec)
        offsets.append(ts_sec + ts_frac / (1e9 if info["is_ns"] else 1e6))
        off = end
    return {
        "path": path,
        "header": header,
        "info": info,
        "records": records,
        "timestamps": offsets,
    }


def make_sender(conn, chunk_size, chunk_delay):
    if chunk_size and chunk_size > 0:
        def send(data):
            for i in range(0, len(data), chunk_size):
                conn.sendall(data[i:i + chunk_size])
                if chunk_delay > 0:
                    time.sleep(chunk_delay)
        return send
    return conn.sendall


def serve_replay_connection(conn, replay, args):
    send = make_sender(conn, args.chunk_size, args.chunk_delay)
    send(replay["header"])
    records = replay["records"]
    if not records:
        return
    timestamps = replay["timestamps"]
    first_ts = timestamps[0]
    last_ts = timestamps[-1]
    speed = args.speed
    t0 = time.monotonic()
    loop_base = 0.0
    while True:
        for rec, ts in zip(records, timestamps):
            if speed > 0:
                target = t0 + loop_base + (ts - first_ts) / speed
                wait = target - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
            send(rec)
        if not args.loop:
            return
        span = max(last_ts - first_ts, 0.0)
        if speed > 0:
            loop_base += (span / speed) if span > 0 else 0.01


def is_loopback_host(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def bind_listener(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
    except OSError as exc:
        srv.close()
        raise RemotePcapError(
            "cannot bind %s:%d: %s" % (host, port, exc.strerror or exc)
        )
    srv.listen(8)
    bound = srv.getsockname()
    if not is_loopback_host(bound[0]):
        log(
            "warning: binding non-loopback address %s:%d without auth or encryption"
            % (bound[0], bound[1])
        )
    return srv


def run_listen_replay(args, host, port):
    # Validate the replay file before binding so bad input exits 2 quietly.
    replay = load_replay(args.replay)
    srv = bind_listener(host, port)
    bound = srv.getsockname()
    bound_host, bound_port = bound[0], bound[1]
    log("listening on %s:%d" % (bound_host, bound_port))
    served = 0
    lock = threading.Lock()
    active = [0]
    srv.settimeout(0.2)

    def handle(conn):
        try:
            serve_replay_connection(conn, replay, args)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with lock:
                active[0] -= 1

    try:
        while args.max_clients == 0 or served < args.max_clients:
            try:
                conn, _addr = srv.accept()
            except (socket.timeout, InterruptedError):
                continue
            with lock:
                if active[0] >= args.max_active_clients:
                    log(
                        "max active clients (%d) reached; rejecting connection"
                        % args.max_active_clients
                    )
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                active[0] += 1
            conn.settimeout(5.0)
            served += 1
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with lock:
                if active[0] == 0:
                    break
            time.sleep(0.01)
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
    stats = {
        "tool": "t2u-remote-pcap",
        "mode": "listen",
        "source": "replay",
        "path": replay["path"],
        "clients": served,
        "records_per_pass": len(replay["records"]),
        "loop": bool(args.loop),
    }
    sys.stderr.write(json.dumps(stats, sort_keys=True) + "\n")
    sys.stderr.flush()
    return 0


# ---------------------------------------------------------------------------
# Listen: live FIFO / command source (ring buffer + fan-out)
# ---------------------------------------------------------------------------

class LiveHub:
    """Ring buffer of raw pcap records broadcast to connected clients."""

    def __init__(self, ring_size):
        self.cond = threading.Condition()
        self.ring = deque(maxlen=max(ring_size, 1))
        self.next_seq = 0
        self.header = None
        self.fatal = None
        self.closed = False

    def set_header(self, raw_header):
        with self.cond:
            self.header = raw_header
            self.cond.notify_all()

    def fail(self, message):
        with self.cond:
            self.fatal = message
            self.closed = True
            self.cond.notify_all()

    def publish(self, raw_record):
        with self.cond:
            self.ring.append((self.next_seq, raw_record))
            self.next_seq += 1
            self.cond.notify_all()

    def close(self):
        with self.cond:
            self.closed = True
            self.cond.notify_all()

    def stream_to(self, conn):
        with self.cond:
            while self.header is None and self.fatal is None and not self.closed:
                self.cond.wait()
            if self.fatal is not None:
                raise RemotePcapError(self.fatal)
            if self.header is None:
                return
            header = self.header
            cursor = self.ring[0][0] if self.ring else self.next_seq
        conn.sendall(header)
        while True:
            with self.cond:
                while True:
                    if self.ring and cursor < self.ring[0][0]:
                        # Slow client fell behind the ring; skip dropped packets.
                        cursor = self.ring[0][0]
                    pending = [(seq, data) for seq, data in self.ring if seq >= cursor]
                    if pending:
                        break
                    if self.closed:
                        return
                    self.cond.wait()
            for seq, data in pending:
                conn.sendall(data)
                cursor = seq + 1


def live_reader(stream, hub, stats):
    """Read a pcap byte stream, publish header + records to hub."""
    try:
        raw = stream.read_exact(GLOBAL_HEADER_LEN)
        if raw is None:
            raise RemotePcapError("input stream ended before pcap global header")
        info = parse_global_header(raw, "input stream")
    except RemotePcapError as exc:
        hub.fail(str(exc))
        return
    hub.set_header(raw)
    endian = info["endian"]
    try:
        while True:
            head = stream.read_exact(RECORD_HEADER_LEN)
            if head is None:
                if stream.buf:
                    stats["truncated_tail"] += 1
                break
            _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(
                endian + "IIII", head
            )
            if incl_len > MAX_RECORD_LEN:
                stats["truncated_tail"] += 1
                break
            payload = stream.read_exact(incl_len)
            if payload is None:
                stats["truncated_tail"] += 1
                break
            hub.publish(head + payload)
            stats["records"] += 1
    finally:
        hub.close()


def open_live_source(args):
    """Return (read_fn, cleanup_callable, source_description)."""
    if args.fifo is not None:
        if args.fifo == "-":
            fh = sys.stdin.buffer
            read_fn = getattr(fh, "read1", fh.read)
            return read_fn, (lambda: None), "stdin"
        try:
            open_flags = os.O_RDONLY | os.O_NOFOLLOW
            if hasattr(os, "O_CLOEXEC"):
                open_flags |= os.O_CLOEXEC
            fd = os.open(args.fifo, open_flags)
            try:
                st = os.fstat(fd)
                if not (stat.S_ISFIFO(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    raise RemotePcapError(
                        "cannot open FIFO %s: not a FIFO or regular file" % args.fifo
                    )
                fh = os.fdopen(fd, "rb", buffering=0)
            except Exception:
                os.close(fd)
                raise
        except OSError as exc:
            raise RemotePcapError(
                "cannot open FIFO %s: %s" % (args.fifo, exc.strerror or exc)
            )
        return fh.read, fh.close, "fifo:" + args.fifo

    try:
        argv = shlex.split(args.cmd)
    except ValueError as exc:
        raise RemotePcapError("invalid --cmd quoting: %s" % exc)
    if not argv:
        raise RemotePcapError("--cmd is empty")
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, bufsize=0)
    except OSError as exc:
        raise RemotePcapError(
            "cannot start --cmd %r: %s" % (args.cmd, exc.strerror or exc)
        )

    def cleanup():
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except OSError:
            pass

    return proc.stdout.read, cleanup, "cmd:" + args.cmd


def run_listen_live(args, host, port):
    srv = bind_listener(host, port)
    bound = srv.getsockname()
    log("listening on %s:%d" % (bound[0], bound[1]))
    hub = LiveHub(args.ring)
    reader_stats = {"records": 0, "truncated_tail": 0}
    cleanup = lambda: None
    reader = None
    served = 0
    source_desc = "unknown"
    try:
        read_fn, cleanup, source_desc = open_live_source(args)
        stream = ByteStream(read_fn)
        reader = threading.Thread(target=live_reader, args=(stream, hub, reader_stats), daemon=True)
        reader.start()

        srv.settimeout(0.2)
        lock = threading.Lock()
        active = [0]

        def handle(conn):
            try:
                hub.stream_to(conn)
            except (OSError, RemotePcapError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
                with lock:
                    active[0] -= 1

        while True:
            if args.max_clients and served >= args.max_clients:
                break
            try:
                conn, _addr = srv.accept()
            except socket.timeout:
                with hub.cond:
                    fatal = hub.fatal
                    closed = hub.closed
                if fatal is not None:
                    raise RemotePcapError(fatal)
                with lock:
                    act = active[0]
                if closed and served > 0 and act == 0:
                    break
                continue
            with lock:
                if active[0] >= args.max_active_clients:
                    log(
                        "max active clients (%d) reached; rejecting connection"
                        % args.max_active_clients
                    )
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                active[0] += 1
            conn.settimeout(5.0)
            served += 1
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
        # Give handlers that are draining a closed source a moment to finish.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with lock:
                if active[0] == 0:
                    break
            time.sleep(0.01)
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        cleanup()
        if reader is not None:
            reader.join(timeout=2.0)
    stats = {
        "tool": "t2u-remote-pcap",
        "mode": "listen",
        "source": source_desc,
        "clients": served,
        "records": reader_stats["records"],
        "truncated_tail": reader_stats["truncated_tail"],
    }
    sys.stderr.write(json.dumps(stats, sort_keys=True) + "\n")
    sys.stderr.flush()
    return 0


# ---------------------------------------------------------------------------
# Connect (client)
# ---------------------------------------------------------------------------

def _write_output(out_fh, data):
    try:
        out_fh.write(data)
        out_fh.flush()
    except BrokenPipeError:
        raise
    except OSError as exc:
        raise RemotePcapError("output write failed: %s" % (exc.strerror or exc))


def _open_client_output(out_path):
    if out_path in (None, "-"):
        return sys.stdout.buffer, False
    try:
        fd = _open_regular(
            out_path, os.O_CREAT | os.O_WRONLY, 0o644, truncate=True
        )
    except OSError as exc:
        raise RemotePcapError(
            "cannot open output %s: %s" % (out_path, exc.strerror or exc)
        )
    try:
        return os.fdopen(fd, "wb"), True
    except Exception:
        os.close(fd)
        raise


def stream_client_records(stream, info, out_fh, out_info, stats, convert):
    endian = info["endian"]
    while True:
        head = stream.read_exact(RECORD_HEADER_LEN)
        if head is None:
            if stream.buf:
                stats["truncated_tail"] += 1
            return
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", head)
        if incl_len > MAX_RECORD_LEN:
            stats["truncated_tail"] += 1
            return
        payload = stream.read_exact(incl_len)
        if payload is None:
            stats["truncated_tail"] += 1
            return
        if convert:
            frac = convert_frac(ts_frac, info["is_ns"], out_info["is_ns"])
            out_head = struct.pack(
                out_info["endian"] + "IIII", ts_sec, frac, incl_len, orig_len
            )
            raw = out_head + payload
        else:
            raw = head + payload
        _write_output(out_fh, raw)
        stats["records"] += 1
        stats["bytes_written"] += len(raw)


def run_connect(args):
    host, port = parse_hostport(args.connect, allow_port_zero=False)
    out_path = args.write
    out_fh = None
    close_out = False

    reconnect = bool(args.reconnect)
    remaining = None if args.reconnect_attempts == 0 else args.reconnect_attempts
    delay = max(args.reconnect_delay, 0.0)
    max_delay = max(args.reconnect_max_delay, delay)
    stats = {
        "tool": "t2u-remote-pcap",
        "mode": "connect",
        "remote": "%s:%d" % (host, port),
        "output": out_path or "-",
        "connections": 0,
        "reconnects": 0,
        "records": 0,
        "bytes_written": 0,
        "truncated_tail": 0,
        "resync_bytes_dropped": 0,
        "reconnect_failures": 0,
        "exit_reason": "completed",
    }
    sessions = 0
    fail_streak = 0
    out_info = None

    def backoff_sleep():
        nonlocal fail_streak
        wait = max(0.01, min(max_delay, delay * (2 ** min(fail_streak, 10))))
        fail_streak += 1
        time.sleep(wait)

    def wait_for_retry(err_msg=None):
        nonlocal remaining
        if not reconnect:
            if err_msg is not None and sessions == 0:
                raise RemotePcapError(err_msg)
            stats["exit_reason"] = "server_dropped"
            return False
        if err_msg is not None:
            stats["reconnect_failures"] += 1
        if remaining is not None:
            if remaining <= 0:
                if err_msg is not None and sessions == 0:
                    raise RemotePcapError(
                        "%s (reconnect attempts exhausted)" % err_msg
                    )
                stats["exit_reason"] = (
                    "server_dropped" if sessions else "reconnect_attempts_exhausted"
                )
                return False
            remaining -= 1
        backoff_sleep()
        return True

    try:
        while True:
            try:
                sock = socket.create_connection((host, port), timeout=args.connect_timeout)
                sock.settimeout(None)
            except OSError as exc:
                if not wait_for_retry("cannot connect to %s:%d: %s" % (host, port, exc)):
                    break
                continue

            stream = ByteStream(sock.recv)
            try:
                raw_hdr, info, dropped = read_global_header(stream)
            except NoHeaderError:
                try:
                    sock.close()
                except OSError:
                    pass
                if not wait_for_retry("server closed before sending a pcap global header"):
                    break
                continue
            except RemotePcapError:
                try:
                    sock.close()
                except OSError:
                    pass
                raise

            sessions += 1
            stats["connections"] = sessions
            if sessions > 1:
                stats["reconnects"] += 1
                stats["reconnect_failures"] = 0
            stats["resync_bytes_dropped"] += dropped
            fail_streak = 0

            if out_info is None:
                try:
                    out_fh, close_out = _open_client_output(out_path)
                except RemotePcapError:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    raise
                out_info = info
                try:
                    _write_output(out_fh, raw_hdr)
                except (BrokenPipeError, RemotePcapError):
                    try:
                        sock.close()
                    except OSError:
                        pass
                    raise
                stats["bytes_written"] += len(raw_hdr)
                convert = False
            else:
                convert = (info["endian"], info["is_ns"]) != (
                    out_info["endian"],
                    out_info["is_ns"],
                )

            try:
                # ByteStream.fill() already converts socket read errors to EOF;
                # BrokenPipeError / RemotePcapError here are output write errors.
                stream_client_records(stream, info, out_fh, out_info, stats, convert)
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

            if not wait_for_retry():
                break

        if stats["truncated_tail"]:
            stats["exit_reason"] = "truncated_tail"
    except BrokenPipeError:
        stats["exit_reason"] = "output_closed"
    finally:
        if out_fh is not None:
            try:
                out_fh.flush()
            except (OSError, ValueError):
                pass
            if close_out:
                try:
                    out_fh.close()
                except OSError:
                    pass
    stats["exit_reason"] = stats.get("exit_reason", "completed")
    sys.stderr.write(json.dumps(stats, sort_keys=True) + "\n")
    sys.stderr.flush()
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="t2u-remote-pcap",
        description=(
            "Stream or receive a DLT 127 radiotap PCAP over TCP. Listen mode "
            "serves a replay file, FIFO, or command output; connect mode pulls "
            "a remote stream into a local pcap file or stdout."
        ),
        epilog=KISMET_NOTES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--listen", metavar="[HOST:]PORT",
                   help="listen for pcap consumers; PORT alone binds 127.0.0.1; "
                        "port 0 chooses a free port (printed to stderr)")
    p.add_argument("--connect", metavar="HOST:PORT",
                   help="connect to a t2u-remote-pcap --listen server")
    p.add_argument("--replay", metavar="FILE",
                   help="(listen) replay a DLT 127 pcap file")
    p.add_argument("--fifo", metavar="PATH",
                   help="(listen) read a pcap byte stream from a FIFO/file, or '-' for stdin")
    p.add_argument("--cmd", metavar="CMD",
                   help="(listen) run CMD and read its pcap stdout, e.g. 't2u monitor FW 1,6,11 0 -'")
    p.add_argument("--loop", action="store_true",
                   help="(listen --replay) restart from the first packet after EOF")
    p.add_argument("--speed", type=float, default=0.0, metavar="N",
                   help="(listen --replay) 0 = as fast as possible (default), 1 = real time")
    p.add_argument("--max-clients", type=int, default=0, metavar="N",
                   help="(listen) stop after serving N client connections (0 = unlimited)")
    p.add_argument("--max-active-clients", type=int, default=16, metavar="N",
                   help="(listen --fifo/--cmd) max concurrent clients (default 16)")
    p.add_argument("--ring", type=int, default=4096, metavar="N",
                   help="(listen --fifo/--cmd) packets kept in the ring for new clients")
    p.add_argument("--chunk-size", type=int, default=0, metavar="N",
                   help="(listen) send in N-byte chunks (throttling/tests)")
    p.add_argument("--chunk-delay", type=float, default=0.0, metavar="SEC",
                   help="(listen) seconds to sleep between chunks")
    p.add_argument("-w", "--write", default="-", metavar="PATH",
                   help="(connect) output pcap path; '-' or omitted = stdout")
    p.add_argument("--reconnect", action="store_true",
                   help="(connect) reconnect after a drop; repeated global headers are stripped")
    p.add_argument("--reconnect-attempts", type=int, default=0, metavar="N",
                   help="(connect) max reconnect connection attempts (0 = unlimited)")
    p.add_argument("--reconnect-delay", type=float, default=0.2, metavar="SEC",
                   help="(connect) initial reconnect backoff delay (default 0.2)")
    p.add_argument("--reconnect-max-delay", type=float, default=2.0, metavar="SEC",
                   help="(connect) maximum reconnect backoff delay (default 2.0)")
    p.add_argument("--connect-timeout", type=float, default=5.0, metavar="SEC",
                   help="(connect) TCP connect timeout (default 5)")
    p.add_argument("--kismet-notes", action="store_true",
                   help="print Kismet/Wireshark remote capture notes and exit")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.kismet_notes:
        sys.stdout.write(KISMET_NOTES)
        return 0
    if (args.listen is None) == (args.connect is None):
        parser.error("exactly one of --listen or --connect is required")
    if not math.isfinite(args.speed) or args.speed < 0:
        parser.error("--speed must be finite and >= 0")
    if args.max_clients < 0:
        parser.error("--max-clients must be >= 0")
    if args.max_active_clients < 1:
        parser.error("--max-active-clients must be >= 1")
    if args.ring < 1:
        parser.error("--ring must be >= 1")
    if args.chunk_size < 0 or not math.isfinite(args.chunk_delay) or args.chunk_delay < 0:
        parser.error("--chunk-size/--chunk-delay must be finite and >= 0")
    if args.reconnect_attempts < 0:
        parser.error("--reconnect-attempts must be >= 0")
    if (
        not math.isfinite(args.reconnect_delay)
        or not math.isfinite(args.reconnect_max_delay)
        or args.reconnect_delay < 0
        or args.reconnect_max_delay < 0
    ):
        parser.error("--reconnect-delay/--reconnect-max-delay must be finite and >= 0")
    if not math.isfinite(args.connect_timeout) or args.connect_timeout <= 0:
        parser.error("--connect-timeout must be finite and > 0")

    if args.listen is not None:
        if args.write != "-":
            parser.error("-w/--write only applies to --connect")
        if args.reconnect or args.reconnect_attempts or args.reconnect_delay != 0.2 \
                or args.reconnect_max_delay != 2.0:
            parser.error("--reconnect* only apply to --connect")
        sources = [name for name, value in
                   (("--replay", args.replay), ("--fifo", args.fifo), ("--cmd", args.cmd))
                   if value is not None]
        if len(sources) != 1:
            parser.error("--listen requires exactly one of --replay, --fifo, --cmd")
        if args.loop and args.replay is None:
            parser.error("--loop only applies to --replay")
    else:
        for name, value in (("--replay", args.replay), ("--fifo", args.fifo), ("--cmd", args.cmd)):
            if value is not None:
                parser.error("%s only applies to --listen" % name)
        if args.loop:
            parser.error("--loop only applies to --listen --replay")

    try:
        if args.listen is not None:
            host, port = parse_hostport(args.listen)
            if args.replay is not None:
                return run_listen_replay(args, host, port)
            return run_listen_live(args, host, port)
        return run_connect(args)
    except RemotePcapError as exc:
        sys.stderr.write("t2u-remote-pcap: error: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("t2u-remote-pcap: error: %s\n" % exc)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
