"""UDP peer for `t2u fw-bench`. Python standard library only, no root.

Usage: python3 tests/bench-peer.py [PORT [ADDRESS [MBPS]]]
Default: port 47800 on all interfaces (0.0.0.0). MBPS (1..1000) replaces the
download rate that the client requests.
Run it on another computer on the same LAN; Ctrl-C stops it. It counts upload
packets and sends a paced download, but only to a client that echoed its token.
"""
import hashlib
import secrets
import select
import socket
import struct
import sys
import time

# Keep in step with the BENCH_ values in src/t2u.c.
WORDS = struct.Struct("!7I")  # magic, type, run, token, a, b, c
MAGIC, REPLY = 0x54325542, 0x80
HELLO, UPLOAD, REPORT, DOWNLOAD, END = range(1, 6)
PAYLOAD, MAX_PACKETS = 1400, 1 << 22


def replaced(sock, address, run):
    """True if a new run from this host waits (left queued); else drop one queued datagram."""
    if not select.select([sock], [], [], 0)[0]:
        return False
    data, source = sock.recvfrom(2048, socket.MSG_PEEK)
    if source[0] == address[0] and len(data) >= WORDS.size:
        magic, kind, new = WORDS.unpack_from(data)[:3]
        if magic == MAGIC and kind == HELLO and new != run:
            return True
    sock.recv(2048)
    return False


def send_paced(sock, address, run, token, milliseconds, kbps):
    """Offer kbps of payload for the period; return packets the kernel accepted."""
    spacing = PAYLOAD * 8 / (kbps * 1000)
    padding = bytes(PAYLOAD - WORDS.size)
    start, sent = time.monotonic(), 0
    while (elapsed := time.monotonic() - start) < milliseconds / 1000 and sent < MAX_PACKETS:
        if sent * spacing > elapsed:
            time.sleep(0.0005)
            continue
        try:
            if replaced(sock, address, run):
                break
            sock.sendto(WORDS.pack(MAGIC, DOWNLOAD | REPLY, run, token, sent, 0, 0) + padding, address)
        except OSError:  # Full interface queue: this packet was never sent.
            time.sleep(0.0005)
            continue
        sent += 1
    return sent


def reply(sock, address, *words):
    try:
        sock.sendto(WORDS.pack(MAGIC, *words), address)
    except OSError:  # Full interface queue or bad address; the client asks again.
        pass


def serve(sock, offer=None):
    key = secrets.token_bytes(16)
    upload = download = None  # Session identity: (address, run, token).
    seen, count, first, last, sent = bytearray(), 0, 0.0, 0.0, 0
    while True:
        try:
            data, address = sock.recvfrom(2048)
        except ConnectionError:  # Windows reports an earlier unreachable client here.
            continue
        now = time.monotonic()
        if len(data) < WORDS.size:
            continue
        magic, kind, run, token, a, b, c = WORDS.unpack_from(data)
        if magic != MAGIC:
            continue
        session = (address, run, token)
        if session != upload and session != download:
            # The token proves that the client receives at its claimed address.
            expected = int.from_bytes(hashlib.blake2s(repr(address).encode(), key=key,
                                                      digest_size=4).digest(), "big")
            if kind == HELLO:
                reply(sock, address, HELLO | REPLY, run, expected, 0, 0, 0)
                print(f"client {address[0]}:{address[1]} run={run:08x}", flush=True)
                continue
            if token != expected:
                continue
        if kind == UPLOAD and len(data) == PAYLOAD and a < MAX_PACKETS:
            if session != upload:
                upload, seen, count, first = session, bytearray(MAX_PACKETS // 8), 0, now
            if not seen[a >> 3] & 1 << (a & 7):  # Count each packet once.
                seen[a >> 3] |= 1 << (a & 7)
                count, last = count + 1, now
        elif kind == REPORT:
            known = session == upload
            span = int((last - first) * 1e6) if known and count else 0
            reply(sock, address, REPORT | REPLY, run, token,
                  count if known else 0, 0, min(span, 0xFFFFFFFF))
            print(f"upload run={run:08x} packets={count if known else 0}", flush=True)
        elif (kind == DOWNLOAD and session != download and 1 <= a <= 60000 and
              b == PAYLOAD and 1 <= c <= 1000000):
            download, sent = session, send_paced(sock, address, run, token, a, offer or c)
            print(f"download run={run:08x} packets={sent}", flush=True)
        elif kind == END:
            reply(sock, address, END | REPLY, run, token,
                  sent if session == download else 0, 0, 0)


if __name__ == "__main__":
    if (len(sys.argv) > 4 or (len(sys.argv) > 1 and not sys.argv[1].isdigit()) or
            (len(sys.argv) > 3 and not (sys.argv[3].isdigit() and 1 <= int(sys.argv[3]) <= 1000))):
        sys.exit(__doc__)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        server.bind((sys.argv[2] if len(sys.argv) > 2 else "",
                     int(sys.argv[1]) if len(sys.argv) > 1 else 47800))
        print("bench peer ready on UDP port", server.getsockname()[1], flush=True)
        try:
            serve(server, int(sys.argv[3]) * 1000 if len(sys.argv) > 3 else None)
        except KeyboardInterrupt:
            pass
