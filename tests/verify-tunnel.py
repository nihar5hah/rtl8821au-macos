"""Real application test bound to the named macOS utun; never falls back to en0.

Usage: python3 tests/verify-tunnel.py utunN [TEST_IP TLS_HOSTNAME]
Run during tunnel-test's selected ready window (default 30s). No credentials needed.
"""
import secrets
import ipaddress
import re
import socket
import struct
import subprocess
import sys


def bound_socket(interface, kind):
    index = socket.if_nametoindex(interface)
    connection = socket.socket(socket.AF_INET, kind)
    connection.settimeout(10)
    # macOS SDK netinet/in.h: IP_BOUND_IF is 25; Python does not always export it.
    connection.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_BOUND_IF", 25), index)
    return connection


def verify(interface, target="1.1.1.1", hostname="one.one.one.one"):
    assert interface.startswith("utun") and interface[4:].isdigit()
    target = str(ipaddress.IPv4Address(target))
    assert re.fullmatch(r"[a-zA-Z0-9.-]+", hostname)
    if target == "1.1.1.1":
        ident = secrets.randbits(16)
        question = b"\x07example\x03com\x00\x00\x01\x00\x01"
        query = struct.pack("!6H", ident, 256, 1, 0, 0, 0) + question
        with bound_socket(interface, socket.SOCK_DGRAM) as connection:
            connection.connect((target, 53))
            connection.send(query)
            reply = connection.recv(4096)
            assert len(reply) >= 29
            transaction, flags, questions, answers, _, _ = struct.unpack("!6H", reply[:12])
            assert transaction == ident and flags & 0xFA0F == 0x8000
            assert questions == 1 and answers > 0 and reply[12:29] == question
            print("PASS: interface-bound application UDP/DNS", interface, flush=True)
    with bound_socket(interface, socket.SOCK_STREAM) as connection:
        connection.connect((target, 443))
        local = connection.getsockname()[0]
    # Native SecureTransport trust works independently of this Python install's
    # missing CA bundle. Never disable certificate or hostname verification.
    result = subprocess.run([
        "/usr/bin/curl", "--disable", "--silent", "--show-error", "--noproxy", "*", "--ipv4",
        "--interface", interface, "--connect-timeout", "5", "--max-time", "15",
        "--resolve", f"{hostname}:443:{target}", "--head", "--output", "/dev/null",
        "--write-out", "%{http_code} %{local_ip} %{remote_ip} %{ssl_verify_result}",
        f"https://{hostname}/",
    ], check=False, capture_output=True, text=True, timeout=20)
    if result.returncode:
        sys.stderr.write(result.stderr)
        raise SystemExit(result.returncode)
    status, actual_local, actual_remote, verification = result.stdout.split()
    assert actual_local == local and actual_remote == target and verification == "0"
    assert 200 <= int(status) < 400, "unexpected HTTP status"
    print("PASS: interface-bound TCP + certificate-verified TLS + HTTP",
          interface, status, flush=True)


if __name__ == "__main__":
    assert len(sys.argv) in (2, 4), "usage: verify-tunnel.py utunN [TEST_IP TLS_HOSTNAME]"
    verify(*sys.argv[1:])
