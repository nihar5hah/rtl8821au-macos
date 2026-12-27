#!/usr/bin/env python3
"""Offline tests for scripts/t2u-netsim.py (loopback only, stdlib only)."""

import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-netsim.py"

spec = importlib.util.spec_from_file_location("t2u_netsim", TOOL)
netsim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(netsim)


def start_server(args, ready_path, timeout=6.0):
    proc = subprocess.Popen([sys.executable, str(TOOL)] + args,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(ready_path):
            try:
                with open(ready_path, "r", encoding="utf-8") as f:
                    return proc, json.load(f)
            except ValueError:
                pass
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise AssertionError(f"server exited early rc={proc.returncode} out={out!r} err={err!r}")
        time.sleep(0.02)
    proc.kill()
    out, err = proc.communicate()
    raise AssertionError(f"server not ready: out={out!r} err={err!r}")


def stop_server(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    for pipe in (proc.stdout, proc.stderr):
        if pipe:
            pipe.close()


# ---------------------------------------------------------------------------
# HTTP


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.log = self.dir / "http.jsonl"
        self.ready = self.dir / "http.ready"
        self.proc, self.info = start_server(
            ["http", "--host", "127.0.0.1", "--port", "0", "--log", str(self.log),
             "--ready-file", str(self.ready)], str(self.ready))
        self.port = self.info["port"]

    def tearDown(self):
        stop_server(self.proc)
        self.td.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_ready_file_and_index(self):
        self.assertEqual(self.info["scheme"], "http")
        self.assertEqual(self.info["host"], "127.0.0.1")
        self.assertGreater(self.port, 0)
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"t2u-netsim", body)
        status, headers, body = self.request("GET", "/", headers={"Accept": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["service"], "t2u-netsim")

    def test_generate_204(self):
        status, headers, body = self.request("GET", "/generate_204")
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        status, _, body = self.request("HEAD", "/generate_204")
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        status, _, _ = self.request("POST", "/generate_204", body=b"x")
        self.assertEqual(status, 405)

    def test_echo(self):
        status, _, body = self.request("POST", "/echo?x=1", body=b"hello world",
                                       headers={"Content-Type": "text/plain", "X-Test": "abc"})
        self.assertEqual(status, 200)
        obj = json.loads(body)
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["path"], "/echo?x=1")
        self.assertEqual(obj["body"], "hello world")
        self.assertEqual(obj["body_len"], 11)
        self.assertEqual(obj["headers"].get("X-Test"), "abc")
        status, _, body = self.request("PUT", "/echo", body=b"")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["method"], "PUT")

    def test_download_deterministic(self):
        status, headers, body = self.request("GET", "/download?bytes=1000")
        self.assertEqual(status, 200)
        self.assertEqual(len(body), 1000)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        pattern = bytes(range(64))
        self.assertEqual(body, (pattern * 16)[:1000])
        status, _, body2 = self.request("GET", "/download?bytes=1000")
        self.assertEqual(status, 200)
        self.assertEqual(body, body2)
        status, _, body = self.request("GET", "/download?bytes=0")
        self.assertEqual((status, body), (200, b""))
        status, _, body = self.request("GET", "/download?bytes=abc")
        self.assertEqual(status, 400)
        status, _, body = self.request("GET", "/download?bytes=-5")
        self.assertEqual(status, 400)
        status, headers, body = self.request("HEAD", "/download?bytes=77")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Length"), "77")
        self.assertEqual(body, b"")

    def test_upload(self):
        payload = b"\x00\x01binary-data" * 100
        status, _, body = self.request("POST", "/upload", body=payload,
                                       headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(status, 200)
        obj = json.loads(body)
        self.assertEqual(obj["bytes"], len(payload))
        self.assertEqual(obj["sha256"], hashlib.sha256(payload).hexdigest())
        status, _, _ = self.request("GET", "/upload")
        self.assertEqual(status, 405)

    def test_redirect_and_captive_page(self):
        status, headers, body = self.request("GET", "/redirect")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "/captive")
        status, headers, body = self.request("GET", "/captive")
        self.assertEqual(status, 200)
        self.assertIn(b"Captive portal", body)
        self.assertTrue(headers.get("Content-Type", "").startswith("text/html"))

    def test_unknown_path_404(self):
        status, _, body = self.request("GET", "/does-not-exist")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["error"], "not found")

    def test_status_and_log(self):
        self.request("GET", "/generate_204")
        self.request("POST", "/upload", body=b"abc")
        self.request("GET", "/status")
        status, _, body = self.request("GET", "/status")
        self.assertEqual(status, 200)
        obj = json.loads(body)
        self.assertEqual(obj["service"], "t2u-netsim")
        self.assertGreaterEqual(obj["requests"], 3)
        self.assertGreaterEqual(obj["bytes_in"], 3)
        self.assertGreaterEqual(obj["bytes_out"], 3)
        self.assertIn("/upload", obj["paths"])
        # log is JSONL with mode 0600
        self.assertEqual(stat.S_IMODE(os.stat(self.log).st_mode), 0o600)
        lines = [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]
        self.assertTrue(any(l["path"] == "/generate_204" and l["status"] == 204 for l in lines))
        self.assertTrue(any(l["method"] == "POST" and l["bytes_in"] == 3 for l in lines))

    def test_tls(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")
        cert = self.dir / "cert.pem"
        key = self.dir / "key.pem"
        r = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
             "-out", str(cert), "-days", "1", "-subj", "/CN=127.0.0.1"],
            capture_output=True, timeout=30)
        if r.returncode != 0:
            self.skipTest(f"openssl could not generate a test certificate: {r.stderr[:120]!r}")
        ready = self.dir / "https.ready"
        proc, info = start_server(
            ["http", "--host", "127.0.0.1", "--port", "0", "--tls-cert", str(cert),
             "--tls-key", str(key), "--ready-file", str(ready)], str(ready))
        try:
            self.assertEqual(info["scheme"], "https")
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection("127.0.0.1", info["port"], timeout=5, context=ctx)
            try:
                conn.request("GET", "/status")
                resp = conn.getresponse()
                body = resp.read()
            finally:
                conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(body)["scheme"], "https")
        finally:
            stop_server(proc)


class CaptivePortalTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.ready = self.dir / "ready"
        self.proc, self.info = start_server(
            ["http", "--port", "0", "--captive-portal", "--portal-url", "http://portal.test/captive",
             "--ready-file", str(self.ready)], str(self.ready))
        self.port = self.info["port"]

    def tearDown(self):
        stop_server(self.proc)
        self.td.cleanup()

    def request(self, path, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            headers = {"Host": host} if host else {}
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def test_unknown_path_redirects(self):
        status, headers, _ = self.request("/unknown")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "http://portal.test/captive")

    def test_foreign_host_redirects(self):
        status, headers, _ = self.request("/generate_204", host="connectivitycheck.example")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "http://portal.test/captive")
        status, headers, _ = self.request("/generate_204", host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 204)

    def test_captive_page_not_redirected_even_with_foreign_host(self):
        status, _, body = self.request("/captive", host="evil.example")
        self.assertEqual(status, 200)
        self.assertIn(b"Captive portal", body)

    def test_redirect_uses_portal_url(self):
        status, headers, _ = self.request("/redirect")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "http://portal.test/captive")


# ---------------------------------------------------------------------------
# DNS


def dns_query(name, qtype, qid=0x1234, qclass=1):
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        if label:
            q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", qtype, qclass)
    return q


def dns_decode_name(buf, off):
    labels = []
    while True:
        length = buf[off]
        if length == 0:
            off += 1
            break
        labels.append(buf[off + 1:off + 1 + length].decode())
        off += 1 + length
    return ".".join(labels), off


def dns_parse(resp):
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
    off = 12
    for _ in range(qd):
        _, off = dns_decode_name(resp, off)
        off += 4
    answers = []
    for _ in range(an):
        if resp[off] & 0xC0 == 0xC0:
            off += 2
        else:
            _, off = dns_decode_name(resp, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        rdata = resp[off:off + rdlen]
        off += rdlen
        answers.append((rtype, rclass, ttl, rdata))
    return {"id": qid, "flags": flags, "rcode": flags & 0xF, "qd": qd, "an": an,
            "tc": bool(flags & 0x0200), "answers": answers}


def udp_ask(port, packet, timeout=2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
        return data
    finally:
        sock.close()


class DnsTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.log = self.dir / "dns.jsonl"
        self.ready = self.dir / "dns.ready"
        self.proc, self.info = start_server(
            ["dns", "--host", "127.0.0.1", "--port", "0",
             "--records", "example.test=192.0.2.10",
             "--records", "v6.example.test=2001:db8::1",
             "--records", "txt.example.test=TXT:hello world",
             "--records", "srv.example.test=SRV:10 20 8080 target.example.test",
             "--records", "10.2.0.192.in-addr.arpa=PTR:host.example.test",
             "--ttl", "30", "--log", str(self.log), "--ready-file", str(self.ready)],
            str(self.ready))
        self.port = self.info["port"]

    def tearDown(self):
        stop_server(self.proc)
        self.td.cleanup()

    def test_a_record(self):
        r = dns_parse(udp_ask(self.port, dns_query("example.test", 1)))
        self.assertEqual(r["id"], 0x1234)
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 1)
        rtype, rclass, ttl, rdata = r["answers"][0]
        self.assertEqual((rtype, rclass, ttl), (1, 1, 30))
        self.assertEqual(rdata, socket.inet_aton("192.0.2.10"))
        # case-insensitive match
        r = dns_parse(udp_ask(self.port, dns_query("EXAMPLE.TEST", 1)))
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 1)

    def test_aaaa_record(self):
        r = dns_parse(udp_ask(self.port, dns_query("v6.example.test", 28)))
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 1)
        rtype, _, _, rdata = r["answers"][0]
        self.assertEqual(rtype, 28)
        self.assertEqual(rdata, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))

    def test_txt_record(self):
        r = dns_parse(udp_ask(self.port, dns_query("txt.example.test", 16)))
        self.assertEqual(r["an"], 1)
        rtype, _, _, rdata = r["answers"][0]
        self.assertEqual(rtype, 16)
        self.assertEqual(rdata, b"\x0bhello world")

    def test_srv_record(self):
        r = dns_parse(udp_ask(self.port, dns_query("srv.example.test", 33)))
        self.assertEqual(r["an"], 1)
        rtype, _, _, rdata = r["answers"][0]
        self.assertEqual(rtype, 33)
        pri, weight, port = struct.unpack("!HHH", rdata[:6])
        self.assertEqual((pri, weight, port), (10, 20, 8080))
        target, _ = dns_decode_name(rdata, 6)
        self.assertEqual(target, "target.example.test")

    def test_ptr_record(self):
        r = dns_parse(udp_ask(self.port, dns_query("10.2.0.192.in-addr.arpa", 12)))
        self.assertEqual(r["an"], 1)
        rtype, _, _, rdata = r["answers"][0]
        self.assertEqual(rtype, 12)
        target, _ = dns_decode_name(rdata, 0)
        self.assertEqual(target, "host.example.test")

    def test_nxdomain_and_nodata(self):
        r = dns_parse(udp_ask(self.port, dns_query("missing.test", 1)))
        self.assertEqual(r["rcode"], 3)
        self.assertEqual(r["an"], 0)
        # known name, unconfigured type -> NODATA
        r = dns_parse(udp_ask(self.port, dns_query("example.test", 28)))
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 0)

    def test_malformed_packets_do_not_crash(self):
        # 12-byte header claiming one question, none present -> FORMERR
        bad = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0)
        r = dns_parse(udp_ask(self.port, bad))
        self.assertEqual(r["id"], 0xBEEF)
        self.assertEqual(r["rcode"], 1)
        # compression pointer loop -> FORMERR, same id
        loop = struct.pack("!HHHHHH", 0x0BAD, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        r = dns_parse(udp_ask(self.port, loop))
        self.assertEqual(r["id"], 0x0BAD)
        self.assertEqual(r["rcode"], 1)
        # truncated question -> FORMERR
        trunc = struct.pack("!HHHHHH", 0x0ABC, 0x0100, 1, 0, 0, 0) + b"\x07exa"
        r = dns_parse(udp_ask(self.port, trunc))
        self.assertEqual(r["id"], 0x0ABC)
        self.assertEqual(r["rcode"], 1)
        # non-QUERY opcode -> NOTIMP
        notify = struct.pack("!HHHHHH", 0x0DEF, 0x2000, 0, 0, 0, 0)
        r = dns_parse(udp_ask(self.port, notify))
        self.assertEqual(r["rcode"], 4)
        # still alive
        r = dns_parse(udp_ask(self.port, dns_query("example.test", 1, qid=0x7777)))
        self.assertEqual((r["id"], r["rcode"], r["an"]), (0x7777, 0, 1))
        r = dns_parse(udp_ask(self.port, dns_query("missing.test", 1, qid=0x7778)))
        self.assertEqual(r["rcode"], 3)
        # log recorded the good, NXDOMAIN and malformed queries
        lines = [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]
        self.assertTrue(any(l["name"] == "example.test" and l["rcode"] == 0 and l["answers"] == 1 for l in lines))
        self.assertTrue(any(l["rcode"] == 3 and l["name"] == "missing.test" for l in lines))
        self.assertTrue(any(l["rcode"] == 1 for l in lines))
        self.assertEqual(stat.S_IMODE(os.stat(self.log).st_mode), 0o600)

    def test_query_log(self):
        udp_ask(self.port, dns_query("example.test", 1))
        time.sleep(0.1)
        lines = [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["name"], "example.test")
        self.assertEqual(lines[0]["qtype"], "A")
        self.assertEqual(lines[0]["rcode_name"], "NOERROR")
        self.assertEqual(lines[0]["client"], "127.0.0.1")


class DnsWildcardTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ready = Path(self.td.name) / "ready"
        self.proc, self.info = start_server(
            ["dns", "--port", "0", "--wildcard", "--default-ip", "127.0.0.1",
             "--ready-file", str(self.ready)], str(self.ready))
        self.port = self.info["port"]

    def tearDown(self):
        stop_server(self.proc)
        self.td.cleanup()

    def test_wildcard_a(self):
        r = dns_parse(udp_ask(self.port, dns_query("anything.test", 1)))
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 1)
        self.assertEqual(r["answers"][0][3], socket.inet_aton("127.0.0.1"))
        # AAAA has no v4 answer -> NODATA, not NXDOMAIN
        r = dns_parse(udp_ask(self.port, dns_query("anything.test", 28)))
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["an"], 0)


# ---------------------------------------------------------------------------
# Leases


NDJSON_LEASES = "\n".join([
    json.dumps({"type": "ap_lease", "event": "ack", "aid": 1, "mac": "aa:bb:cc:dd:ee:01",
                "ip": "192.168.50.10", "dns": "192.168.50.1", "lease_sec": 600}),
    json.dumps({"type": "ap_lease", "event": "ack", "aid": 2, "mac": "aa:bb:cc:dd:ee:02",
                "ip": "192.168.50.11", "dns": None, "lease_sec": 600}),
    json.dumps({"type": "ap_lease", "event": "expire", "aid": 2, "mac": "aa:bb:cc:dd:ee:02",
                "ip": "192.168.50.11", "dns": None, "lease_sec": 600}),
    json.dumps({"type": "ap_lease", "event": "ack", "aid": 3, "mac": "aa:bb:cc:dd:ee:03",
                "ip": "192.168.50.12", "dns": None, "lease_sec": 600}),
    json.dumps({"type": "ap_lease", "event": "release", "aid": 3, "mac": "aa:bb:cc:dd:ee:03",
                "ip": "192.168.50.12", "dns": None, "lease_sec": 600}),
    json.dumps({"type": "ap_lease", "event": "ack", "aid": 4, "mac": "aa:bb:cc:dd:ee:04",
                "ip": "192.168.50.10", "dns": None, "lease_sec": 600}),
    json.dumps({"type": "scan", "bssid": "00:11:22:33:44:55", "ssid": "other-event"}),
])

DNSMASQ_LEASES = """\
# dnsmasq lease file
1700000100 aa:bb:cc:dd:ee:01 192.168.50.10 phone 01:aa:bb:cc:dd:ee:01
1699999999 aa:bb:cc:dd:ee:02 192.168.50.11 * *
0 aa:bb:cc:dd:ee:03 192.168.50.12 laptop *
1700000200 aa:bb:cc:dd:ee:04 192.168.50.10 dup *
"""


class LeaseTests(unittest.TestCase):
    def test_ndjson_events(self):
        s = netsim.summarize_leases(NDJSON_LEASES, now=1700000000,
                                    ip_range=netsim.parse_lease_range("192.168.50.10-192.168.50.20"))
        by_mac = {l["mac"]: l for l in s["leases"]}
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["state"], "conflict")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:02"]["state"], "expired")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:03"]["state"], "released")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:04"]["state"], "active")
        self.assertEqual((s["active"], s["expired"], s["released"], s["conflict"]), (1, 1, 1, 1))
        self.assertEqual(s["conflicts"], [{"type": "ip", "value": "192.168.50.10",
                                           "macs": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:04"]}])
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:04"]["lease_sec"], 600)
        self.assertEqual(s["skipped_lines"], 0)
        u = s["utilization"]
        self.assertEqual((u["total"], u["used"], u["free"]), (11, 1, 10))
        self.assertAlmostEqual(u["percent"], 9.09, places=2)

    def test_ndjson_with_timestamps(self):
        text = "\n".join([
            json.dumps({"type": "ap_lease", "event": "ack", "mac": "aa:bb:cc:dd:ee:01",
                        "ip": "10.0.0.5", "lease_sec": 100, "ts": 1000}),
            json.dumps({"type": "ap_lease", "event": "ack", "mac": "aa:bb:cc:dd:ee:02",
                        "ip": "10.0.0.6", "lease_sec": 100, "ts": 1500}),
        ])
        s = netsim.summarize_leases(text, now=1600)
        by_mac = {l["mac"]: l for l in s["leases"]}
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["expiry"], 1100)
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:02"]["expiry"], 1600)

    def test_dnsmasq_lines_and_utilization(self):
        s = netsim.summarize_leases(DNSMASQ_LEASES, now=1700000000,
                                    ip_range=netsim.parse_lease_range("192.168.50.10-192.168.50.12"))
        by_mac = {l["mac"]: l for l in s["leases"]}
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["state"], "active")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["hostname"], "phone")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["clientid"], "01:aa:bb:cc:dd:ee:01")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:02"]["state"], "expired")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:03"]["state"], "active")
        self.assertIsNone(by_mac["aa:bb:cc:dd:ee:03"]["expiry"])  # expiry 0 = infinite
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:03"]["hostname"], "laptop")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:04"]["hostname"], "dup")
        self.assertEqual(s["active"], 3)
        self.assertEqual(s["expired"], 1)
        self.assertEqual(s["conflicts"], [{"type": "ip", "value": "192.168.50.10",
                                           "macs": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:04"]}])
        u = s["utilization"]
        self.assertEqual((u["start"], u["end"], u["total"], u["used"], u["free"]), ("192.168.50.10", "192.168.50.12", 3, 2, 1))
        self.assertAlmostEqual(u["percent"], 66.67, places=2)

    def test_malformed_lines_are_counted(self):
        text = "garbage line\n{bad json\n{\"type\":\"ap_lease\",\"event\":\"ack\",\"mac\":\"nope\",\"ip\":\"1.2.3.4\"}\n"
        s = netsim.summarize_leases(text, now=1)
        self.assertEqual(s["leases"], [])
        self.assertEqual(s["skipped_lines"], 3)

    def test_range_validation(self):
        with self.assertRaises(ValueError):
            netsim.parse_lease_range("192.168.1.20-192.168.1.10")
        with self.assertRaises(ValueError):
            netsim.parse_lease_range("nonsense")
        self.assertEqual(netsim.parse_lease_range("10.0.0.1-10.0.0.4"), (0x0A000001, 0x0A000004))

    def test_cli_json(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "leases.log"
            path.write_text(DNSMASQ_LEASES)
            r = subprocess.run([sys.executable, str(TOOL), "leases", str(path), "--now", "1700000000",
                                "--range", "192.168.50.10-192.168.50.12", "--json"],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["active"], 3)
            self.assertEqual(obj["utilization"]["used"], 2)
            # text mode + stdin
            r2 = subprocess.run([sys.executable, str(TOOL), "leases", "--now", "1700000000"],
                                input=DNSMASQ_LEASES, capture_output=True, text=True, timeout=10)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("3 active", r2.stdout)
            self.assertIn("conflict: IP 192.168.50.10", r2.stdout)
            # bad range exits 2
            r3 = subprocess.run([sys.executable, str(TOOL), "leases", str(path), "--range", "bad"],
                                capture_output=True, text=True, timeout=10)
            self.assertEqual(r3.returncode, 2)


# ---------------------------------------------------------------------------
# DHCP


def dhcp_packet(msg_type, mac, xid=0x11223344, requested=None, ciaddr="0.0.0.0"):
    pkt = bytearray(240)
    pkt[0] = 1
    pkt[1] = 1
    pkt[2] = 6
    pkt[4:8] = struct.pack("!I", xid)
    pkt[10:12] = struct.pack("!H", 0x8000)
    pkt[12:16] = socket.inet_aton(ciaddr)
    pkt[28:34] = mac
    pkt[236:240] = b"\x63\x82\x53\x63"
    opts = bytearray()
    opts += bytes([53, 1, msg_type])
    if requested:
        opts += bytes([50, 4]) + socket.inet_aton(requested)
    opts += bytes([55, 3, 1, 3, 6])
    opts += b"\xff"
    return bytes(pkt) + bytes(opts)


def dhcp_parse(data):
    assert len(data) >= 240 and data[0] == 2 and data[236:240] == b"\x63\x82\x53\x63", data[:8]
    opts = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        length = data[i + 1]
        opts[code] = data[i + 2:i + 2 + length]
        i += 2 + length
    return {
        "xid": struct.unpack("!I", data[4:8])[0],
        "yiaddr": socket.inet_ntoa(data[16:20]),
        "chaddr": data[28:34],
        "opts": opts,
        "msg_type": opts[53][0] if 53 in opts else None,
    }


class DhcpTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.log = self.dir / "dhcp.jsonl"
        self.ready = self.dir / "dhcp.ready"
        self.proc, self.info = start_server(
            ["dhcp", "--host", "127.0.0.1", "--port", "0", "--range", "10.9.0.10-10.9.0.12",
             "--lease", "120", "--server-id", "10.9.0.1", "--router", "10.9.0.1",
             "--dns", "10.9.0.1", "--domain", "lab.test", "--log", str(self.log),
             "--ready-file", str(self.ready)], str(self.ready))
        self.port = self.info["port"]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(2.0)

    def tearDown(self):
        self.sock.close()
        stop_server(self.proc)
        self.td.cleanup()

    def exchange(self, packet, expect=True, timeout=2.0):
        self.sock.settimeout(timeout)
        self.sock.sendto(packet, ("127.0.0.1", self.port))
        if not expect:
            with self.assertRaises(socket.timeout):
                self.sock.recvfrom(4096)
            return None
        data, _ = self.sock.recvfrom(4096)
        return dhcp_parse(data)

    def test_discover_offer_request_ack(self):
        mac = bytes.fromhex("020000000101")
        offer = self.exchange(dhcp_packet(1, mac, xid=0xCAFE0001))
        self.assertEqual(offer["xid"], 0xCAFE0001)
        self.assertEqual(offer["msg_type"], 2)
        self.assertEqual(offer["yiaddr"], "10.9.0.10")
        self.assertEqual(offer["chaddr"], mac)
        self.assertEqual(offer["opts"][54], socket.inet_aton("10.9.0.1"))
        self.assertEqual(struct.unpack("!I", offer["opts"][51])[0], 120)
        self.assertEqual(offer["opts"][1], socket.inet_aton("255.255.255.0"))
        self.assertEqual(offer["opts"][3], socket.inet_aton("10.9.0.1"))
        self.assertEqual(offer["opts"][6], socket.inet_aton("10.9.0.1"))
        self.assertEqual(offer["opts"][15], b"lab.test")

        ack = self.exchange(dhcp_packet(3, mac, xid=0xCAFE0001, requested="10.9.0.10"))
        self.assertEqual(ack["msg_type"], 5)
        self.assertEqual(ack["yiaddr"], "10.9.0.10")
        self.assertEqual(struct.unpack("!I", ack["opts"][51])[0], 120)

        # second client gets the next free address
        mac2 = bytes.fromhex("020000000102")
        offer2 = self.exchange(dhcp_packet(1, mac2, xid=0xCAFE0002))
        self.assertEqual(offer2["yiaddr"], "10.9.0.11")
        ack2 = self.exchange(dhcp_packet(3, mac2, xid=0xCAFE0002, requested="10.9.0.11"))
        self.assertEqual((ack2["msg_type"], ack2["yiaddr"]), (5, "10.9.0.11"))

        # requesting another client's address -> NAK
        mac3 = bytes.fromhex("020000000103")
        nak = self.exchange(dhcp_packet(3, mac3, xid=0xCAFE0003, requested="10.9.0.10"))
        self.assertEqual(nak["msg_type"], 6)
        self.assertEqual(nak["yiaddr"], "0.0.0.0")

        # release frees the address for the next client
        self.exchange(dhcp_packet(7, mac, xid=0xCAFE0004, requested="10.9.0.10"), expect=False)
        offer3 = self.exchange(dhcp_packet(1, mac3, xid=0xCAFE0005))
        self.assertEqual(offer3["yiaddr"], "10.9.0.10")

        # renew: REQUEST with ciaddr and no option 50
        renew = self.exchange(dhcp_packet(3, mac2, xid=0xCAFE0006, ciaddr="10.9.0.11"))
        self.assertEqual((renew["msg_type"], renew["yiaddr"]), (5, "10.9.0.11"))

    def test_malformed_packet_is_ignored(self):
        self.exchange(b"junk", expect=False, timeout=0.4)
        bad_cookie = bytearray(dhcp_packet(1, bytes.fromhex("020000000109")))
        bad_cookie[236:240] = b"\x00\x00\x00\x00"
        self.exchange(bytes(bad_cookie), expect=False, timeout=0.4)
        offer = self.exchange(dhcp_packet(1, bytes.fromhex("020000000109")))
        self.assertEqual(offer["msg_type"], 2)

    def test_pool_exhaustion_no_free(self):
        macs = [bytes.fromhex("0200000002%02x" % i) for i in range(3)]
        for i, mac in enumerate(macs):
            offer = self.exchange(dhcp_packet(1, mac, xid=0x1000 + i))
            ack = self.exchange(dhcp_packet(3, mac, xid=0x1000 + i, requested=offer["yiaddr"]))
            self.assertEqual(ack["msg_type"], 5)
        self.exchange(dhcp_packet(1, bytes.fromhex("0200000002ff"), xid=0x1FFF), expect=False, timeout=0.4)

    def test_event_log(self):
        mac = bytes.fromhex("020000000301")
        offer = self.exchange(dhcp_packet(1, mac, xid=1))
        self.exchange(dhcp_packet(3, mac, xid=1, requested=offer["yiaddr"]))
        time.sleep(0.1)
        lines = [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]
        self.assertEqual([l["event"] for l in lines], ["discover", "request"])
        self.assertEqual(lines[0]["result"], "offer")
        self.assertEqual(lines[1]["result"], "ack")
        self.assertEqual(lines[1]["ip"], offer["yiaddr"])
        self.assertEqual(stat.S_IMODE(os.stat(self.log).st_mode), 0o600)


class ClientPolicyAndHardeningTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_client_ip_allowed_loopback_vs_wildcard(self):
        # Default loopback bind stays loopback-only.
        self.assertTrue(netsim.client_ip_allowed("127.0.0.1", "127.0.0.1"))
        self.assertTrue(netsim.client_ip_allowed("::1", "::1"))
        self.assertFalse(netsim.client_ip_allowed("192.168.50.25", "127.0.0.1"))
        self.assertFalse(netsim.client_ip_allowed("10.0.0.5", "::1"))
        # Wildcard bind accepts RFC1918 / ULA / link-local and IPv4-mapped LAN, not public IPs.
        for ip in ("10.1.2.3", "172.16.9.4", "192.168.50.25", "169.254.3.4",
                   "fd00::1234", "::ffff:192.168.1.8"):
            self.assertTrue(netsim.client_ip_allowed(ip, "0.0.0.0"), ip)
            self.assertTrue(netsim.client_ip_allowed(ip, "::"), ip)
        for ip in ("8.8.8.8", "203.0.113.7", "2001:4860:4860::8888"):
            self.assertFalse(netsim.client_ip_allowed(ip, "0.0.0.0"), ip)
            self.assertFalse(netsim.client_ip_allowed(ip, "::"), ip)
        self.assertFalse(netsim.client_ip_allowed("not-an-ip", "0.0.0.0"))
        # DHCP pre-lease sources are unspecified addresses, allowed only for the DHCP listener.
        self.assertTrue(netsim.dhcp_client_allowed("0.0.0.0", "127.0.0.1"))
        self.assertTrue(netsim.dhcp_client_allowed("::", "::1"))
        self.assertFalse(netsim.dhcp_client_allowed("8.8.8.8", "0.0.0.0"))
        # Local bind-interface subnet (CGNAT 100.64.0.0/10 is outside RFC1918).
        orig = netsim.local_bind_ips
        netsim.local_bind_ips = lambda _h: {ipaddress.ip_address("100.64.5.1")}
        try:
            self.assertTrue(netsim.client_ip_allowed("100.64.5.200", "0.0.0.0"))
            self.assertFalse(netsim.client_ip_allowed("100.64.5.200", "127.0.0.1"))
        finally:
            netsim.local_bind_ips = orig

    def _inprocess_request(self, client_ip, bind_host="0.0.0.0", path="/upload", body=b"lan-body"):
        cfg = {
            "scheme": "http", "captive_portal": True, "portal_url": "/captive",
            "log_file": None,
            "allowed_hosts": {bind_host, "localhost", "127.0.0.1", "::1"},
            "bind_host": bind_host, "wildcard_bind": bind_host in ("0.0.0.0", "::"),
        }
        fake_server = types.SimpleNamespace(
            cfg=cfg, stats_lock=threading.Lock(), log_lock=threading.Lock(),
            stats={"requests": 0, "bytes_in": 0, "bytes_out": 0, "paths": {}},
        )
        c1, c2 = socket.socketpair()
        try:
            raw = (f"POST {path} HTTP/1.1\r\nHost: 192.168.50.1:8080\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
            c2.sendall(raw)
            h = netsim.SimHTTPHandler.__new__(netsim.SimHTTPHandler)
            h.request = c1
            h.connection = c1
            h.client_address = (client_ip, 54321)
            h.server = fake_server
            h.setup()
            h.handle_one_request()
            h.wfile.flush()
            c1.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                chunk = c2.recv(4096)
                if not chunk:
                    break
                out += chunk
            h.rfile.close()
            h.wfile.close()
            head, _, bdy = out.partition(b"\r\n\r\n")
            return int(head.split(b" ")[1]), bdy
        finally:
            c1.close()
            c2.close()

    def test_upload_and_echo_source_policy_and_lan_host_header(self):
        payload = b"hello-lan"
        # LAN client on wildcard bind: /upload and /echo return 200 (not captive 302, not 403).
        status, body = self._inprocess_request("192.168.50.25", "0.0.0.0", "/upload", payload)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["sha256"], hashlib.sha256(payload).hexdigest())
        status, body = self._inprocess_request("192.168.50.25", "0.0.0.0", "/echo", payload)
        self.assertEqual(status, 200)
        echo = json.loads(body)
        self.assertEqual(echo["body"], payload.decode())
        self.assertEqual(echo["client"], "192.168.50.25")
        # Loopback client still accepted on wildcard bind.
        self.assertEqual(self._inprocess_request("127.0.0.1")[0], 200)
        # Public client on wildcard bind and non-loopback client on loopback bind refused.
        self.assertEqual(self._inprocess_request("203.0.113.9")[0], 403)
        self.assertEqual(self._inprocess_request("192.168.50.25", "127.0.0.1")[0], 403)

    def test_live_loopback_client_on_wildcard_bind(self):
        ready = self.dir / "wildcard.ready"
        proc, info = start_server(
            ["http", "--host", "0.0.0.0", "--port", "0", "--captive-portal",
             "--ready-file", str(ready)], str(ready))
        try:
            self.assertEqual(info["host"], "0.0.0.0")
            conn = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=5)
            try:
                conn.request("POST", "/upload", body=b"loop-wild",
                             headers={"Host": f"127.0.0.1:{info['port']}"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read())["bytes"], 9)
            finally:
                conn.close()
        finally:
            stop_server(proc)

    def test_symlink_and_fifo_file_hardening_no_hang(self):
        victim = self.dir / "victim.txt"
        victim.write_text("keep")
        link = self.dir / "link.log"
        link.symlink_to(victim)
        with self.assertRaises(OSError):
            netsim._open_log(str(link))
        with self.assertRaises(OSError):
            netsim._write_ready(str(link), {"port": 1})
        self.assertEqual(victim.read_text(), "keep")
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)

        fifo = self.dir / "fifo"
        os.mkfifo(str(fifo))
        # Subprocess check proves O_NONBLOCK prevents open() hangs on FIFOs.
        code = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('ns', sys.argv[1])\n"
            "ns = importlib.util.module_from_spec(spec); spec.loader.exec_module(ns)\n"
            "for fn in (lambda p: ns._open_log(p), lambda p: ns._open_regular_input(p).close()):\n"
            "    try:\n"
            "        fn(sys.argv[2])\n"
            "        sys.exit(9)\n"
            "    except OSError:\n"
            "        pass\n"
        )
        r = subprocess.run([sys.executable, "-c", code, str(TOOL), str(fifo)],
                           capture_output=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        # CLI leases on FIFO exits 2 cleanly without blocking.
        r2 = subprocess.run([sys.executable, str(TOOL), "leases", str(fifo)],
                            capture_output=True, timeout=5)
        self.assertEqual(r2.returncode, 2)

    def _raw_http(self, raw_bytes, host="127.0.0.1", portal_url="/captive"):
        cfg = {
            "scheme": "http", "captive_portal": False, "portal_url": portal_url,
            "log_file": None,
            "allowed_hosts": {host, "localhost", "127.0.0.1", "::1"},
            "bind_host": host, "local_bind_ips": set(), "wildcard_bind": False,
        }
        fake_server = types.SimpleNamespace(
            cfg=cfg, stats_lock=threading.Lock(), log_lock=threading.Lock(),
            stats={"requests": 0, "bytes_in": 0, "bytes_out": 0, "paths": {}},
        )
        c1, c2 = socket.socketpair()
        try:
            c2.sendall(raw_bytes)
            h = netsim.SimHTTPHandler.__new__(netsim.SimHTTPHandler)
            h.request = c1
            h.connection = c1
            h.client_address = ("127.0.0.1", 54321)
            h.server = fake_server
            h.setup()
            h.handle_one_request()
            h.wfile.flush()
            c1.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                chunk = c2.recv(4096)
                if not chunk:
                    break
                out += chunk
            h.rfile.close()
            h.wfile.close()
            head, _, body = out.partition(b"\r\n\r\n")
            return head.decode("latin1"), body
        finally:
            c1.close()
            c2.close()

    def test_smuggling_crlf_head_download_port_and_ipv6(self):
        # Transfer-Encoding rejected with 501 and Connection: close.
        head, _ = self._raw_http(
            b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        self.assertIn(" 501 ", head.splitlines()[0])
        self.assertIn("connection: close", head.lower())
        # Duplicate Content-Length rejected with 400.
        head, _ = self._raw_http(
            b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc")
        self.assertIn(" 400 ", head.splitlines()[0])
        # Non-digit Content-Length (+5, 1_0) rejected with 400.
        for bad_cl in (b"+5", b"1_0", b"-1"):
            head, _ = self._raw_http(
                b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + bad_cl + b"\r\n\r\n")
            self.assertIn(" 400 ", head.splitlines()[0], bad_cl)
        # Non-zero body on GET rejected with 400 and Connection: close.
        head, _ = self._raw_http(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\ntest")
        self.assertIn(" 400 ", head.splitlines()[0])
        self.assertIn("connection: close", head.lower())
        # Zero Content-Length on GET stays allowed.
        head, _ = self._raw_http(
            b"GET /generate_204 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        self.assertIn(" 204 ", head.splitlines()[0])
        # CRLF header value in _respond is blocked (500, no injected header).
        head, _ = self._raw_http(
            b"GET /redirect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            portal_url="http://ok.test/\r\nX-Evil: 1")
        self.assertIn(" 500 ", head.splitlines()[0])
        self.assertNotIn("X-Evil", head)
        # HEAD /download reports Content-Length without allocating 64 MiB.
        head, body = self._raw_http(
            f"HEAD /download?bytes={netsim.MAX_BODY_BYTES} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
        self.assertIn(" 200 ", head.splitlines()[0])
        self.assertIn(f"Content-Length: {netsim.MAX_BODY_BYTES}", head)
        self.assertEqual(body, b"")
        # CLI validation: unsafe --portal-url, out-of-range --port, IPv6 host for dhcp.
        for args in (
            ["http", "--portal-url", "javascript:alert(1)"],
            ["http", "--portal-url", "/ok\r\nX-Evil: 1"],
            ["http", "--portal-url", "//evil.test/x"],
            ["http", "--port", "70000"],
            ["dns", "--port", "70000"],
            ["dhcp", "--port", "70000"],
            ["dhcp", "--host", "::1"],
        ):
            r = subprocess.run([sys.executable, str(TOOL)] + args,
                               capture_output=True, text=True, timeout=5)
            self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
        # IPv6 HTTP bind works on ::1 when available.
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s6.bind(("::1", 0))
            s6.close()
        except OSError:
            return
        ready6 = self.dir / "v6.ready"
        proc6, info6 = start_server(["http", "--host", "::1", "--port", "0", "--ready-file", str(ready6)],
                                    str(ready6))
        try:
            conn = http.client.HTTPConnection("::1", info6["port"], timeout=5)
            try:
                conn.request("GET", "/generate_204")
                self.assertEqual(conn.getresponse().status, 204)
            finally:
                conn.close()
        finally:
            stop_server(proc6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
