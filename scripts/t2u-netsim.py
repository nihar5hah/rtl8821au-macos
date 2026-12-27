#!/usr/bin/env python3
"""Local network services for lab simulation (stdlib only).

Subcommands:
  http    threaded HTTP/HTTPS test server (captive portal, echo, upload,
          download, redirect, status)
  dns     UDP DNS responder (A/AAAA/PTR/SRV/TXT, wildcard, NXDOMAIN)
  leases  summarize t2u --json ap_lease NDJSON or dnsmasq lease logs
  dhcp    minimal DHCP DISCOVER/OFFER/REQUEST/ACK test responder

Every server binds loopback by default and accepts --port 0 for an ephemeral
port. The chosen endpoint is printed on stdout and optionally written to
--ready-file as JSON. Nothing here touches real hardware.
"""

import argparse
from collections import defaultdict
import errno
import fcntl
import hashlib
import http.server
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import stat
import struct
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")

# ---------------------------------------------------------------------------
# Shared helpers


def _open_regular_fd(path, flags, mode=0o600):
    flags |= os.O_NONBLOCK | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular file path: {path}")
        if flags & os.O_WRONLY:
            os.fchmod(fd, mode)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return fd
    except Exception:
        os.close(fd)
        raise


def _open_regular_input(path, encoding="utf-8"):
    fd = _open_regular_fd(path, os.O_RDONLY)
    try:
        return os.fdopen(fd, "r", encoding=encoding, errors="replace")
    except Exception:
        os.close(fd)
        raise


def _open_log(path):
    if not path:
        return None
    fd = _open_regular_fd(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8")


def _write_ready(path, info):
    if not path:
        return
    fd = _open_regular_fd(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(info, f)
        f.write("\n")


def _install_sigterm():
    def handler(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, handler)


def format_url(scheme, host, port):
    if ":" in host and not host.startswith("["):
        return f"{scheme}://[{host}]:{port}"
    return f"{scheme}://{host}:{port}"


def _ip_int(s):
    return int(ipaddress.IPv4Address(s))


def _int_ip(n):
    return str(ipaddress.IPv4Address(n))


# ---------------------------------------------------------------------------
# HTTP / HTTPS simulation server

MAX_BODY_BYTES = 64 * 1024 * 1024
DOWNLOAD_PATTERN = bytes(range(64))
KNOWN_PATHS = ("/", "/generate_204", "/echo", "/status", "/download", "/upload", "/redirect", "/captive")

INDEX_HTML = (
    "<!doctype html><html><head><meta charset='utf-8'><title>t2u-netsim</title></head>"
    "<body><h1>t2u-netsim HTTP test server</h1><ul>"
    "<li><a href='/generate_204'>/generate_204</a> (captive portal detection)</li>"
    "<li><a href='/echo'>/echo</a> (echo method, headers and body)</li>"
    "<li><a href='/status'>/status</a> (JSON statistics)</li>"
    "<li><a href='/download?bytes=1024'>/download?bytes=N</a> (deterministic payload)</li>"
    "<li>/upload (POST size and SHA-256)</li>"
    "<li><a href='/redirect'>/redirect</a> (302)</li>"
    "<li><a href='/captive'>/captive</a> (captive portal page)</li>"
    "</ul></body></html>"
).encode()

CAPTIVE_HTML = (
    "<!doctype html><html><head><meta charset='utf-8'><title>Captive Portal</title></head>"
    "<body><h1>Captive portal test page</h1>"
    "<p>This is a local t2u-netsim captive portal simulation.</p>"
    "<form method='post' action='/upload'><input name='token' placeholder='Access code'>"
    "<button type='submit'>Continue</button></form></body></html>"
).encode()


def _validate_portal_url(url):
    if not isinstance(url, str) or not url:
        raise ValueError("--portal-url must not be empty")
    if "\r" in url or "\n" in url:
        raise ValueError("--portal-url must not contain CR/LF characters")
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"--portal-url must use http:// or https://: {url!r}")
        return
    if not url.startswith("/") or url.startswith("//"):
        raise ValueError(f"--portal-url must be an absolute http(s) URL or a path starting with '/': {url!r}")


class SimHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, cfg):
        self.address_family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        self.cfg = cfg
        self.started = time.time()
        self.stats_lock = threading.Lock()
        self.log_lock = threading.Lock()
        self.stats = {"requests": 0, "bytes_in": 0, "bytes_out": 0, "paths": {}}
        super().__init__(addr, handler)


class SimHTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "t2u-netsim/1.0"
    sys_version = ""
    timeout = 10

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_PATCH(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_OPTIONS(self):
        self._dispatch()

    def _read_body(self, clen):
        if clen is None:
            return b"", None
        clen = clen.strip()
        if not clen or not (clen.isascii() and clen.isdigit()):
            self.close_connection = True
            return b"", (400, b'{"error":"invalid Content-Length"}')
        n = int(clen)
        if n > MAX_BODY_BYTES:
            self.close_connection = True
            return b"", (413, b'{"error":"request body too large"}')
        if n == 0:
            return b"", None
        try:
            data = self.rfile.read(n)
        except (OSError, socket.timeout):
            self.close_connection = True
            return b"", (408, b'{"error":"request timeout"}')
        if len(data) != n:
            self.close_connection = True
            return b"", (400, b'{"error":"truncated request body"}')
        return data, None

    def _host_allowed(self, host):
        if not host:
            return True
        h = host.strip().lower()
        if h.startswith("["):
            end = h.find("]")
            h = h[1:end] if end != -1 else h
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
        if h in self.server.cfg["allowed_hosts"]:
            return True
        if self.server.cfg.get("wildcard_bind"):
            try:
                ip = ipaddress.ip_address(h.split("%", 1)[0])
            except ValueError:
                return False
            return ip.is_loopback or is_lan_ip(ip)
        return False

    def _dispatch(self):
        cfg = self.server.cfg
        if not client_ip_allowed(self.client_address[0], cfg.get("bind_host", ""),
                                 cfg.get("local_bind_ips")):
            self._body_len = 0
            self.close_connection = True
            self._respond(403, b'{"error":"client address not allowed"}', "application/json", {})
            return
        parsed = urlsplit(self.path)
        path = parsed.path or "/"
        host = self.headers.get("Host", "")
        te_vals = self.headers.get_all("Transfer-Encoding")
        cl_vals = self.headers.get_all("Content-Length")
        body_in = b""
        pre_error = None
        if te_vals:
            self.close_connection = True
            pre_error = (501, b'{"error":"Transfer-Encoding not supported"}')
        elif cl_vals is not None and len(cl_vals) > 1:
            self.close_connection = True
            pre_error = (400, b'{"error":"multiple Content-Length headers"}')
        elif self.command in ("POST", "PUT", "PATCH", "DELETE"):
            body_in, pre_error = self._read_body(cl_vals[0] if cl_vals else None)
        elif cl_vals is not None:
            cl_str = cl_vals[0].strip()
            if not cl_str or not (cl_str.isascii() and cl_str.isdigit()):
                self.close_connection = True
                pre_error = (400, b'{"error":"invalid Content-Length"}')
            elif int(cl_str) > 0:
                self.close_connection = True
                pre_error = (400, b'{"error":"request body not allowed"}')
        self._body_len = len(body_in)

        status, body, ctype, extra = 200, b"", "application/json", {}
        content_length = None
        portal_path = urlsplit(cfg["portal_url"]).path or "/"

        if pre_error is not None:
            status, body = pre_error
        elif (cfg["captive_portal"] and path not in ("/captive", portal_path)
              and not self._host_allowed(host)):
            status, body, extra = 302, b"", {"Location": cfg["portal_url"]}
        elif path == "/generate_204":
            if self.command in ("GET", "HEAD"):
                status, body = 204, b""
            else:
                status, body, extra = 405, b'{"error":"method not allowed"}', {"Allow": "GET, HEAD"}
        elif path == "/echo":
            payload = {
                "method": self.command,
                "path": self.path,
                "headers": {k: v for k, v in self.headers.items()},
                "body": body_in.decode("utf-8", "replace"),
                "body_len": len(body_in),
                "client": self.client_address[0],
            }
            status, body = 200, json.dumps(payload).encode()
        elif path == "/status":
            with self.server.stats_lock:
                snap = {
                    "requests": self.server.stats["requests"],
                    "bytes_in": self.server.stats["bytes_in"],
                    "bytes_out": self.server.stats["bytes_out"],
                    "paths": dict(self.server.stats["paths"]),
                }
            payload = {
                "service": "t2u-netsim",
                "scheme": cfg["scheme"],
                "captive_portal": cfg["captive_portal"],
                "portal_url": cfg["portal_url"],
                "uptime": round(time.time() - self.server.started, 3),
            }
            payload.update(snap)
            status, body = 200, json.dumps(payload).encode()
        elif path == "/download":
            raw = parse_qs(parsed.query).get("bytes", ["1024"])[0]
            try:
                n = int(raw)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY_BYTES:
                status, body = 400, json.dumps({"error": f"bytes must be 0..{MAX_BODY_BYTES}"}).encode()
            elif self.command == "HEAD":
                status, body, ctype, content_length = 200, b"", "application/octet-stream", n
            else:
                reps = (n + len(DOWNLOAD_PATTERN) - 1) // len(DOWNLOAD_PATTERN)
                status, body, ctype = 200, (DOWNLOAD_PATTERN * reps)[:n], "application/octet-stream"
        elif path == "/upload":
            if self.command != "POST":
                status, body, extra = 405, b'{"error":"method not allowed"}', {"Allow": "POST"}
            else:
                payload = {
                    "bytes": len(body_in),
                    "sha256": hashlib.sha256(body_in).hexdigest(),
                    "content_type": self.headers.get("Content-Type", ""),
                }
                status, body = 200, json.dumps(payload).encode()
        elif path == "/redirect":
            status, body, extra = 302, b"", {"Location": cfg["portal_url"]}
        elif path == "/captive":
            status, body, ctype = 200, CAPTIVE_HTML, "text/html; charset=utf-8"
        elif path == "/":
            if self.command not in ("GET", "HEAD"):
                status, body, extra = 405, b'{"error":"method not allowed"}', {"Allow": "GET, HEAD"}
            elif "application/json" in self.headers.get("Accept", ""):
                payload = {"service": "t2u-netsim", "scheme": cfg["scheme"], "endpoints": list(KNOWN_PATHS)}
                status, body = 200, json.dumps(payload).encode()
            else:
                status, body, ctype = 200, INDEX_HTML, "text/html; charset=utf-8"
        elif cfg["captive_portal"]:
            status, body, extra = 302, b"", {"Location": cfg["portal_url"]}
        else:
            status, body = 404, json.dumps({"error": "not found", "path": path}).encode()

        self._respond(status, body, ctype, extra, content_length=content_length)

    def _respond(self, status, body, ctype, extra, content_length=None):
        def _has_crlf(val):
            s = str(val)
            return "\r" in s or "\n" in s

        if _has_crlf(ctype) or any(_has_crlf(k) or _has_crlf(v) for k, v in extra.items()):
            status = 500
            body = b'{"error":"invalid response header"}'
            ctype = "application/json"
            extra = {}
            content_length = None
            self.close_connection = True
        if self.close_connection and not any(k.lower() == "connection" for k in extra):
            extra = dict(extra)
            extra["Connection"] = "close"
        clen = len(body) if content_length is None else content_length
        sent = 0
        try:
            self.send_response(status)
            if status != 204:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(clen))
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and status != 204 and body:
                self.wfile.write(body)
                sent = len(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True
        self._account(status, sent)

    def _account(self, status, sent):
        path = urlsplit(self.path).path or "/"
        with self.server.stats_lock:
            st = self.server.stats
            st["requests"] += 1
            st["bytes_in"] += self._body_len
            st["bytes_out"] += sent
            st["paths"][path] = st["paths"].get(path, 0) + 1
        log_file = self.server.cfg["log_file"]
        if log_file is not None:
            rec = {
                "ts": round(time.time(), 6),
                "client": self.client_address[0],
                "method": self.command,
                "path": self.path,
                "status": status,
                "bytes_in": self._body_len,
                "bytes_out": sent,
                "host": self.headers.get("Host", ""),
            }
            with self.server.log_lock:
                try:
                    log_file.write(json.dumps(rec) + "\n")
                    log_file.flush()
                except OSError:
                    pass


WILDCARD_HOSTS = ("0.0.0.0", "::", "*", "")
LAN_CLIENT_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "fc00::/7", "fe80::/10",
))


def is_lan_ip(ip):
    return ip.is_loopback or any(
        ip.version == net.version and ip in net for net in LAN_CLIENT_NETWORKS
    )


def local_bind_ips(bind_host):
    """Local interface IPs (stdlib only) for same-subnet client checks on wildcard binds."""
    ips = set()
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, type=socket.SOCK_DGRAM)
    except OSError:
        infos = []
    for info in infos:
        try:
            ips.add(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except (ValueError, IndexError):
            pass
    for fam, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((target, 9))  # UDP connect sends no packets
                ips.add(ipaddress.ip_address(s.getsockname()[0].split("%", 1)[0]))
        except (OSError, ValueError):
            pass
    try:
        b = ipaddress.ip_address(str(bind_host).split("%", 1)[0])
        if not b.is_unspecified and not b.is_loopback:
            ips.add(b)
    except ValueError:
        pass
    return ips


def _on_local_interface_subnet(client_ip, local_ips):
    for lip in local_ips:
        if lip.version != client_ip.version or lip.is_loopback:
            continue
        prefix = 24 if lip.version == 4 else 64
        if client_ip in ipaddress.ip_network(f"{lip}/{prefix}", strict=False):
            return True
    return False


def dhcp_client_allowed(client_ip, bind_host, local_ips=None):
    """DHCP DISCOVER/REQUEST use src 0.0.0.0 (or ::) before a lease exists."""
    if str(client_ip) in ("0.0.0.0", "::"):
        return True
    return client_ip_allowed(client_ip, bind_host, local_ips)


def client_ip_allowed(client_ip, bind_host, local_ips=None):
    """Loopback binds allow loopback only; wildcard/LAN binds also allow RFC1918
    LAN and local interface subnets (never arbitrary public source IPs)."""
    try:
        ip = ipaddress.ip_address(str(client_ip).split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return True
    bind = (bind_host or "").strip().strip("[]").lower()
    try:
        b = ipaddress.ip_address(bind.split("%", 1)[0])
    except ValueError:
        b = None
    if bind not in WILDCARD_HOSTS and (b is None or b.is_loopback):
        return False
    if is_lan_ip(ip):
        return True
    if local_ips is None:
        local_ips = local_bind_ips(bind)
    return _on_local_interface_subnet(ip, local_ips)


def main_http(args):
    if not (0 <= args.port <= 65535):
        print("error: --port must be 0..65535", file=sys.stderr)
        return 2
    try:
        _validate_portal_url(args.portal_url)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if bool(args.tls_cert) != bool(args.tls_key):
        print("error: --tls-cert and --tls-key must be given together", file=sys.stderr)
        return 2
    try:
        log_file = _open_log(args.log)
    except OSError as exc:
        print(f"error: cannot open log {args.log}: {exc}", file=sys.stderr)
        return 2
    scheme = "https" if args.tls_cert else "http"
    local_ips = local_bind_ips(args.host)
    allowed = {args.host.lower(), "localhost", "127.0.0.1", "::1"}
    allowed |= {str(ip) for ip in local_ips}
    cfg = {
        "scheme": scheme,
        "captive_portal": args.captive_portal,
        "portal_url": args.portal_url,
        "log_file": log_file,
        "allowed_hosts": allowed,
        "bind_host": args.host,
        "local_bind_ips": local_ips,
        "wildcard_bind": args.host.lower() in WILDCARD_HOSTS,
    }
    try:
        server = SimHTTPServer((args.host, args.port), SimHTTPHandler, cfg)
    except OSError as exc:
        print(f"error: cannot bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        if log_file:
            log_file.close()
        return 1
    if args.tls_cert:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(args.tls_cert, args.tls_key)
            server.socket = ctx.wrap_socket(server.socket, server_side=True,
                                            do_handshake_on_connect=False)
        except (OSError, ssl.SSLError) as exc:
            print(f"error: TLS setup failed: {exc}", file=sys.stderr)
            server.server_close()
            if log_file:
                log_file.close()
            return 2
    port = server.server_address[1]
    _install_sigterm()
    try:
        _write_ready(args.ready_file, {"proto": "tcp", "scheme": scheme, "host": args.host,
                                       "port": port, "pid": os.getpid()})
    except OSError as exc:
        print(f"error: cannot write ready file {args.ready_file}: {exc}", file=sys.stderr)
        server.server_close()
        if log_file:
            log_file.close()
        return 2
    print(format_url(scheme, args.host, port), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if log_file:
            log_file.close()
    return 0


# ---------------------------------------------------------------------------
# DNS responder (RFC 1035)

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "ANY": 255}
TYPE_NAME = {v: k for k, v in QTYPE.items()}
RCODE_NAME = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DnsFormatError(ValueError):
    pass


def normalize_dns_name(name):
    return name.strip().rstrip(".").lower()


def encode_dns_name(name):
    name = normalize_dns_name(name)
    if not name:
        return b"\x00"
    out = b""
    for label in name.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    out += b"\x00"
    if len(out) > 255:
        raise ValueError(f"DNS name too long: {name!r}")
    return out


def encode_dns_txt(text):
    raw = text.encode("utf-8")
    if not raw:
        return b"\x00"
    return b"".join(bytes([len(raw[i:i + 255])]) + raw[i:i + 255] for i in range(0, len(raw), 255))


def _split_record_specs(specs):
    items = []
    for spec in specs or []:
        parts = spec.split(",")
        if len(parts) > 1 and all("=" in p for p in parts):
            items.extend(parts)
        else:
            items.append(spec)
    return items


def parse_dns_records(specs):
    """Parse --records items: name=IP, name=IPv6, name=TXT:text, name=PTR:host,
    name=SRV:priority weight port target. Returns {name: [(qtype, rdata)]}."""
    records = {}
    for item in _split_record_specs(specs):
        name, sep, value = item.partition("=")
        name = normalize_dns_name(name)
        if not sep or not name or not value:
            raise ValueError(f"invalid record {item!r} (expected NAME=VALUE)")
        upper = value.upper()
        try:
            if upper.startswith("TXT:"):
                rtype, rdata = 16, encode_dns_txt(value[4:])
            elif upper.startswith("PTR:"):
                rtype, rdata = 12, encode_dns_name(value[4:])
            elif upper.startswith("SRV:"):
                parts = value[4:].split()
                if len(parts) != 4:
                    raise ValueError("SRV needs 'priority weight port target'")
                pri, weight, port = (int(parts[0]), int(parts[1]), int(parts[2]))
                if not all(0 <= x <= 65535 for x in (pri, weight, port)):
                    raise ValueError("SRV numbers must be 0..65535")
                rtype, rdata = 33, struct.pack("!HHH", pri, weight, port) + encode_dns_name(parts[3])
            else:
                ip = ipaddress.ip_address(value)
                rtype = 1 if ip.version == 4 else 28
                rdata = ip.packed
        except ValueError as exc:
            raise ValueError(f"invalid record {item!r}: {exc}") from None
        records.setdefault(name, []).append((rtype, rdata))
    return records


def read_dns_name(packet, offset):
    """Decode a DNS name with compression-pointer loop protection. Returns
    (lowercase name, offset just past the name in the original stream)."""
    labels = []
    total = 0
    pos = offset
    end = None
    seen = set()
    while True:
        if pos >= len(packet):
            raise DnsFormatError("truncated name")
        length = packet[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                raise DnsFormatError("truncated compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= len(packet) or ptr in seen:
                raise DnsFormatError("invalid compression pointer")
            seen.add(ptr)
            if end is None:
                end = pos + 2
            pos = ptr
            continue
        if length & 0xC0:
            raise DnsFormatError("unsupported label type")
        pos += 1
        if length == 0:
            if end is None:
                end = pos
            break
        if pos + length > len(packet):
            raise DnsFormatError("truncated label")
        labels.append(packet[pos:pos + length])
        total += length + 1
        if total > 255:
            raise DnsFormatError("name too long")
        pos += length
    name = b".".join(labels).decode("ascii", "replace").lower()
    return name, end


def handle_dns_query(packet, records, default_ip, wildcard, ttl):
    """Return (response_bytes or None, info dict) for one UDP DNS packet."""
    info = {"name": None, "qtype": None, "rcode": None, "answers": 0, "error": None}
    if len(packet) < 12:
        info["error"] = "short packet"
        return None, info
    qid, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    rd = flags & 0x0100
    opcode = (flags >> 11) & 0xF

    def header(rcode, qd, an, aa=True, tc=False):
        f = 0x8000 | (opcode << 11) | (0x0400 if aa else 0) | rd | 0x0080 | rcode
        if tc:
            f |= 0x0200
        return struct.pack("!HHHHHH", qid, f, qd, an, 0, 0)

    if opcode != 0:
        info["rcode"] = 4
        return header(4, 0, 0), info
    if qdcount != 1:
        info["rcode"] = 1
        info["error"] = "qdcount != 1"
        return header(1, 0, 0, aa=False), info
    try:
        qname, off = read_dns_name(packet, 12)
        if off + 4 > len(packet):
            raise DnsFormatError("truncated question")
        qtype, qclass = struct.unpack("!HH", packet[off:off + 4])
    except DnsFormatError as exc:
        info["rcode"] = 1
        info["error"] = str(exc)
        return header(1, 0, 0, aa=False), info
    question = packet[12:off + 4]
    info["name"] = qname
    info["qtype"] = TYPE_NAME.get(qtype, str(qtype))
    if qclass not in (1, 255):
        info["rcode"] = 5
        return header(5, 1, 0) + question, info

    rcode = 0
    answers = []
    rrs = records.get(qname)
    if rrs:
        answers = [r for r in rrs if qtype == 255 or r[0] == qtype]
    elif wildcard:
        if qtype == 1 and default_ip.version == 4:
            answers = [(1, default_ip.packed)]
        elif qtype == 28 and default_ip.version == 6:
            answers = [(28, default_ip.packed)]
        elif qtype == 255:
            answers = [(1 if default_ip.version == 4 else 28, default_ip.packed)]
    else:
        rcode = 3

    body = question
    count = 0
    truncated = False
    for rtype, rdata in answers:
        rr = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
        if 12 + len(body) + len(rr) > 512:
            truncated = True
            break
        body += rr
        count += 1
    info["rcode"] = rcode
    info["answers"] = count
    return header(rcode, 1, count, tc=truncated) + body, info


def main_dns(args):
    if not (0 <= args.port <= 65535):
        print("error: --port must be 0..65535", file=sys.stderr)
        return 2
    try:
        records = parse_dns_records(args.records)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        default_ip = ipaddress.ip_address(args.default_ip)
    except ValueError as exc:
        print(f"error: invalid --default-ip: {exc}", file=sys.stderr)
        return 2
    if args.ttl < 0 or args.ttl > 0x7FFFFFFF:
        print("error: --ttl must be 0..2147483647", file=sys.stderr)
        return 2
    try:
        log_file = _open_log(args.log)
    except OSError as exc:
        print(f"error: cannot open log {args.log}: {exc}", file=sys.stderr)
        return 2
    family = socket.AF_INET6 if ":" in args.host else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((args.host, args.port))
    except OSError as exc:
        print(f"error: cannot bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        if log_file:
            log_file.close()
        return 1
    sock.settimeout(0.25)
    port = sock.getsockname()[1]
    local_ips = local_bind_ips(args.host)
    _install_sigterm()
    try:
        _write_ready(args.ready_file, {"proto": "udp", "scheme": "dns", "host": args.host,
                                       "port": port, "pid": os.getpid()})
    except OSError as exc:
        print(f"error: cannot write ready file {args.ready_file}: {exc}", file=sys.stderr)
        sock.close()
        if log_file:
            log_file.close()
        return 2
    print(format_url("udp", args.host, port), flush=True)
    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not client_ip_allowed(addr[0], args.host, local_ips):
                continue
            try:
                resp, info = handle_dns_query(data, records, default_ip, args.wildcard, args.ttl)
            except Exception as exc:  # never crash on a hostile packet
                info = {"name": None, "qtype": None, "rcode": 1, "answers": 0, "error": repr(exc)}
                resp = None
                if len(data) >= 12:
                    qid, flags = struct.unpack("!HH", data[:4])
                    rd = flags & 0x0100
                    resp = struct.pack("!HHHHHH", qid, 0x8000 | rd | 0x0080 | 1, 0, 0, 0, 0)
            if resp is not None:
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass
            if log_file is not None:
                rec = {
                    "ts": round(time.time(), 6),
                    "client": addr[0],
                    "name": info.get("name"),
                    "qtype": info.get("qtype"),
                    "rcode": info.get("rcode"),
                    "rcode_name": RCODE_NAME.get(info.get("rcode"), "?"),
                    "answers": info.get("answers", 0),
                }
                if info.get("error"):
                    rec["error"] = info["error"]
                try:
                    log_file.write(json.dumps(rec) + "\n")
                    log_file.flush()
                except OSError:
                    pass
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        if log_file:
            log_file.close()
    return 0


# ---------------------------------------------------------------------------
# Lease log summarizer


def normalize_mac(value):
    if not isinstance(value, str) or not MAC_RE.match(value.strip()):
        return None
    return value.strip().lower()


def normalize_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        return None


def parse_lease_range(spec):
    parts = spec.split("-")
    if len(parts) != 2:
        raise ValueError("range must be START-END, e.g. 192.168.50.10-192.168.50.100")
    start = ipaddress.IPv4Address(parts[0].strip())
    end = ipaddress.IPv4Address(parts[1].strip())
    if int(start) > int(end):
        raise ValueError("range START must not be greater than END")
    return int(start), int(end)


def summarize_leases(text, now, ip_range=None):
    """Parse t2u --json ap_lease NDJSON events and dnsmasq lease lines."""
    leases = {}
    conflicts = []
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                skipped += 1
                continue
            if not isinstance(obj, dict) or obj.get("type") not in ("ap_lease", "lease"):
                continue
            mac = normalize_mac(obj.get("mac"))
            ip = normalize_ip(obj.get("ip"))
            if mac is None:
                skipped += 1
                continue
            event = str(obj.get("event", "")).lower()
            lease_sec = obj.get("lease_sec", obj.get("lease"))
            try:
                lease_sec = int(lease_sec) if lease_sec is not None else None
            except (TypeError, ValueError):
                lease_sec = None
            ts = obj.get("ts", obj.get("time"))
            try:
                ts = float(ts) if ts is not None else None
            except (TypeError, ValueError):
                ts = None
            expiry = (ts + lease_sec) if (ts is not None and lease_sec is not None) else None
            if event in ("ack", "renew", "add", "bound", "offer"):
                if ip is None:
                    skipped += 1
                    continue
                for other_mac, other in leases.items():
                    if other_mac != mac and other["state"] == "active" and other["ip"] == ip:
                        other["state"] = "conflict"
                        conflicts.append({"type": "ip", "value": ip, "macs": sorted([other_mac, mac])})
                leases[mac] = {
                    "mac": mac, "ip": ip,
                    "hostname": obj.get("hostname") or "",
                    "clientid": obj.get("clientid") or "",
                    "state": "active", "lease_sec": lease_sec, "expiry": expiry,
                    "source": "t2u-json",
                }
            elif event in ("expire", "release", "delete", "del"):
                state = "expired" if event == "expire" else "released"
                cur = leases.get(mac)
                if cur is None:
                    leases[mac] = {
                        "mac": mac, "ip": ip or "",
                        "hostname": obj.get("hostname") or "",
                        "clientid": obj.get("clientid") or "",
                        "state": state, "lease_sec": lease_sec, "expiry": expiry,
                        "source": "t2u-json",
                    }
                else:
                    cur["state"] = state
                    if ip:
                        cur["ip"] = ip
                    if lease_sec is not None:
                        cur["lease_sec"] = lease_sec
                    if expiry is not None:
                        cur["expiry"] = expiry
            else:
                skipped += 1
            continue
        # dnsmasq lease line: expiry mac ip hostname clientid
        parts = line.split(None, 4)
        if len(parts) < 3:
            skipped += 1
            continue
        try:
            expiry_i = int(parts[0])
        except ValueError:
            skipped += 1
            continue
        mac = normalize_mac(parts[1])
        ip = normalize_ip(parts[2])
        if mac is None or ip is None:
            skipped += 1
            continue
        hostname = parts[3] if len(parts) > 3 and parts[3] != "*" else ""
        clientid = parts[4] if len(parts) > 4 and parts[4] != "*" else ""
        expiry = None if expiry_i == 0 else float(expiry_i)
        state = "active" if (expiry is None or expiry > now) else "expired"
        leases[f"{mac}|{ip}"] = {
            "mac": mac, "ip": ip, "hostname": hostname, "clientid": clientid,
            "state": state, "lease_sec": None, "expiry": expiry, "source": "dnsmasq",
        }

    by_ip = defaultdict(set)
    by_mac = defaultdict(set)
    for lease in leases.values():
        if lease["state"] == "active" and lease["ip"]:
            by_ip[lease["ip"]].add(lease["mac"])
            by_mac[lease["mac"]].add(lease["ip"])
    seen = {(c["type"], c["value"]) for c in conflicts}
    for ip, macs in sorted(by_ip.items()):
        if len(macs) > 1 and ("ip", ip) not in seen:
            conflicts.append({"type": "ip", "value": ip, "macs": sorted(macs)})
            seen.add(("ip", ip))
    for mac, ips in sorted(by_mac.items()):
        if len(ips) > 1 and ("mac", mac) not in seen:
            conflicts.append({"type": "mac", "value": mac, "ips": sorted(ips, key=_ip_int)})
            seen.add(("mac", mac))

    counts = {"active": 0, "expired": 0, "released": 0, "conflict": 0}
    for lease in leases.values():
        counts[lease["state"]] = counts.get(lease["state"], 0) + 1
    out_leases = sorted(leases.values(),
                        key=lambda l: (_ip_int(l["ip"]) if l["ip"] else -1, l["mac"]))

    utilization = None
    if ip_range is not None:
        start, end = ip_range
        total = end - start + 1
        used = len({_ip_int(l["ip"]) for l in leases.values()
                    if l["state"] == "active" and l["ip"] and start <= _ip_int(l["ip"]) <= end})
        utilization = {
            "start": _int_ip(start), "end": _int_ip(end), "total": total, "used": used,
            "free": total - used, "percent": round(used * 100.0 / total, 2),
        }
    return {
        "now": now, "leases": out_leases,
        "active": counts["active"], "expired": counts["expired"],
        "released": counts["released"], "conflict": counts["conflict"],
        "conflicts": conflicts, "utilization": utilization, "skipped_lines": skipped,
    }


def main_leases(args):
    try:
        ip_range = parse_lease_range(args.range) if args.range else None
    except ValueError as exc:
        print(f"error: invalid --range: {exc}", file=sys.stderr)
        return 2
    if args.input == "-":
        text = sys.stdin.read()
    else:
        try:
            with _open_regular_input(args.input) as f:
                text = f.read()
        except OSError as exc:
            print(f"error: cannot read {args.input}: {exc}", file=sys.stderr)
            return 2
    summary = summarize_leases(text, args.now, ip_range)
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(f"leases: {summary['active']} active, {summary['expired']} expired, "
          f"{summary['released']} released, {summary['conflict']} conflict "
          f"(now {args.now:.0f})")
    print(f"{'IP':15} {'MAC':17} {'STATE':9} {'EXPIRES':>12}  {'HOSTNAME':16} CLIENTID")
    for l in summary["leases"]:
        exp = "-" if l["expiry"] is None else str(int(l["expiry"]))
        print(f"{l['ip']:15} {l['mac']:17} {l['state']:9} {exp:>12}  {l['hostname']:16} {l['clientid']}")
    u = summary["utilization"]
    if u:
        print(f"utilization: {u['start']}-{u['end']} {u['used']}/{u['total']} used "
              f"({u['percent']:.2f}%), {u['free']} free")
    for c in summary["conflicts"]:
        if c["type"] == "ip":
            print(f"conflict: IP {c['value']} claimed by {', '.join(c['macs'])}")
        else:
            print(f"conflict: MAC {c['value']} holds {', '.join(c['ips'])}")
    if summary["skipped_lines"]:
        print(f"skipped lines: {summary['skipped_lines']}")
    return 0


# ---------------------------------------------------------------------------
# Minimal DHCP test responder

BOOTP_MAGIC = b"\x63\x82\x53\x63"
DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPDECLINE = 1, 2, 3, 4
DHCPACK, DHCPNAK, DHCPRELEASE, DHCPINFORM = 5, 6, 7, 8


def _bytes_ip(b):
    return str(ipaddress.IPv4Address(b))


def parse_dhcp_packet(packet):
    if len(packet) < 240 or packet[236:240] != BOOTP_MAGIC:
        return None
    if packet[0] != 1 or packet[1] != 1 or packet[2] != 6:
        return None
    opts = {}
    i = 240
    while i < len(packet):
        code = packet[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= len(packet):
            break
        length = packet[i + 1]
        if i + 2 + length > len(packet):
            break
        opts[code] = packet[i + 2:i + 2 + length]
        i += 2 + length
    msg_type = opts[53][0] if opts.get(53) and len(opts[53]) >= 1 else None
    requested = _bytes_ip(opts[50]) if opts.get(50) and len(opts[50]) == 4 else None
    ciaddr = packet[12:16]
    if requested is None and ciaddr != b"\x00\x00\x00\x00":
        requested = _bytes_ip(ciaddr)
    hostname = opts[12].decode("utf-8", "replace") if opts.get(12) else ""
    return {
        "xid": packet[4:8], "flags": packet[10:12], "ciaddr": ciaddr,
        "giaddr": packet[24:28], "chaddr": packet[28:44],
        "mac": ":".join(f"{b:02x}" for b in packet[28:34]),
        "msg_type": msg_type, "requested_ip": requested, "hostname": hostname,
        "options": opts,
    }


def build_dhcp_reply(req, msg_type, yiaddr, cfg):
    out = bytearray(240)
    out[0] = 2
    out[1] = 1
    out[2] = 6
    out[4:8] = req["xid"]
    out[10:12] = req["flags"]
    if msg_type == DHCPACK and req["ciaddr"] != b"\x00\x00\x00\x00":
        out[12:16] = req["ciaddr"]
    out[16:20] = yiaddr
    out[20:24] = cfg["server_ip"]
    out[24:28] = req["giaddr"]
    out[28:44] = req["chaddr"]
    out[236:240] = BOOTP_MAGIC
    opts = bytearray()

    def add(code, data):
        opts.append(code)
        opts.append(len(data))
        opts.extend(data)

    add(53, bytes([msg_type]))
    add(54, cfg["server_ip"])
    if msg_type != DHCPNAK:
        add(51, struct.pack("!I", cfg["lease"]))
        add(1, cfg["netmask"])
        add(3, cfg["router"])
        add(6, cfg["dns"])
        add(15, cfg["domain"].encode("ascii"))
    opts.append(255)
    pkt = bytes(out) + bytes(opts)
    if len(pkt) < 300:
        pkt += b"\x00" * (300 - len(pkt))
    return pkt


class DhcpPool:
    def __init__(self, start, end, lease_sec):
        self.start = start
        self.end = end
        self.lease_sec = lease_sec
        self.leases = {}

    def _expire(self, now):
        for mac in [m for m, l in self.leases.items() if l["expires"] <= now]:
            del self.leases[mac]

    def _owner(self, ip):
        for mac, lease in self.leases.items():
            if lease["ip"] == ip:
                return mac
        return None

    def allocate(self, mac, requested, now):
        self._expire(now)
        cur = self.leases.get(mac)
        if requested is not None:
            if cur and cur["ip"] == requested:
                return requested
            if self.start <= requested <= self.end and self._owner(requested) is None:
                return requested
            return None
        if cur:
            return cur["ip"]
        for ip in range(self.start, self.end + 1):
            if self._owner(ip) is None:
                return ip
        return None

    def commit(self, mac, ip, now):
        self.leases[mac] = {"ip": ip, "expires": now + self.lease_sec}

    def release(self, mac):
        return self.leases.pop(mac, None)


def handle_dhcp_packet(packet, pool, cfg, now):
    """Return (reply bytes or None, event dict or None)."""
    req = parse_dhcp_packet(packet)
    if req is None:
        return None, None
    mtype = req["msg_type"]
    mac = req["mac"]
    if mtype == DHCPDISCOVER:
        ip = pool.allocate(mac, None, now)
        if ip is None:
            return None, {"event": "discover", "mac": mac, "result": "no_free", "ip": None}
        return (build_dhcp_reply(req, DHCPOFFER, struct.pack("!I", ip), cfg),
                {"event": "discover", "mac": mac, "result": "offer", "ip": _int_ip(ip)})
    if mtype == DHCPREQUEST:
        requested = req["requested_ip"]
        ip = None
        if requested is not None:
            req_int = _ip_int(requested)
            ip = pool.allocate(mac, req_int, now)
        if ip is None:
            return (build_dhcp_reply(req, DHCPNAK, b"\x00\x00\x00\x00", cfg),
                    {"event": "request", "mac": mac, "requested_ip": requested, "result": "nak", "ip": None})
        pool.commit(mac, ip, now)
        return (build_dhcp_reply(req, DHCPACK, struct.pack("!I", ip), cfg),
                {"event": "request", "mac": mac, "requested_ip": requested, "result": "ack", "ip": _int_ip(ip)})
    if mtype == DHCPRELEASE:
        lease = pool.release(mac)
        ip = _int_ip(lease["ip"]) if lease else req["requested_ip"]
        return None, {"event": "release", "mac": mac, "ip": ip}
    if mtype == DHCPDECLINE:
        lease = pool.release(mac)
        ip = _int_ip(lease["ip"]) if lease else req["requested_ip"]
        return None, {"event": "decline", "mac": mac, "ip": ip}
    if mtype == DHCPINFORM:
        return (build_dhcp_reply(req, DHCPACK, b"\x00\x00\x00\x00", cfg),
                {"event": "inform", "mac": mac, "result": "ack", "ip": req["requested_ip"]})
    return None, {"event": "ignored", "mac": mac, "msg_type": mtype}


def main_dhcp(args):
    if not (0 <= args.port <= 65535):
        print("error: --port must be 0..65535", file=sys.stderr)
        return 2
    if ":" in args.host:
        print("error: dhcp supports IPv4 bind hosts only", file=sys.stderr)
        return 2
    try:
        start, end = parse_lease_range(args.range)
    except ValueError as exc:
        print(f"error: invalid --range: {exc}", file=sys.stderr)
        return 2
    if args.lease < 1 or args.lease > 0xFFFFFFFF:
        print("error: --lease must be >= 1", file=sys.stderr)
        return 2
    try:
        server_ip = ipaddress.IPv4Address(args.server_id or (args.host if args.host not in ("0.0.0.0", "::") else "127.0.0.1"))
        netmask = ipaddress.IPv4Address(args.netmask)
        router = ipaddress.IPv4Address(args.router or str(server_ip))
        dns = ipaddress.IPv4Address(args.dns)
    except ValueError as exc:
        print(f"error: invalid address: {exc}", file=sys.stderr)
        return 2
    try:
        domain = args.domain.encode("ascii")
    except UnicodeEncodeError:
        print("error: --domain must be ASCII", file=sys.stderr)
        return 2
    if len(domain) > 255:
        print("error: --domain too long", file=sys.stderr)
        return 2
    cfg = {
        "server_ip": server_ip.packed, "netmask": netmask.packed, "router": router.packed,
        "dns": dns.packed, "domain": args.domain, "lease": args.lease,
    }
    try:
        log_file = _open_log(args.log)
    except OSError as exc:
        print(f"error: cannot open log {args.log}: {exc}", file=sys.stderr)
        return 2
    family = socket.AF_INET6 if ":" in args.host else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((args.host, args.port))
    except PermissionError:
        print(f"error: cannot bind {args.host}:{args.port}: permission denied "
              f"(port 67 needs root; use --port 1067 for unprivileged tests)", file=sys.stderr)
        if log_file:
            log_file.close()
        return 1
    except OSError as exc:
        print(f"error: cannot bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        if log_file:
            log_file.close()
        return 1
    sock.settimeout(0.25)
    port = sock.getsockname()[1]
    local_ips = local_bind_ips(args.host)
    pool = DhcpPool(start, end, args.lease)
    _install_sigterm()
    try:
        _write_ready(args.ready_file, {"proto": "udp", "scheme": "dhcp", "host": args.host,
                                       "port": port, "pid": os.getpid()})
    except OSError as exc:
        print(f"error: cannot write ready file {args.ready_file}: {exc}", file=sys.stderr)
        sock.close()
        if log_file:
            log_file.close()
        return 2
    print(format_url("udp", args.host, port), flush=True)
    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not dhcp_client_allowed(addr[0], args.host, local_ips):
                continue
            now = time.time()
            try:
                reply, event = handle_dhcp_packet(data, pool, cfg, now)
            except Exception as exc:  # malformed input never kills the responder
                reply, event = None, {"event": "error", "error": repr(exc)}
            if reply is not None:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    pass
            if event is not None and log_file is not None:
                rec = {"ts": round(now, 6), "client": addr[0], "client_port": addr[1]}
                rec.update(event)
                try:
                    log_file.write(json.dumps(rec) + "\n")
                    log_file.flush()
                except OSError:
                    pass
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        if log_file:
            log_file.close()
    return 0


# ---------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                epilog="Run 't2u-netsim.py <mode> --help' for mode options.")
    sub = p.add_subparsers(dest="mode", metavar="{http,dns,leases,dhcp}")
    sub.required = True

    h = sub.add_parser("http", help="threaded HTTP/HTTPS test server")
    h.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    h.add_argument("--port", type=int, default=0, help="TCP port (0 = ephemeral, default 0)")
    h.add_argument("--captive-portal", action="store_true",
                   help="redirect unknown paths and foreign Host headers to --portal-url")
    h.add_argument("--portal-url", default="/captive", help="redirect/portal Location (default /captive)")
    h.add_argument("--tls-cert", metavar="PATH", help="TLS certificate (PEM); requires --tls-key")
    h.add_argument("--tls-key", metavar="PATH", help="TLS private key (PEM); requires --tls-cert")
    h.add_argument("--log", metavar="PATH", help="append JSONL request logs (0600, O_NOFOLLOW)")
    h.add_argument("--ready-file", metavar="PATH", help="write chosen endpoint JSON once bound")
    h.set_defaults(func=main_http)

    d = sub.add_parser("dns", help="UDP DNS responder")
    d.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    d.add_argument("--port", type=int, default=0, help="UDP port (0 = ephemeral, default 0)")
    d.add_argument("--records", action="append", default=[], metavar="NAME=VALUE",
                   help="record: name=IP, name=IPv6, name=TXT:text, name=PTR:host, "
                        "name=SRV:pri weight port target (repeatable, comma-separated allowed)")
    d.add_argument("--default-ip", default="127.0.0.1",
                   help="address answered for unknown names with --wildcard (default 127.0.0.1)")
    d.add_argument("--wildcard", action="store_true",
                   help="answer A/AAAA for unknown names with --default-ip instead of NXDOMAIN")
    d.add_argument("--ttl", type=int, default=60, help="answer TTL seconds (default 60)")
    d.add_argument("--log", metavar="PATH", help="append JSONL query logs (0600, O_NOFOLLOW)")
    d.add_argument("--ready-file", metavar="PATH", help="write chosen endpoint JSON once bound")
    d.set_defaults(func=main_dns)

    l = sub.add_parser("leases", help="summarize AP/DHCP lease logs")
    l.add_argument("input", nargs="?", default="-", help="lease log path, or '-' for stdin (default '-')")
    l.add_argument("--range", metavar="START-END", help="address pool for utilization, e.g. 192.168.50.10-192.168.50.100")
    l.add_argument("--now", type=float, default=time.time(), help="epoch seconds used for expiry (default now)")
    l.add_argument("--json", action="store_true", help="print JSON summary")
    l.set_defaults(func=main_leases)

    c = sub.add_parser("dhcp", help="minimal DHCP test responder (DISCOVER/OFFER, REQUEST/ACK)")
    c.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    c.add_argument("--port", type=int, default=67, help="UDP port (default 67, needs root; use 0 for ephemeral tests)")
    c.add_argument("--range", default="192.168.50.10-192.168.50.100", help="address pool START-END")
    c.add_argument("--lease", type=int, default=600, help="lease seconds (default 600)")
    c.add_argument("--server-id", metavar="IP", help="DHCP server identifier (default bind host)")
    c.add_argument("--netmask", default="255.255.255.0", help="subnet mask option (default 255.255.255.0)")
    c.add_argument("--router", metavar="IP", help="router option (default server id)")
    c.add_argument("--dns", default="1.1.1.1", help="DNS option (default 1.1.1.1)")
    c.add_argument("--domain", default="lan", help="domain name option (default lan)")
    c.add_argument("--log", metavar="PATH", help="append JSONL event logs (0600, O_NOFOLLOW)")
    c.add_argument("--ready-file", metavar="PATH", help="write chosen endpoint JSON once bound")
    c.set_defaults(func=main_dhcp)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
