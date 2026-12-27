#!/usr/bin/env python3
"""Lookalike AP lab orchestrator for authorized testing (stdlib only).

Wraps ./build/t2u (lookalike-ap / ap-local / deauth / repeater) and
scripts/t2u-netsim.py (captive portal HTTP + wildcard DNS) with dry-run
planning, child supervision, signal forwarding, portal readiness handling and
an optional JSONL event log (start / exit / error).

Modes
  clone AP        --pcap FILE              -> t2u lookalike-ap FW FILE [SSID] [CHANNEL]
                  --clone-pcap FILE        -> t2u ap-local FW [SSID] [CHANNEL] --clone-pcap FILE
                  --clone-hex HEX          -> t2u ap-local FW [SSID] [CHANNEL] --clone-hex HEX
                  --bssid MAC --ssid NAME --channel N -> t2u ap-local FW NAME N --ap-bssid MAC
                  --passphrase-fd N and --open are passed through to the AP command.
  captive portal  --captive-portal starts t2u-netsim.py http --captive-portal with a
                  --ready-file and --log; the portal URL is read from the ready file and
                  printed as "portal: URL". --dns additionally starts t2u-netsim.py dns
                  (--wildcard --default-ip PORTAL_IP --records ...) and prints "portal-dns: URL".
  teardown lure   --lure spawns t2u deauth FW CHANNEL BSSID TARGET REASON COUNT INTERVAL
                  after the AP starts (see --lure-delay-ms); --lure-only runs the teardown
                  lure instead of the AP. Default target is broadcast ff:ff:ff:ff:ff:ff.
                  The lure BSSID/channel come from --lure-bssid/--bssid and
                  --lure-channel/--channel (never read from a clone file, so --dry-run
                  stays side-effect free).
  relay           --relay --upstream-ssid UP --ssid LOCAL [--upstream-channel N]
                  [--passphrase-fd N | --open] [--ap-open | --ap-passphrase-fd N] [--wds]
                  -> t2u repeater FW UP LOCAL [N] ... (local AP is open unless
                  --ap-passphrase-fd N is given).

Relay feasibility: `t2u repeater` is a same-channel dual-VIF AP+STA repeater with a
derived local BSSID and L3 NAT/proxy-ARP (plus optional STA-side WDS 4-address framing
via --wds). It accepts no --clone-pcap/--clone-hex/--ap-bssid flags, so a transparent
clone relay of another BSSID is NOT achievable with the current single-channel engine.
--relay orchestrates the supported NAT relay with an operator-chosen local SSID and
fails clearly (exit 2) when clone options are supplied instead of faking a clone.

Exit codes: 0 ok; a single primary child's exit code is propagated (lure-only, AP or
repeater exiting on its own); 1 runtime supervision/portal failure; 2 usage,
validation or missing tool; 128+signal when stopped by SIGINT/SIGTERM (the signal is
forwarded to every child, then escalated to SIGKILL after a grace period).
"""

import argparse
import errno
import fcntl
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from urllib.parse import urlsplit

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BINARY = "./build/t2u"
DEFAULT_NETSIM = os.path.join(SCRIPT_DIR, "t2u-netsim.py")
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
MANAGED_CHANNELS = tuple(range(1, 14)) + (36, 40, 44, 48) + (149, 153, 157, 161, 165)
STOP_GRACE_SECONDS = 5.0


class LureError(Exception):
    pass


def format_url(scheme, host, port):
    if ":" in host and not host.startswith("["):
        return f"{scheme}://[{host}]:{port}"
    return f"{scheme}://{host}:{port}"


def display_host(host):
    return "127.0.0.1" if host in ("0.0.0.0", "::", "", None) else str(host)


def _validate_portal_url(portal_url, what="--portal-url"):
    if not isinstance(portal_url, str) or not portal_url:
        raise LureError(f"{what} must not be empty")
    if "\r" in portal_url or "\n" in portal_url:
        raise LureError(f"{what} must not contain CR/LF characters")
    if portal_url.startswith("-"):
        raise LureError(f"{what} must not start with '-'")
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", portal_url):
        parsed = urlsplit(portal_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise LureError(f"{what} must use http:// or https:// scheme: {portal_url!r}")
        return True
    if portal_url.startswith("//"):
        raise LureError(f"{what} must not be protocol-relative: {portal_url!r}")
    return False


def _validate_cli_value(value, what):
    if not isinstance(value, str) or not value:
        raise LureError(f"{what} must not be empty")
    if value.startswith("-"):
        raise LureError(f"{what} must not start with '-': {value!r}")
    return value


def render_portal_url(ready, portal_url):
    scheme = str(ready.get("scheme") or "http").lower()
    if scheme not in ("http", "https"):
        raise LureError(f"unsupported portal scheme in ready file: {scheme!r}")
    host = display_host(ready.get("host"))
    if "\r" in host or "\n" in host:
        raise LureError("portal host must not contain CR/LF characters")
    port = int(ready.get("port"))
    if portal_url is not None:
        is_abs = _validate_portal_url(portal_url)
        if is_abs:
            return portal_url
        path = portal_url
    else:
        path = "/captive"
    if not path.startswith("/"):
        path = "/" + path
    return format_url(scheme, host, port) + path


def norm_mac(text, what, unicast=False):
    if not isinstance(text, str) or not MAC_RE.match(text):
        raise LureError(f"invalid {what} (expected XX:XX:XX:XX:XX:XX): {text!r}")
    mac = text.lower()
    raw = bytes.fromhex(mac.replace(":", ""))
    if not any(raw):
        raise LureError(f"{what} must not be zero: {text}")
    if unicast and (raw[0] & 1):
        raise LureError(f"{what} must be a unicast MAC (not multicast/broadcast): {text}")
    return mac


def norm_ssid(text, what):
    if not isinstance(text, str):
        raise LureError(f"{what} must be a string")
    if text.startswith("-"):
        raise LureError(f"{what} must not start with '-': {text!r}")
    raw = text.encode("utf-8")
    if not raw or len(raw) > 32:
        raise LureError(f"{what} must be 1..32 UTF-8 bytes: {text!r}")
    return text


def validate_channel(value, what):
    if value not in MANAGED_CHANNELS:
        raise LureError(f"{what} must be a non-DFS managed channel "
                        f"(1-13, 36-48 step 4, 149-165 step 4): got {value!r}")
    return value


def validate_fd(value, what):
    if value is None:
        return None
    if value < 3 or value > 2**31 - 1:
        raise LureError(f"{what} must be an fd >= 3: {value!r}")
    return value


class ChildPlan:
    def __init__(self, name, argv, pass_fds=()):
        self.name = name
        self.argv = list(argv)
        self.pass_fds = tuple(sorted(set(pass_fds)))


def resolve_firmware(args):
    if args.firmware is not None and args.firmware_pos is not None:
        raise LureError("give the firmware file either positionally or with --firmware, not both")
    firmware = args.firmware if args.firmware is not None else args.firmware_pos
    if not firmware:
        raise LureError("firmware file is required (FIRMWARE or --firmware FILE)")
    return _validate_cli_value(firmware, "firmware path")


def portal_paths(args, tmpdir):
    base = tmpdir if tmpdir is not None else tempfile.gettempdir()
    return {
        "http_ready": args.portal_ready_file or os.path.join(base, "portal-ready.json"),
        "http_log": args.portal_log or os.path.join(base, "portal-log.jsonl"),
        "dns_ready": os.path.join(base, "dns-ready.json"),
        "dns_log": os.path.join(base, "dns-log.jsonl"),
    }


def build_portal_plans(args, tmpdir):
    _validate_cli_value(args.portal_host, "--portal-host")
    if not (0 <= args.portal_port <= 65535):
        raise LureError(f"--portal-port must be 0..65535: {args.portal_port!r}")
    if not (0 < args.portal_ready_timeout <= 600):
        raise LureError(f"--portal-ready-timeout must be > 0 and <= 600 seconds: {args.portal_ready_timeout!r}")
    if args.portal_url is not None:
        _validate_portal_url(args.portal_url)
    if args.portal_ready_file is not None:
        _validate_cli_value(args.portal_ready_file, "--portal-ready-file")
    if args.portal_log is not None:
        _validate_cli_value(args.portal_log, "--portal-log")
    if not (0 <= args.dns_port <= 65535):
        raise LureError(f"--dns-port must be 0..65535: {args.dns_port!r}")
    _validate_cli_value(args.dns_host, "--dns-host")
    for record in args.dns_records:
        _validate_cli_value(record, "--dns-records")
    try:
        ipaddress.ip_address(args.portal_ip)
    except ValueError as exc:
        raise LureError(f"invalid --portal-ip: {exc}")
    paths = portal_paths(args, tmpdir)
    plans = []
    http = [sys.executable, args.netsim, "http", "--captive-portal",
            "--host", args.portal_host, "--port", str(args.portal_port),
            "--ready-file", paths["http_ready"], "--log", paths["http_log"]]
    if args.portal_url is not None:
        http += ["--portal-url", args.portal_url]
    plans.append(ChildPlan("portal-http", http))
    info = {"http_ready": paths["http_ready"], "dns_ready": None}
    if args.dns:
        dns = [sys.executable, args.netsim, "dns", "--host", args.dns_host,
               "--port", str(args.dns_port), "--default-ip", args.portal_ip, "--wildcard",
               "--ready-file", paths["dns_ready"], "--log", paths["dns_log"]]
        for record in args.dns_records:
            dns += ["--records", record]
        plans.append(ChildPlan("portal-dns", dns))
        info["dns_ready"] = paths["dns_ready"]
    return plans, info


def build_ap_plan(args, firmware):
    bssid = norm_mac(args.bssid, "--bssid", unicast=True) if args.bssid is not None else None
    ssid = norm_ssid(args.ssid, "--ssid") if args.ssid is not None else None
    channel = validate_channel(args.channel, "--channel") if args.channel is not None else None
    fd = validate_fd(args.passphrase_fd, "--passphrase-fd")
    extra = []
    if args.open:
        extra.append("--open")
    if fd is not None:
        extra += ["--passphrase-fd", str(fd)]
    pass_fds = (fd,) if fd is not None else ()

    sources = [name for name, value in (("--pcap", args.pcap), ("--clone-pcap", args.clone_pcap),
                                        ("--clone-hex", args.clone_hex)) if value is not None]
    if len(sources) > 1:
        raise LureError(f"choose only one clone source (got {', '.join(sources)})")

    if args.pcap is not None:
        _validate_cli_value(args.pcap, "--pcap")
        argv = [args.binary, "lookalike-ap", firmware, args.pcap]
        if ssid is not None and channel is not None:
            argv += [ssid, str(channel)]
        elif ssid is not None:
            argv += [ssid]
        elif channel is not None:
            argv += ["--clone-channel", str(channel)]
        if bssid is not None:
            argv += ["--ap-bssid", bssid]
        argv += extra
        return ChildPlan("ap", argv, pass_fds=pass_fds)

    if args.clone_pcap is not None or args.clone_hex is not None:
        argv = [args.binary, "ap-local", firmware]
        if ssid is not None and channel is not None:
            argv += [ssid, str(channel)]
        elif ssid is not None:
            argv += [ssid]
        elif channel is not None:
            argv += ["--clone-channel", str(channel)]
        if args.clone_hex is not None:
            hex_value = args.clone_hex.strip()
            if not hex_value:
                raise LureError("--clone-hex must not be empty")
            if len(hex_value) % 2 or len(hex_value) > 2 * 8192:
                raise LureError("--clone-hex must be at most 8192 bytes of even-length hex")
            try:
                bytes.fromhex(hex_value)
            except ValueError:
                raise LureError("--clone-hex is not valid hex") from None
            argv += ["--clone-hex", hex_value]
        else:
            _validate_cli_value(args.clone_pcap, "--clone-pcap")
            argv += ["--clone-pcap", args.clone_pcap]
        if bssid is not None:
            argv += ["--ap-bssid", bssid]
        argv += extra
        return ChildPlan("ap", argv, pass_fds=pass_fds)

    missing = [name for name, value in (("--bssid", bssid), ("--ssid", ssid),
                                        ("--channel", channel)) if value is None]
    if missing:
        raise LureError("standalone lookalike needs --bssid MAC --ssid NAME --channel N, or a "
                        "clone source (--pcap / --clone-pcap / --clone-hex); missing " +
                        ", ".join(missing))
    argv = [args.binary, "ap-local", firmware, ssid, str(channel), "--ap-bssid", bssid] + extra
    return ChildPlan("ap", argv, pass_fds=pass_fds)


def build_lure_plan(args, firmware, bssid_value, channel_value):
    if bssid_value is None:
        raise LureError("lure needs the target AP BSSID via --lure-bssid or --bssid")
    if channel_value is None:
        raise LureError("lure needs the target AP channel via --lure-channel or --channel")
    bssid = norm_mac(bssid_value, "--lure-bssid/--bssid", unicast=True)
    channel = validate_channel(channel_value, "--lure-channel/--channel")
    target = norm_mac(args.lure_target, "--lure-target")
    if not (0 <= args.lure_reason <= 65535):
        raise LureError(f"--lure-reason must be 0..65535: {args.lure_reason!r}")
    if not (1 <= args.lure_count <= 1_000_000):
        raise LureError(f"--lure-count must be 1..1000000 (bounded lure): {args.lure_count!r}")
    if not (0 <= args.lure_interval <= 3_600_000):
        raise LureError(f"--lure-interval must be 0..3600000 ms: {args.lure_interval!r}")
    if not (0 <= args.lure_delay_ms <= 600_000):
        raise LureError(f"--lure-delay-ms must be 0..600000 ms: {args.lure_delay_ms!r}")
    argv = [args.binary, "deauth", firmware, str(channel), bssid, target,
            str(args.lure_reason), str(args.lure_count), str(args.lure_interval)]
    if args.lure_disassoc:
        argv.append("--disassoc")
    return ChildPlan("lure", argv)


def build_relay_plan(args, firmware):
    for opt, value in (("--pcap", args.pcap), ("--clone-pcap", args.clone_pcap),
                       ("--clone-hex", args.clone_hex), ("--bssid", args.bssid)):
        if value is not None:
            raise LureError(
                "transparent clone relay is not supported: t2u repeater is a same-channel "
                "dual-VIF L3 NAT relay with a derived local BSSID and accepts no "
                "--clone-pcap/--clone-hex/--ap-bssid flags; a true transparent lookalike relay "
                "is not achievable with the current single-channel AP+STA engine. Omit clone "
                "options (use --upstream-ssid and --ssid for the NAT relay), or run the "
                "lookalike AP without --relay.")
    if args.upstream_ssid is None:
        raise LureError("--relay requires --upstream-ssid NAME (the upstream AP SSID)")
    upstream_ssid = norm_ssid(args.upstream_ssid, "--upstream-ssid")
    if args.ssid is None:
        raise LureError("--relay requires --ssid NAME for the local relayed SSID")
    local_ssid = norm_ssid(args.ssid, "--ssid")
    fd = validate_fd(args.passphrase_fd, "--passphrase-fd")
    ap_fd = validate_fd(args.ap_passphrase_fd, "--ap-passphrase-fd")
    if args.open and fd is not None:
        raise LureError("--open and --passphrase-fd are mutually exclusive for --relay")
    if not args.open and fd is None:
        raise LureError("--relay needs --passphrase-fd N (upstream WPA2 passphrase) or --open (open upstream)")
    if args.ap_open and ap_fd is not None:
        raise LureError("--ap-open and --ap-passphrase-fd are mutually exclusive")
    if fd is not None and ap_fd is not None and fd == ap_fd:
        raise LureError("--passphrase-fd and --ap-passphrase-fd must differ")
    argv = [args.binary, "repeater", firmware, upstream_ssid, local_ssid]
    if args.upstream_channel is not None:
        argv.append(str(validate_channel(args.upstream_channel, "--upstream-channel")))
    if args.wds:
        argv.append("--wds")
    if fd is not None:
        argv += ["--passphrase-fd", str(fd)]
    if args.open:
        argv.append("--open")
    if ap_fd is not None:
        argv += ["--ap-passphrase-fd", str(ap_fd)]
    else:
        argv.append("--ap-open")
    pass_fds = tuple(x for x in (fd, ap_fd) if x is not None)
    return ChildPlan("repeater", argv, pass_fds=pass_fds)


def prepare(args, tmpdir):
    """Validate the arguments and return (plans, info). Never touches input files."""
    if not args.binary:
        raise LureError("--binary must not be empty")
    _validate_cli_value(args.netsim, "--netsim")
    firmware = resolve_firmware(args)
    lure = args.lure or args.lure_only
    if args.lure and args.no_lure:
        raise LureError("--lure and --no-lure are mutually exclusive")
    if args.lure_only and args.no_lure:
        raise LureError("--lure-only and --no-lure are mutually exclusive")
    if args.dns and not args.captive_portal:
        raise LureError("--dns requires --captive-portal")
    if args.dns_records and not args.dns:
        raise LureError("--dns-records requires --dns (with --captive-portal)")
    if args.relay and lure:
        raise LureError("--lure/--lure-only cannot be combined with --relay; run the teardown "
                        "lure as a separate --lure-only pass or use lookalike/AP mode")

    plans = []
    info = {"firmware": firmware, "mode": None, "http_ready": None, "dns_ready": None,
            "lure_delay_ms": args.lure_delay_ms if lure else 0}

    if args.captive_portal:
        portal_plans, portal_info = build_portal_plans(args, tmpdir)
        plans += portal_plans
        info.update(portal_info)

    if args.relay:
        plans.append(build_relay_plan(args, firmware))
        info["mode"] = "relay"
    elif args.lure_only:
        plans.append(build_lure_plan(args, firmware,
                                     args.lure_bssid if args.lure_bssid is not None else args.bssid,
                                     args.lure_channel if args.lure_channel is not None else args.channel))
        info["mode"] = "lure-only"
    else:
        plans.append(build_ap_plan(args, firmware))
        info["mode"] = "ap"
        if args.lure:
            plans.append(build_lure_plan(args, firmware,
                                         args.lure_bssid if args.lure_bssid is not None else args.bssid,
                                         args.lure_channel if args.lure_channel is not None else args.channel))
    return plans, info


class EventLog:
    """Append-only JSONL child event log ({ts, event, ...}), mode 0600, O_NOFOLLOW."""

    def __init__(self, path=None):
        self.path = path
        self.fp = None
        if path is not None:
            self._open(path)

    def _open(self, path):
        if not path or path == "-":
            raise LureError("--log must be a regular file path (never '-')")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise LureError(f"refusing symlink log path: {path}") from None
            raise LureError(f"cannot open log {path}: {exc.strerror or exc}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise LureError(f"refusing non-regular log path: {path}")
            os.fchmod(fd, 0o600)
            cur = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
            self.fp = os.fdopen(fd, "a", encoding="utf-8")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def event(self, event, **fields):
        if self.fp is None:
            return
        rec = {"ts": round(time.time(), 6), "event": event}
        rec.update(fields)
        try:
            self.fp.write(json.dumps(rec) + "\n")
            self.fp.flush()
        except OSError as exc:
            print(f"t2u-lure: cannot write log: {exc}", file=sys.stderr)

    def close(self):
        if self.fp is not None:
            try:
                self.fp.close()
            except OSError:
                pass
            self.fp = None


class ChildProcess:
    def __init__(self, plan, proc):
        self.plan = plan
        self.proc = proc
        self.start = time.monotonic()
        self.exit_logged = False
        self.exit_code = None


class ChildManager:
    """Spawns children, forwards signals and records start/exit events."""

    def __init__(self, log, json_mode):
        self.log = log
        self.stdout_target = sys.stderr if json_mode else None
        self.children = []
        self.stop_signal = None

    def spawn(self, plan):
        try:
            proc = subprocess.Popen(plan.argv, stdout=self.stdout_target,
                                    pass_fds=plan.pass_fds)
        except OSError as exc:
            msg = f"cannot spawn {plan.name}: {exc}"
            self.log.event("error", child=plan.name, argv=plan.argv, message=msg)
            raise LureError(msg) from None
        child = ChildProcess(plan, proc)
        self.children.append(child)
        self.log.event("start", child=plan.name, argv=plan.argv, pid=proc.pid)
        return child

    def reap(self):
        for child in self.children:
            if child.exit_logged:
                continue
            rc = child.proc.poll()
            if rc is None:
                continue
            child.exit_code = rc
            child.exit_logged = True
            self.log.event("exit", child=child.plan.name, argv=child.plan.argv,
                           pid=child.proc.pid, exit_code=rc,
                           signal=(-rc if rc < 0 else None),
                           duration_ms=round((time.monotonic() - child.start) * 1000.0, 3))

    def stop_children(self, sig=signal.SIGTERM, grace=STOP_GRACE_SECONDS):
        targets = [c for c in self.children if c.proc.poll() is None]
        for child in targets:
            try:
                child.proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass
        deadline = time.monotonic() + grace
        while any(c.proc.poll() is None for c in targets) and time.monotonic() < deadline:
            self.reap()
            time.sleep(0.02)
        for child in targets:
            if child.proc.poll() is None:
                try:
                    child.proc.kill()
                except OSError:
                    pass
        for child in targets:
            try:
                child.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        self.reap()


def _open_regular_input(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "r", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


def _clear_ready_file(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LureError(f"cannot stat ready file {path}: {exc.strerror or exc}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise LureError(f"refusing non-regular ready file path: {path}")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise LureError(f"cannot remove stale ready file {path}: {exc.strerror or exc}") from None


def wait_ready(manager, child, path, timeout):
    """Wait for a netsim --ready-file JSON document. Returns (info, error)."""
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        manager.reap()
        if manager.stop_signal is not None:
            return None, "interrupted"
        try:
            with _open_regular_input(path) as fh:
                info = json.load(fh)
            if isinstance(info, dict) and isinstance(info.get("port"), int):
                return info, None
            last_error = "ready file has no integer port"
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            last_error = str(exc)
        rc = child.proc.poll()
        if rc is not None:
            return None, (f"{child.plan.name} exited with code {rc} before writing ready file "
                          f"{path}")
        if time.monotonic() >= deadline:
            suffix = f" ({last_error})" if last_error else ""
            return None, (f"{child.plan.name} did not write ready file {path} within "
                          f"{timeout:g}s{suffix}")
        time.sleep(0.02)


def _install_signals(manager):
    previous = {}

    def handler(signum, frame):
        if manager.stop_signal is None:
            manager.stop_signal = signum

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[sig] = signal.signal(sig, handler)
        except (ValueError, OSError):
            pass
    return previous


def _restore_signals(previous):
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass


class Runner:
    def __init__(self, args, plans, info, log):
        self.args = args
        self.plans = plans
        self.info = info
        self.log = log
        self.manager = ChildManager(log, args.json)
        self.summary = {"dry_run": False, "exit_code": None, "children": [],
                        "portal_url": None, "dns_url": None, "events_log": args.log}

    def _announce(self, label, url):
        print(f"{label}: {url}", file=sys.stderr if self.args.json else sys.stdout, flush=True)

    def _sleep_interruptible(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.manager.stop_signal is not None:
                return False
            self.manager.reap()
            time.sleep(min(0.03, max(0.0, end - time.monotonic())))
        return self.manager.stop_signal is None

    def _stop_from_signal(self):
        sig = self.manager.stop_signal
        self.log.event("error", message=f"signal {sig} received; stopping children",
                       signal=sig)
        self.manager.stop_children(sig)
        return 128 + sig

    def _portal_failure(self, error):
        if self.manager.stop_signal is not None:
            return self._stop_from_signal()
        msg = f"captive portal failed: {error}"
        self.log.event("error", message=msg)
        print(f"t2u-lure: {msg}", file=sys.stderr)
        return 1

    def _wait_single(self, child):
        while True:
            self.manager.reap()
            if self.manager.stop_signal is not None:
                return self._stop_from_signal()
            rc = child.proc.poll()
            if rc is not None:
                return 128 - rc if rc < 0 else rc
            time.sleep(0.03)

    def _execute(self):
        by_name = {plan.name: plan for plan in self.plans}
        services = []
        if "portal-http" in by_name:
            _clear_ready_file(self.info["http_ready"])
            child = self.manager.spawn(by_name["portal-http"])
            services.append(child)
            info, error = wait_ready(self.manager, child, self.info["http_ready"],
                                     self.args.portal_ready_timeout)
            if info is None:
                return self._portal_failure(error)
            url = render_portal_url(info, self.args.portal_url)
            self.summary["portal_url"] = url
            self._announce("portal", url)
        if "portal-dns" in by_name:
            _clear_ready_file(self.info["dns_ready"])
            child = self.manager.spawn(by_name["portal-dns"])
            services.append(child)
            info, error = wait_ready(self.manager, child, self.info["dns_ready"],
                                     self.args.portal_ready_timeout)
            if info is None:
                return self._portal_failure(error)
            url = format_url("udp", display_host(info.get("host")), int(info["port"]))
            self.summary["dns_url"] = url
            self._announce("portal-dns", url)

        if self.info["mode"] == "lure-only":
            delay = max(0, self.args.lure_delay_ms) / 1000.0
            if delay > 0 and not self._sleep_interruptible(delay):
                return self._stop_from_signal()
            if self.manager.stop_signal is not None:
                return self._stop_from_signal()
            child = self.manager.spawn(by_name["lure"])
            return self._wait_single(child)

        main_plan = by_name["ap"] if "ap" in by_name else by_name["repeater"]
        main_child = self.manager.spawn(main_plan)
        if "lure" in by_name:
            delay = max(0, self.args.lure_delay_ms) / 1000.0
            if delay > 0 and not self._sleep_interruptible(delay):
                return self._stop_from_signal()
            if self.manager.stop_signal is not None:
                return self._stop_from_signal()
            self.manager.spawn(by_name["lure"])

        while True:
            self.manager.reap()
            if self.manager.stop_signal is not None:
                return self._stop_from_signal()
            rc = main_child.proc.poll()
            if rc is not None:
                return 128 - rc if rc < 0 else rc
            died = next((c for c in services if c.proc.poll() is not None), None)
            if died is not None:
                drc = died.proc.poll()
                msg = f"{died.plan.name} exited unexpectedly with code {drc}"
                self.log.event("error", child=died.plan.name, message=msg, exit_code=drc)
                print(f"t2u-lure: {msg}", file=sys.stderr)
                return 1
            time.sleep(0.03)

    def run(self):
        previous = _install_signals(self.manager)
        rc = 1
        try:
            rc = self._execute()
        except LureError as exc:
            self.log.event("error", message=str(exc))
            print(f"t2u-lure: {exc}", file=sys.stderr)
            rc = 2
        finally:
            _restore_signals(previous)
            self.manager.stop_children(signal.SIGTERM)
            self.summary["children"] = [
                {"name": c.plan.name, "argv": c.plan.argv, "pid": c.proc.pid,
                 "exit_code": c.proc.poll(),
                 "signal": (-c.proc.poll() if c.proc.poll() is not None and c.proc.poll() < 0 else None)}
                for c in self.manager.children]
            self.summary["exit_code"] = rc
        return rc


def check_tool(path, what, hint):
    if not (os.path.isfile(path) and os.access(path, os.X_OK)):
        raise LureError(f"{what} not found or not executable: {path} ({hint})")


def build_parser():
    p = argparse.ArgumentParser(
        prog="t2u-lure.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__.splitlines()[0], epilog=__doc__)
    p.add_argument("firmware_pos", nargs="?", metavar="FIRMWARE",
                   help="firmware file (or use --firmware FILE)")
    p.add_argument("--firmware", metavar="FILE", help="firmware file")
    p.add_argument("--binary", default=DEFAULT_BINARY, metavar="PATH",
                   help=f"t2u binary (default {DEFAULT_BINARY})")
    p.add_argument("--netsim", default=DEFAULT_NETSIM, metavar="PATH",
                   help="t2u-netsim.py path (default: next to this script)")
    p.add_argument("--dry-run", action="store_true",
                   help="print every child argv; do not execute or check files")
    p.add_argument("--json", action="store_true",
                   help="emit one JSON summary on stdout (child output goes to stderr)")
    p.add_argument("--log", metavar="PATH",
                   help="append JSONL child events (start/exit/error) to PATH (0600, O_NOFOLLOW)")

    g = p.add_argument_group("clone / lookalike AP")
    g.add_argument("--pcap", metavar="FILE", help="clone via t2u lookalike-ap from FILE")
    g.add_argument("--clone-pcap", metavar="FILE",
                   help="clone via t2u ap-local ... --clone-pcap FILE")
    g.add_argument("--clone-hex", metavar="HEX",
                   help="clone via t2u ap-local ... --clone-hex HEX")
    g.add_argument("--bssid", metavar="MAC",
                   help="target AP BSSID (clone: --ap-bssid override; standalone: with --ssid/--channel)")
    g.add_argument("--ssid", metavar="NAME",
                   help="SSID override; local SSID in --relay mode")
    g.add_argument("--channel", type=int, metavar="N", help="channel override")
    g.add_argument("--passphrase-fd", type=int, metavar="N",
                   help="pass fd N through to the binary (AP passphrase / upstream passphrase in --relay)")
    g.add_argument("--open", action="store_true",
                   help="open network (--open for the AP; upstream is open in --relay)")

    g = p.add_argument_group("captive portal (t2u-netsim.py)")
    g.add_argument("--captive-portal", action="store_true",
                   help="supervise t2u-netsim.py http --captive-portal alongside the AP")
    g.add_argument("--portal-host", default="127.0.0.1", metavar="HOST",
                   help="portal bind address (default 127.0.0.1; pass 0.0.0.0 for guest-facing)")
    g.add_argument("--portal-port", type=int, default=0, metavar="PORT",
                   help="portal TCP port (default 0 = ephemeral; e.g. 8080 or 80)")
    g.add_argument("--portal-url", metavar="PATH|URL",
                   help="portal path or absolute URL to print/redirect to (default /captive)")
    g.add_argument("--portal-log", metavar="PATH", help="netsim HTTP request log (default private temp file)")
    g.add_argument("--portal-ready-file", metavar="PATH",
                   help="netsim HTTP ready file (default private temp file)")
    g.add_argument("--portal-ready-timeout", type=float, default=10.0, metavar="SECONDS",
                   help="seconds to wait for a netsim ready file (default 10)")
    g.add_argument("--dns", action="store_true",
                   help="with --captive-portal: also run t2u-netsim.py dns wildcard to --portal-ip")
    g.add_argument("--portal-ip", default="127.0.0.1", metavar="IP",
                   help="wildcard DNS answer / default-ip (default 127.0.0.1)")
    g.add_argument("--dns-records", action="append", default=[], metavar="NAME=VALUE",
                   help="t2u-netsim.py dns --records entry (repeatable, comma-separated allowed)")
    g.add_argument("--dns-host", default="127.0.0.1", metavar="HOST",
                   help="DNS bind address (default 127.0.0.1)")
    g.add_argument("--dns-port", type=int, default=0, metavar="PORT",
                   help="DNS UDP port (default 0 = ephemeral)")

    g = p.add_argument_group("teardown lure (t2u deauth)")
    g.add_argument("--lure", action="store_true",
                   help="spawn the deauth/disassoc lure after the AP starts")
    g.add_argument("--lure-only", action="store_true",
                   help="run only the deauth/disassoc lure, then exit")
    g.add_argument("--no-lure", action="store_true", help="disable the lure (default)")
    g.add_argument("--lure-target", default="ff:ff:ff:ff:ff:ff", metavar="MAC",
                   help="deauth target MAC (default broadcast ff:ff:ff:ff:ff:ff)")
    g.add_argument("--lure-bssid", metavar="MAC", help="target AP BSSID for the lure (default --bssid)")
    g.add_argument("--lure-channel", type=int, metavar="N",
                   help="target AP channel for the lure (default --channel)")
    g.add_argument("--lure-reason", type=int, default=7, metavar="N",
                   help="deauth reason code 0..65535 (default 7)")
    g.add_argument("--lure-count", type=int, default=5, metavar="N",
                   help="frames to send, 1..1000000 (default 5)")
    g.add_argument("--lure-interval", type=int, default=100, metavar="MS",
                   help="interval between frames in ms (default 100)")
    g.add_argument("--lure-disassoc", action="store_true",
                   help="send disassociation frames instead of deauthentication")
    g.add_argument("--lure-delay-ms", type=int, default=0, metavar="MS",
                   help="delay after AP start before spawning the lure, or before --lure-only (default 0)")

    g = p.add_argument_group("relay (t2u repeater, same-channel dual-VIF L3 NAT)")
    g.add_argument("--relay", action="store_true",
                   help="run t2u repeater with an upstream STA and an operator-chosen local SSID")
    g.add_argument("--upstream-ssid", metavar="NAME", help="upstream AP SSID (--relay)")
    g.add_argument("--upstream-channel", type=int, metavar="N",
                   help="upstream/local channel (--relay; non-DFS managed channels only)")
    g.add_argument("--wds", action="store_true", help="enable STA-side 4-address WDS framing")
    g.add_argument("--ap-open", action="store_true",
                   help="force the local relayed AP open (default when --ap-passphrase-fd is absent)")
    g.add_argument("--ap-passphrase-fd", type=int, metavar="N",
                   help="fd N for the local relayed AP passphrase (--relay)")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.dry_run:
            plans, _info = prepare(args, None)
            if args.json:
                print(json.dumps({"dry_run": True,
                                  "plans": [{"name": plan.name, "argv": plan.argv}
                                            for plan in plans]}))
            else:
                for plan in plans:
                    print("plan: " + shlex.join(plan.argv))
            return 0
        tmpdir = None
        try:
            if args.captive_portal:
                tmpdir = tempfile.mkdtemp(prefix="t2u-lure-")
                os.chmod(tmpdir, 0o700)
            plans, info = prepare(args, tmpdir)
            log = EventLog(args.log)
            try:
                try:
                    check_tool(args.binary, "binary", "use --binary PATH")
                    if args.captive_portal and not os.path.isfile(args.netsim):
                        raise LureError(f"netsim script not found: {args.netsim} (use --netsim PATH)")
                    if not os.path.isfile(info["firmware"]):
                        raise LureError(f"firmware file not found: {info['firmware']}")
                except LureError as exc:
                    log.event("error", message=str(exc))
                    raise
                runner = Runner(args, plans, info, log)
                rc = runner.run()
                summary = runner.summary
            finally:
                log.close()
            if args.json:
                print(json.dumps(summary))
            return rc
        finally:
            if tmpdir is not None:
                shutil.rmtree(tmpdir, ignore_errors=True)
    except LureError as exc:
        print(f"t2u-lure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
