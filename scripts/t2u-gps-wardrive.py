#!/usr/bin/env python3
"""GPS NMEA 0183 wardrive tagger for t2u --json scan/monitor NDJSON streams.

Stdlib-only. Reads NMEA 0183 sentences ($GPGGA, $GPRMC, $GNGGA, $GNRMC) with
strict XOR checksum verification from a file, TCP gpsd NMEA stream, or serial
device (termios). Tags observed AP/beacon NDJSON lines with the latest valid GPS
fix, deduplicates by BSSID (keeping strongest RSSI fix), and exports GeoJSON
(RFC 7946) and/or WiGLE v1.4 CSV with formula-injection escaping.

Output files use O_NOFOLLOW | O_NONBLOCK + S_ISREG validation and mode 0644.
WiGLE AccuracyMeters uses an approximate horizontal accuracy estimate of
HDOP * 5.0 meters (empty when HDOP is unavailable).
"""

import argparse
import csv
import errno
import fcntl
import json
import math
import os
import re
import socket
import stat
import sys
import threading

try:
    import termios
except ImportError:  # pragma: no cover
    termios = None

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
SUPPORTED_SENTENCES = {"GPGGA", "GNGGA", "GPRMC", "GNRMC"}
MAX_TCP_LINE_BYTES = 64 * 1024
MAX_APS = 4096
# ponytail: approximate horizontal accuracy (meters) from HDOP * 5.0; switch to $GPGST error ellipse if receivers emit it.
HDOP_UERE_METERS = 5.0

BAUD_MAP = {
    4800: getattr(termios, "B4800", None),
    9600: getattr(termios, "B9600", None),
    19200: getattr(termios, "B19200", None),
    38400: getattr(termios, "B38400", None),
    57600: getattr(termios, "B57600", None),
    115200: getattr(termios, "B115200", None),
}


class WardriveError(Exception):
    pass


def csv_escape(val):
    """Neutralize spreadsheet formula injection on string CSV cells."""
    s = "" if val is None else str(val)
    if s[:1] in FORMULA_PREFIXES or s.lstrip(" ")[:1] in FORMULA_PREFIXES:
        return "'" + s
    return s


def open_regular_output(path, mode=0o644):
    """Open regular output file safely with O_NOFOLLOW | O_NONBLOCK and exact mode."""
    if not path or path == "-":
        raise WardriveError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WardriveError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise WardriveError(f"refusing non-regular output path (FIFO/device): {path}")
        raise WardriveError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WardriveError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "w", newline="", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def verify_nmea_checksum(line):
    """Verify NMEA 0183 '$...*XX' XOR checksum; return body string or None."""
    s = line.strip()
    if not s.startswith("$") or "*" not in s:
        return None
    star = s.rfind("*")
    if star + 3 != len(s):
        return None
    body = s[1:star]
    expected_hex = s[star + 1:]
    try:
        expected = int(expected_hex, 16)
    except ValueError:
        return None
    calc = 0
    for ch in body:
        code = ord(ch)
        if code > 127:
            return None
        calc ^= code
    if calc != expected:
        return None
    return body


def _parse_lat_lon(raw, hemi, is_lat):
    if not raw or not hemi:
        return None
    deg_digits = 2 if is_lat else 3
    if len(raw) < deg_digits + 2:
        return None
    deg_part = raw[:deg_digits]
    min_part = raw[deg_digits:]
    if not (deg_part.isascii() and deg_part.isdigit()):
        return None
    if min_part != min_part.strip() or min_part.startswith(("+", "-")):
        return None
    try:
        deg = int(deg_part)
        minutes = float(min_part)
    except ValueError:
        return None
    if not math.isfinite(minutes) or minutes < 0 or minutes >= 60:
        return None
    dec = deg + minutes / 60.0
    if is_lat:
        if hemi not in ("N", "S") or dec > 90.0:
            return None
        return -dec if hemi == "S" else dec
    if hemi not in ("E", "W") or dec > 180.0:
        return None
    return -dec if hemi == "W" else dec


def _format_utc(hhmmss, ddmmyy=None):
    if not hhmmss or len(hhmmss) < 6 or not hhmmss[:6].isdigit():
        return None
    hh, mm, ss = int(hhmmss[0:2]), int(hhmmss[2:4]), int(hhmmss[4:6])
    if hh > 23 or mm > 59 or ss > 60:
        return None
    if ddmmyy and len(ddmmyy) == 6 and ddmmyy.isdigit():
        dd, mo, yy = int(ddmmyy[0:2]), int(ddmmyy[2:4]), int(ddmmyy[4:6])
        if 1 <= mo <= 12 and 1 <= dd <= 31:
            yyyy = 2000 + yy if yy < 80 else 1900 + yy
            return f"{yyyy:04d}-{mo:02d}-{dd:02d}T{hh:02d}:{mm:02d}:{ss:02d}Z"
    return f"{hh:02d}:{mm:02d}:{ss:02d}Z"


def parse_nmea_sentence(line):
    """Parse one NMEA 0183 GGA/RMC sentence into a normalized dict, or None."""
    body = verify_nmea_checksum(line)
    if body is None:
        return None
    parts = body.split(",")
    stype = parts[0].upper()
    if stype not in SUPPORTED_SENTENCES:
        return None

    if stype.endswith("GGA"):
        if len(parts) < 10:
            return None
        try:
            fix_quality = int(parts[6]) if parts[6] else 0
        except ValueError:
            return None
        if fix_quality <= 0:
            return {"sentence": stype, "valid": False, "fix_quality": fix_quality}
        lat = _parse_lat_lon(parts[2], parts[3].upper(), True)
        lon = _parse_lat_lon(parts[4], parts[5].upper(), False)
        if lat is None or lon is None:
            return {"sentence": stype, "valid": False, "fix_quality": 0}
        try:
            hdop = float(parts[8]) if parts[8] else None
        except ValueError:
            hdop = None
        if hdop is not None and (not math.isfinite(hdop) or hdop < 0):
            hdop = None
        try:
            alt_m = float(parts[9]) if parts[9] else None
        except ValueError:
            alt_m = None
        if alt_m is not None and not math.isfinite(alt_m):
            alt_m = None
        return {
            "sentence": stype,
            "valid": True,
            "lat": round(lat, 7),
            "lon": round(lon, 7),
            "fix_quality": fix_quality,
            "hdop": round(hdop, 2) if hdop is not None else None,
            "alt_m": round(alt_m, 2) if alt_m is not None else None,
            "time_raw": parts[1],
            "gps_utc": _format_utc(parts[1]),
        }

    # RMC
    if len(parts) < 10:
        return None
    status = parts[2].upper()
    if status != "A":
        return {"sentence": stype, "valid": False, "fix_quality": 0}
    lat = _parse_lat_lon(parts[3], parts[4].upper(), True)
    lon = _parse_lat_lon(parts[5], parts[6].upper(), False)
    if lat is None or lon is None:
        return {"sentence": stype, "valid": False, "fix_quality": 0}
    date_raw = parts[9]
    return {
        "sentence": stype,
        "valid": True,
        "lat": round(lat, 7),
        "lon": round(lon, 7),
        "date_raw": date_raw,
        "time_raw": parts[1],
        "gps_utc": _format_utc(parts[1], date_raw),
    }


class FixTracker:
    """Thread-safe holder merging latest valid GGA/RMC fields."""

    def __init__(self):
        self._lock = threading.Lock()
        self._fix = None
        self._last_date = None
        self._last_alt = None
        self._last_hdop = None
        self._last_quality = None
        self.valid_sentences = 0
        self.invalid_sentences = 0

    def feed_line(self, line):
        parsed = parse_nmea_sentence(line)
        if parsed is None:
            s = line.strip()
            if s.startswith("$"):
                with self._lock:
                    self.invalid_sentences += 1
            return False
        with self._lock:
            if not parsed["valid"]:
                self._fix = None
                self._last_alt = None
                self._last_hdop = None
                self._last_quality = parsed.get("fix_quality", 0)
                self.valid_sentences += 1
                return True
            if parsed["sentence"].endswith("GGA"):
                self._last_alt = parsed["alt_m"]
                self._last_hdop = parsed["hdop"]
                self._last_quality = parsed["fix_quality"]
                gps_utc = _format_utc(parsed["time_raw"], self._last_date)
                self._fix = {
                    "lat": parsed["lat"],
                    "lon": parsed["lon"],
                    "alt_m": self._last_alt,
                    "fix_quality": self._last_quality,
                    "hdop": self._last_hdop,
                    "gps_utc": gps_utc,
                }
            else:
                if parsed.get("date_raw"):
                    self._last_date = parsed["date_raw"]
                self._fix = {
                    "lat": parsed["lat"],
                    "lon": parsed["lon"],
                    "alt_m": self._last_alt,
                    "fix_quality": self._last_quality if self._last_quality is not None else 1,
                    "hdop": self._last_hdop,
                    "gps_utc": parsed["gps_utc"],
                }
            self.valid_sentences += 1
            return True

    def latest(self):
        with self._lock:
            return dict(self._fix) if self._fix is not None else None


def load_nmea_file(path, tracker):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WardriveError(f"refusing symlink NMEA file: {path}")
        raise WardriveError(f"cannot open NMEA file {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WardriveError(f"refusing non-regular NMEA file: {path}")
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="ascii", errors="replace") as fh:
            fd = -1
            for line in fh:
                tracker.feed_line(line)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def open_serial_nmea(path, baud):
    if termios is None:
        raise WardriveError("serial NMEA requires POSIX termios")
    speed = BAUD_MAP.get(baud)
    if speed is None:
        raise WardriveError(f"unsupported baud rate: {baud}")
    fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = speed
        attrs[5] = speed
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "r", encoding="ascii", errors="replace")
    except termios.error as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise WardriveError(f"cannot configure serial device {path}: {exc}")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def start_tcp_nmea_reader(host_port, tracker, stop_event, ready_event, gpsd_watch=False):
    if ":" not in host_port:
        raise WardriveError(f"invalid --nmea-tcp address {host_port!r} (expected HOST:PORT)")
    host, port_str = host_port.rsplit(":", 1)
    host = host.strip("[]")
    try:
        port = int(port_str)
    except ValueError:
        raise WardriveError(f"invalid TCP port in {host_port!r}")
    if not (1 <= port <= 65535):
        raise WardriveError(f"TCP port out of range: {port}")

    sock = socket.create_connection((host, port), timeout=5.0)
    sock.settimeout(0.5)
    if gpsd_watch:
        try:
            sock.sendall(b'?WATCH={"enable":true,"nmea":true}\r\n')
        except OSError:
            pass

    def _run():
        buf = b""
        dropping_line = False
        try:
            while not stop_event.is_set():
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    if dropping_line:
                        dropping_line = False
                        continue
                    if len(raw_line) > MAX_TCP_LINE_BYTES:
                        with tracker._lock:
                            tracker.invalid_sentences += 1
                        continue
                    tracker.feed_line(raw_line.decode("ascii", errors="replace"))
                    if not ready_event.is_set() and tracker.latest() is not None:
                        ready_event.set()
                if dropping_line:
                    buf = b""
                elif len(buf) > MAX_TCP_LINE_BYTES:
                    buf = b""
                    dropping_line = True
                    with tracker._lock:
                        tracker.invalid_sentences += 1
            if buf and not dropping_line:
                tracker.feed_line(buf.decode("ascii", errors="replace"))
                if not ready_event.is_set() and tracker.latest() is not None:
                    ready_event.set()
        finally:
            ready_event.set()
            try:
                sock.close()
            except OSError:
                pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


def start_serial_nmea_reader(path, baud, tracker, stop_event, ready_event):
    fh = open_serial_nmea(path, baud)

    def _run():
        try:
            while not stop_event.is_set():
                line = fh.readline()
                if not line:
                    break
                tracker.feed_line(line)
                if not ready_event.is_set() and tracker.latest() is not None:
                    ready_event.set()
        finally:
            ready_event.set()
            try:
                fh.close()
            except OSError:
                pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


def security_to_wigle_auth(security, privacy=None):
    sec = (security or "").strip()
    if sec in ("Open", "open") or (not sec and privacy is False):
        return "[ESS]"
    if sec == "OWE":
        return "[OWE-CCMP][ESS]"
    if sec == "WPA3-SAE" or sec.startswith("WPA3-SAE "):
        return "[WPA3-SAE-CCMP][ESS]"
    if sec in ("WPA2/WPA3", "WPA2/WPA3 Transition"):
        return "[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]"
    if sec == "802.1X":
        return "[WPA2-EAP-CCMP][ESS]"
    if sec == "WPA2-PMF":
        return "[WPA2-PSK-CCMP][MFPR][ESS]"
    if sec in ("WEP", "WEP/WPA"):
        return "[WEP][ESS]"
    if sec == "WPA1":
        return "[WPA-PSK-TKIP][ESS]"
    return "[WPA2-PSK-CCMP][ESS]"


def _extract_rssi(obj):
    for key in ("signal_dbm", "rssi_dbm", "rssi"):
        val = obj.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return int(val)
    return None


def _iso_to_wigle_time(iso_utc):
    if not iso_utc:
        return ""
    if "T" in iso_utc and iso_utc.endswith("Z"):
        return iso_utc[:-1].replace("T", " ")
    return iso_utc


def process_ndjson(in_fh, tracker):
    """Consume t2u NDJSON stream, tag observations with GPS fix, deduplicate by BSSID."""
    aps = {}
    stats = {
        "lines_read": 0,
        "observations": 0,
        "tagged": 0,
        "unfixed": 0,
        "ignored": 0,
        "parse_errors": 0,
    }
    for raw_line in in_fh:
        line = raw_line.strip()
        if not line:
            continue
        stats["lines_read"] += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            stats["parse_errors"] += 1
            continue
        if not isinstance(obj, dict):
            stats["ignored"] += 1
            continue
        bssid = obj.get("bssid")
        if not isinstance(bssid, str) or not MAC_RE.match(bssid):
            stats["ignored"] += 1
            continue
        bssid_norm = bssid.lower()
        if bssid_norm not in aps and len(aps) >= MAX_APS:
            stats["ignored"] += 1
            continue
        rssi = _extract_rssi(obj)
        fix = tracker.latest()
        stats["observations"] += 1
        if fix is not None:
            stats["tagged"] += 1
        else:
            stats["unfixed"] += 1

        entry = {
            "bssid": bssid_norm,
            "ssid": "" if obj.get("ssid") is None else str(obj.get("ssid")),
            "channel": obj.get("channel"),
            "signal_dbm": rssi,
            "privacy": obj.get("privacy"),
            "security": "" if obj.get("security") is None else str(obj.get("security")),
            "pmf": "" if obj.get("pmf") is None else str(obj.get("pmf")),
            "ht": obj.get("ht"),
            "vht": obj.get("vht"),
            "wmm": obj.get("wmm"),
            "lat": fix["lat"] if fix else None,
            "lon": fix["lon"] if fix else None,
            "alt_m": fix["alt_m"] if fix else None,
            "fix_quality": fix["fix_quality"] if fix else None,
            "hdop": fix["hdop"] if fix else None,
            "gps_utc": fix["gps_utc"] if fix else None,
            "seen_count": 1,
        }

        prev = aps.get(bssid_norm)
        if prev is None:
            aps[bssid_norm] = entry
            continue
        seen_count = prev["seen_count"] + 1
        prev_has_fix = prev["lat"] is not None
        new_has_fix = entry["lat"] is not None
        prev_rssi = prev["signal_dbm"] if prev["signal_dbm"] is not None else -999
        new_rssi = entry["signal_dbm"] if entry["signal_dbm"] is not None else -999
        # Prefer any fixed observation over unfixed; among equals keep strongest RSSI.
        if (new_has_fix and not prev_has_fix) or (new_has_fix == prev_has_fix and new_rssi > prev_rssi):
            entry["seen_count"] = seen_count
            aps[bssid_norm] = entry
        else:
            prev["seen_count"] = seen_count

    stats["unique_bssids"] = len(aps)
    stats["fixed_bssids"] = sum(1 for a in aps.values() if a["lat"] is not None)
    return aps, stats


def build_geojson(aps):
    features = []
    for bssid in sorted(aps):
        ap = aps[bssid]
        if ap["lat"] is None or ap["lon"] is None:
            continue
        coords = [ap["lon"], ap["lat"]]
        if ap["alt_m"] is not None:
            coords.append(ap["alt_m"])
        props = {
            "bssid": ap["bssid"],
            "ssid": ap["ssid"],
            "channel": ap["channel"],
            "signal_dbm": ap["signal_dbm"],
            "security": ap["security"],
            "pmf": ap["pmf"],
            "privacy": ap["privacy"],
            "ht": ap["ht"],
            "vht": ap["vht"],
            "wmm": ap["wmm"],
            "alt_m": ap["alt_m"],
            "fix_quality": ap["fix_quality"],
            "hdop": ap["hdop"],
            "gps_utc": ap["gps_utc"],
            "seen_count": ap["seen_count"],
        }
        features.append({
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": coords},
            "properties": props,
        })
    return {"type": "FeatureCollection", "features": features}


def write_wigle_csv(path, aps):
    with open_regular_output(path, 0o644) as fh:
        fh.write(
            "WigleWifi-1.4,appRelease=1.0,model=RTL8821AU,release=t2u,"
            "device=t2u,display=none,board=macos,brand=t2u\n"
        )
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow([
            "MAC", "SSID", "AuthMode", "FirstSeen", "Channel", "RSSI",
            "CurrentLatitude", "CurrentLongitude", "AltitudeMeters",
            "AccuracyMeters", "Type",
        ])
        for bssid in sorted(aps):
            ap = aps[bssid]
            if ap["lat"] is None or ap["lon"] is None:
                continue
            auth = security_to_wigle_auth(ap["security"], ap["privacy"])
            writer.writerow([
                csv_escape(ap["bssid"]),
                csv_escape(ap["ssid"]),
                csv_escape(auth),
                csv_escape(_iso_to_wigle_time(ap["gps_utc"])),
                "" if ap["channel"] is None else ap["channel"],
                "" if ap["signal_dbm"] is None else ap["signal_dbm"],
                f"{ap['lat']:.7f}",
                f"{ap['lon']:.7f}",
                "" if ap["alt_m"] is None else f"{ap['alt_m']:.2f}",
                "" if (ap["hdop"] is None or ap["hdop"] < 0) else f"{ap['hdop'] * HDOP_UERE_METERS:.2f}",
                "WIFI",
            ])


def build_parser():
    p = argparse.ArgumentParser(
        description="Tag t2u --json scan/monitor NDJSON with NMEA 0183 GPS fixes."
    )
    nmea_grp = p.add_mutually_exclusive_group(required=True)
    nmea_grp.add_argument("--nmea", metavar="FILE", help="NMEA 0183 log file")
    nmea_grp.add_argument("--nmea-tcp", metavar="HOST:PORT", help="TCP gpsd NMEA stream")
    nmea_grp.add_argument("--nmea-serial", metavar="DEV", help="serial NMEA device path")
    p.add_argument("--baud", type=int, default=9600, help="serial baud rate (default 9600)")
    p.add_argument("--gpsd-watch", action="store_true", help="send gpsd ?WATCH JSON on TCP connect")
    p.add_argument("--input", default="-", help="t2u --json NDJSON path (default stdin '-')")
    p.add_argument("--geojson", metavar="PATH", help="write RFC 7946 GeoJSON output")
    p.add_argument("--wigle-csv", metavar="PATH", help="write WiGLE v1.4 CSV output")
    p.add_argument("--wait-fix", type=float, default=2.0, help="max seconds to wait for first TCP/serial fix")
    p.add_argument("--stats", action="store_true", help="print JSON stats to stderr")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    tracker = FixTracker()
    stop_event = threading.Event()
    ready_event = threading.Event()
    reader_thread = None
    try:
        if not math.isfinite(args.wait_fix) or args.wait_fix < 0:
            raise WardriveError("--wait-fix must be finite and >= 0")
        if args.nmea:
            load_nmea_file(args.nmea, tracker)
        elif args.nmea_tcp:
            reader_thread = start_tcp_nmea_reader(
                args.nmea_tcp, tracker, stop_event, ready_event, gpsd_watch=args.gpsd_watch
            )
            ready_event.wait(timeout=max(0.0, args.wait_fix))
        else:
            reader_thread = start_serial_nmea_reader(
                args.nmea_serial, args.baud, tracker, stop_event, ready_event
            )
            ready_event.wait(timeout=max(0.0, args.wait_fix))

        if args.input == "-":
            aps, stats = process_ndjson(sys.stdin, tracker)
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if hasattr(os, "O_CLOEXEC"):
                flags |= os.O_CLOEXEC
            fd = os.open(args.input, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise WardriveError(f"refusing non-regular input file: {args.input}")
                cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
                with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                    fd = -1
                    aps, stats = process_ndjson(fh, tracker)
            finally:
                if fd >= 0:
                    os.close(fd)

        with tracker._lock:
            stats["nmea_valid"] = tracker.valid_sentences
            stats["nmea_invalid"] = tracker.invalid_sentences

        if args.geojson:
            geojson = build_geojson(aps)
            with open_regular_output(args.geojson, 0o644) as fh:
                json.dump(geojson, fh, indent=2)
                fh.write("\n")

        if args.wigle_csv:
            write_wigle_csv(args.wigle_csv, aps)

        if not args.geojson and not args.wigle_csv:
            print(json.dumps(build_geojson(aps), indent=2))
        if args.stats:
            print(json.dumps(stats), file=sys.stderr)
        return 0
    except WardriveError as exc:
        print(f"t2u-gps-wardrive: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"t2u-gps-wardrive: error: {exc}", file=sys.stderr)
        return 2
    finally:
        stop_event.set()
        if reader_thread is not None:
            reader_thread.join(timeout=1.0)


if __name__ == "__main__":
    sys.exit(main())
