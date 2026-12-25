#!/usr/bin/env python3
"""Zero-dependency local live web dashboard (HTTP + SSE) for t2u --json NDJSON.

Binds strictly to 127.0.0.1 (refuses non-loopback hosts). Serves a single-file
offline HTML/CSS/JS UI with no external fonts, scripts, or CDNs. All dynamic
strings in the UI are rendered strictly with textContent and DOM APIs.

Endpoints:
  GET /           single-file live dashboard UI
  GET /api/state  JSON state snapshot
  GET /events     Server-Sent Events (SSE) stream
"""

import argparse
from collections import deque
import errno
import fcntl
import ipaddress
import json
import os
import select
import shlex
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_NETWORKS = 1024
MAX_SURVEY = 128
MAX_SSE_CLIENTS = 16
MAX_RSSI_SAMPLES = 120
MAX_EVENTS = 100
MAX_ALERTS = 50

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>t2u Live Dashboard</title>
<style>
:root {
  --bg: #0f1419;
  --panel: #161d26;
  --border: #283444;
  --text: #e6edf3;
  --muted: #8b9bb0;
  --accent: #38bdf8;
  --ok: #34d399;
  --warn: #fbbf24;
  --bad: #f87171;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: var(--bg);
  color: var(--text);
  font-size: 13px;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 12px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--panel);
}
header h1 { margin: 0; font-size: 15px; font-weight: 600; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-size: 11px;
  color: var(--muted);
}
.badge.live { color: var(--ok); border-color: var(--ok); }
.badge.warn { color: var(--warn); border-color: var(--warn); }
.badge.bad { color: var(--bad); border-color: var(--bad); }
main {
  display: grid;
  grid-template-columns: repeat(12, 1fr);
  gap: 12px;
  padding: 12px 18px 24px;
}
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px;
  overflow: hidden;
}
.card h2 {
  margin: 0 0 8px;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.span-12 { grid-column: span 12; }
.span-8 { grid-column: span 8; }
.span-6 { grid-column: span 6; }
.span-4 { grid-column: span 4; }
.kv { display: grid; grid-template-columns: repeat(auto-fit, minmax(125px, 1fr)); gap: 8px; }
.metric { padding: 8px; background: #10161d; border: 1px solid var(--border); border-radius: 4px; }
.metric .label { font-size: 11px; color: var(--muted); }
.metric .val { font-size: 16px; font-weight: 600; margin-top: 2px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid var(--border); white-space: nowrap; }
th { color: var(--muted); font-weight: 600; }
.scroll { max-height: 260px; overflow: auto; }
.bar-row { display: grid; grid-template-columns: 54px 1fr 78px 66px; align-items: center; gap: 8px; margin-bottom: 6px; }
.bar-track { height: 12px; background: #0c1015; border: 1px solid var(--border); border-radius: 3px; overflow: hidden; }
.bar-fill { height: 100%; background: var(--accent); }
.bar-fill.high { background: var(--bad); }
.bar-fill.mid { background: var(--warn); }
.alerts { display: flex; flex-wrap: wrap; gap: 6px; }
.alert-item { padding: 4px 8px; border-radius: 4px; border: 1px solid var(--bad); background: #2a1417; color: #fecaca; font-size: 12px; }
.alert-item.warn { border-color: var(--warn); background: #2a2110; color: #fde68a; }
.log-item { padding: 4px 0; border-bottom: 1px solid var(--border); font-size: 12px; color: var(--text); }
.empty { color: var(--muted); font-style: italic; }
svg.chart { width: 100%; height: 150px; background: #0c1015; border: 1px solid var(--border); border-radius: 4px; }
</style>
</head>
<body>
<header>
  <h1>t2u Live Dashboard (127.0.0.1)</h1>
  <div>
    <span id="conn-badge" class="badge">connecting</span>
    <span id="event-count" class="badge">0 events</span>
  </div>
</header>
<main>
  <section class="card span-12">
    <h2>Station / Adapter Status</h2>
    <div id="status-grid" class="kv"></div>
  </section>

  <section class="card span-8">
    <h2>RSSI Time Series</h2>
    <svg id="rssi-svg" class="chart" viewBox="0 0 600 150" preserveAspectRatio="none"></svg>
  </section>

  <section class="card span-4">
    <h2>Anomaly Alerts</h2>
    <div id="alerts-box" class="alerts"><span class="empty">No alerts</span></div>
  </section>

  <section class="card span-6">
    <h2>Channel Survey (Busy % / Noise)</h2>
    <div id="survey-box"><span class="empty">No survey data</span></div>
  </section>

  <section class="card span-6">
    <h2>11k / 11v / CSA / DFS Event Log</h2>
    <div id="event-log" class="scroll"><span class="empty">No events yet</span></div>
  </section>

  <section class="card span-12">
    <h2>Discovered Networks</h2>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>BSSID</th><th>SSID</th><th>CH</th><th>RSSI</th><th>Security</th><th>PMF</th><th>PHY</th><th>Seen</th></tr>
        </thead>
        <tbody id="net-tbody"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
(function () {
  "use strict";
  const SVG_NS = "http://www.w3.org/2000/svg";

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function addMetric(parent, label, value) {
    const box = document.createElement("div");
    box.className = "metric";
    const l = document.createElement("div");
    l.className = "label";
    l.textContent = label;
    const v = document.createElement("div");
    v.className = "val";
    v.textContent = value === null || value === undefined || value === "" ? "-" : String(value);
    box.appendChild(l);
    box.appendChild(v);
    parent.appendChild(box);
  }

  function renderStatus(st) {
    const grid = document.getElementById("status-grid");
    clearEl(grid);
    const s = st.station || {};
    addMetric(grid, "State", s.state || "idle");
    addMetric(grid, "Channel", s.channel ? ("ch " + s.channel + (s.width ? " (" + s.width + "MHz)" : "")) : "-");
    addMetric(grid, "RSSI Raw", s.rssi_raw);
    addMetric(grid, "PHY Rate", s.ra_rate !== undefined && s.ra_rate !== null ? (s.ra_rate + (s.ra_sgi ? " SGI" : "")) : "-");
    addMetric(grid, "TX / RX Pkts", (s.tx_packets || 0) + " / " + (s.rx_packets || 0));
    addMetric(grid, "Dropped", s.dropped || 0);
    addMetric(grid, "FA / IGI", (s.fa !== undefined ? s.fa : "-") + " / " + (s.igi !== undefined ? s.igi : "-"));
    addMetric(grid, "Thermal", s.thermal);
  }

  function renderRssiChart(series) {
    const svg = document.getElementById("rssi-svg");
    clearEl(svg);
    const W = 600, H = 150, PAD = 16;
    for (let i = 0; i <= 4; i++) {
      const y = PAD + ((H - 2 * PAD) * i) / 4;
      const line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", String(PAD));
      line.setAttribute("x2", String(W - PAD));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("stroke", "#243040");
      line.setAttribute("stroke-width", "1");
      svg.appendChild(line);
    }
    if (!series || series.length === 0) {
      const txt = document.createElementNS(SVG_NS, "text");
      txt.setAttribute("x", String(W / 2));
      txt.setAttribute("y", String(H / 2));
      txt.setAttribute("fill", "#8b9bb0");
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("font-size", "12");
      txt.textContent = "Waiting for RSSI samples";
      svg.appendChild(txt);
      return;
    }
    const vals = series.map(function (p) { return p.value; });
    const minV = Math.min.apply(null, vals.concat([-95]));
    const maxV = Math.max.apply(null, vals.concat([minV + 10]));
    const span = maxV - minV || 1;
    const pts = series.map(function (p, idx) {
      const x = series.length === 1 ? W / 2 : PAD + ((W - 2 * PAD) * idx) / (series.length - 1);
      const y = H - PAD - ((p.value - minV) / span) * (H - 2 * PAD);
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" ");
    const poly = document.createElementNS(SVG_NS, "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", "#38bdf8");
    poly.setAttribute("stroke-width", "2");
    poly.setAttribute("points", pts);
    svg.appendChild(poly);

    const last = series[series.length - 1];
    const lbl = document.createElementNS(SVG_NS, "text");
    lbl.setAttribute("x", String(W - PAD));
    lbl.setAttribute("y", String(PAD - 3));
    lbl.setAttribute("fill", "#e6edf3");
    lbl.setAttribute("text-anchor", "end");
    lbl.setAttribute("font-size", "11");
    lbl.textContent = "latest: " + last.value + " " + (last.unit || "") + " (range " + minV + ".." + maxV + ")";
    svg.appendChild(lbl);
  }

  function renderSurvey(surveyMap) {
    const box = document.getElementById("survey-box");
    clearEl(box);
    const items = Object.values(surveyMap || {}).sort(function (a, b) { return a.channel - b.channel; });
    if (!items.length) {
      const e = document.createElement("span");
      e.className = "empty";
      e.textContent = "No survey data";
      box.appendChild(e);
      return;
    }
    items.forEach(function (it) {
      const row = document.createElement("div");
      row.className = "bar-row";
      const ch = document.createElement("span");
      ch.textContent = "ch " + it.channel;
      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      const pct = Math.max(0, Math.min(100, Number(it.busy_pct) || 0));
      fill.className = "bar-fill" + (pct >= 70 ? " high" : pct >= 40 ? " mid" : "");
      fill.style.width = pct + "%";
      track.appendChild(fill);
      const btxt = document.createElement("span");
      btxt.textContent = pct + "% busy";
      const ntxt = document.createElement("span");
      ntxt.textContent = (it.noise_dbm !== undefined ? it.noise_dbm : "-") + " dBm";
      row.appendChild(ch);
      row.appendChild(track);
      row.appendChild(btxt);
      row.appendChild(ntxt);
      box.appendChild(row);
    });
  }

  function renderAlerts(alerts) {
    const box = document.getElementById("alerts-box");
    clearEl(box);
    if (!alerts || !alerts.length) {
      const e = document.createElement("span");
      e.className = "empty";
      e.textContent = "No alerts";
      box.appendChild(e);
      return;
    }
    alerts.slice().reverse().forEach(function (a) {
      const el = document.createElement("div");
      el.className = "alert-item" + (a.severity === "medium" || a.severity === "warn" ? " warn" : "");
      el.textContent = "[" + (a.kind || "alert") + "] " + (a.message || "");
      box.appendChild(el);
    });
  }

  function renderEventLog(log) {
    const box = document.getElementById("event-log");
    clearEl(box);
    if (!log || !log.length) {
      const e = document.createElement("span");
      e.className = "empty";
      e.textContent = "No events yet";
      box.appendChild(e);
      return;
    }
    log.slice().reverse().forEach(function (ev) {
      const div = document.createElement("div");
      div.className = "log-item";
      div.textContent = (ev.kind || "event") + ": " + (ev.summary || "");
      box.appendChild(div);
    });
  }

  function renderNetworks(nets) {
    const tbody = document.getElementById("net-tbody");
    clearEl(tbody);
    const list = Object.values(nets || {}).sort(function (a, b) {
      return (b.signal_dbm != null ? b.signal_dbm : -999) - (a.signal_dbm != null ? a.signal_dbm : -999);
    });
    list.forEach(function (n) {
      const tr = document.createElement("tr");
      const phy = [n.ht ? "HT" : "", n.vht ? "VHT" : "", n.wmm ? "WMM" : ""].filter(Boolean).join("/") || "-";
      [n.bssid, n.ssid || "(hidden)", n.channel, n.signal_dbm, n.security, n.pmf, phy, n.seen_count].forEach(function (val) {
        const td = document.createElement("td");
        td.textContent = val === null || val === undefined ? "-" : String(val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  function render(st) {
    document.getElementById("event-count").textContent = (st.events_total || 0) + " events";
    renderStatus(st);
    renderRssiChart(st.rssi_series);
    renderAlerts(st.alerts);
    renderSurvey(st.survey);
    renderEventLog(st.event_log);
    renderNetworks(st.networks);
  }

  function connect() {
    const badge = document.getElementById("conn-badge");
    const es = new EventSource("/events");
    es.onopen = function () {
      badge.className = "badge live";
      badge.textContent = "live";
    };
    es.addEventListener("state", function (ev) {
      render(JSON.parse(ev.data));
    });
    es.addEventListener("update", function (ev) {
      render(JSON.parse(ev.data));
    });
    es.onerror = function () {
      badge.className = "badge warn";
      badge.textContent = "reconnecting";
    };
  }

  fetch("/api/state").then(function (r) { return r.json(); }).then(render).catch(function () {});
  connect();
})();
</script>
</body>
</html>
"""


class DashboardState:
    def __init__(self):
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self.seq = 0
        self.events_total = 0
        self.parse_errors = 0
        self.source_done = False
        self.station = {}
        self.rssi_series = deque(maxlen=MAX_RSSI_SAMPLES)
        self.survey = {}
        self.networks = {}
        self.event_log = deque(maxlen=MAX_EVENTS)
        self.alerts = deque(maxlen=MAX_ALERTS)

    def ingest_line(self, raw_line):
        line = raw_line.strip()
        if not line:
            return
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            with self._cond:
                self.parse_errors += 1
            return
        if not isinstance(obj, dict):
            return

        now = round(time.time(), 3)
        etype = str(obj.get("type", ""))
        with self._cond:
            self.events_total += 1
            self.seq += 1

            if etype == "status":
                self.station.update({
                    "state": obj.get("state"),
                    "channel": obj.get("channel"),
                    "width": obj.get("width"),
                    "rssi_raw": obj.get("rssi_raw"),
                    "ra_rate": obj.get("ra_rate"),
                    "ra_sgi": obj.get("ra_sgi"),
                    "tx_packets": obj.get("tx_packets"),
                    "rx_packets": obj.get("rx_packets"),
                    "dropped": obj.get("dropped"),
                    "igi": obj.get("igi"),
                    "fa": obj.get("fa"),
                    "thermal": obj.get("thermal"),
                })
                rssi = obj.get("rssi_raw")
                if isinstance(rssi, (int, float)) and not isinstance(rssi, bool) and rssi >= 0:
                    self.rssi_series.append({"t": now, "value": rssi, "unit": "raw", "ch": obj.get("channel")})
                dropped = obj.get("dropped")
                if isinstance(dropped, int) and not isinstance(dropped, bool) and dropped >= 100:
                    self._add_alert("dropped", "warn", f"High dropped packet count: {dropped}")

            elif etype == "tunnel":
                self.station.update({
                    "iface": obj.get("iface"),
                    "ipv4": obj.get("ipv4"),
                    "remote": obj.get("remote"),
                })
                self.event_log.append({"t": now, "kind": "tunnel", "summary": f"iface={obj.get('iface')} ip={obj.get('ipv4')}"})

            elif etype == "beacon":
                bssid = str(obj.get("bssid", "")).lower()
                if bssid:
                    prev = self.networks.get(bssid)
                    seen = (prev["seen_count"] + 1) if prev else 1
                    if len(self.networks) >= MAX_NETWORKS and bssid not in self.networks:
                        oldest = next(iter(self.networks))
                        del self.networks[oldest]
                    self.networks[bssid] = {
                        "bssid": bssid,
                        "ssid": str(obj.get("ssid", "")),
                        "channel": obj.get("channel"),
                        "signal_dbm": obj.get("signal_dbm"),
                        "security": str(obj.get("security", "")),
                        "pmf": str(obj.get("pmf", "")),
                        "privacy": obj.get("privacy"),
                        "ht": bool(obj.get("ht")),
                        "vht": bool(obj.get("vht")),
                        "wmm": bool(obj.get("wmm")),
                        "seen_count": seen,
                        "last_seen": now,
                    }
                    sig = obj.get("signal_dbm")
                    if isinstance(sig, (int, float)) and not isinstance(sig, bool) and not self.station.get("state"):
                        self.rssi_series.append({"t": now, "value": sig, "unit": "dBm", "ch": obj.get("channel")})

            elif etype == "survey":
                ch = obj.get("channel")
                if isinstance(ch, int) and not isinstance(ch, bool):
                    ch_key = str(ch)
                    if len(self.survey) >= MAX_SURVEY and ch_key not in self.survey:
                        oldest = next(iter(self.survey))
                        del self.survey[oldest]
                    self.survey[ch_key] = {
                        "channel": ch,
                        "width": obj.get("width"),
                        "dwell_ms": obj.get("dwell_ms"),
                        "busy_pct": obj.get("busy_pct"),
                        "fa": obj.get("fa"),
                        "fa_rate_per_s": obj.get("fa_rate_per_s"),
                        "cca": obj.get("cca"),
                        "rssi_dbm": obj.get("rssi_dbm"),
                        "noise_dbm": obj.get("noise_dbm"),
                        "frames": obj.get("frames"),
                    }
                    sig = obj.get("rssi_dbm")
                    if isinstance(sig, (int, float)) and not isinstance(sig, bool):
                        self.rssi_series.append({"t": now, "value": sig, "unit": "dBm", "ch": ch})

            elif etype == "neighbor":
                bssid = obj.get("bssid", "")
                ch = obj.get("channel")
                incons = bool(obj.get("inconsistent"))
                self.event_log.append({
                    "t": now,
                    "kind": "11k-neighbor",
                    "summary": f"bssid={bssid} ch={ch} op={obj.get('op_class')} inconsistent={incons}",
                })
                if incons:
                    self._add_alert("11k-inconsistent", "warn", f"Inconsistent neighbor {bssid} ch={ch}")

            elif etype == "btm_request":
                cands = obj.get("candidates") or []
                self.event_log.append({
                    "t": now,
                    "kind": "11v-btm",
                    "summary": f"token={obj.get('dialog_token')} mode={obj.get('mode')} timer={obj.get('disassoc_timer')} cands={len(cands)}",
                })

            elif etype in ("csa_switch", "ap_csa"):
                self.event_log.append({
                    "t": now,
                    "kind": "csa",
                    "summary": f"event={obj.get('event', 'switch')} ch={obj.get('channel', obj.get('to'))} width={obj.get('width', '')}",
                })

            elif etype in ("dfs", "dfs_event", "radar"):
                msg = f"ch={obj.get('channel')} event={obj.get('event', etype)}"
                self.event_log.append({"t": now, "kind": "dfs", "summary": msg})
                self._add_alert("dfs", "high", msg)

            elif etype in ("deauth_burst", "ssid_bssid_churn", "shared_ssid_bssid_count", "bssid_channel_hop", "alert", "anomaly"):
                msg = obj.get("message") or self._format_anomaly(etype, obj)
                sev = str(obj.get("severity", "high" if etype == "deauth_burst" else "warn"))
                self._add_alert(etype, sev, msg)
                self.event_log.append({"t": now, "kind": etype, "summary": msg})

            elif etype in ("ap_ready", "ap_client", "p2p_peer", "monitor_summary", "scan_done"):
                self.event_log.append({
                    "t": now,
                    "kind": etype,
                    "summary": json.dumps({k: v for k, v in obj.items() if k != "type"}, separators=(",", ":")),
                })

            self._cond.notify_all()

    def _add_alert(self, kind, severity, message):
        self.alerts.append({"kind": kind, "severity": severity, "message": str(message)})

    @staticmethod
    def _format_anomaly(etype, obj):
        if etype == "deauth_burst":
            return f"{obj.get('source', '?')} -> {obj.get('target', '?')} count={obj.get('count', '?')}"
        if etype == "ssid_bssid_churn":
            return f"{obj.get('bssid', '?')} ssids={obj.get('ssid_count', '?')}"
        if etype == "bssid_channel_hop":
            return f"{obj.get('bssid', '?')} multi-channel"
        return json.dumps({k: v for k, v in obj.items() if k != "type"}, separators=(",", ":"))

    def mark_done(self):
        with self._cond:
            self.source_done = True
            self._cond.notify_all()

    def snapshot(self):
        with self._lock:
            return {
                "seq": self.seq,
                "events_total": self.events_total,
                "parse_errors": self.parse_errors,
                "source_done": self.source_done,
                "station": dict(self.station),
                "rssi_series": list(self.rssi_series),
                "survey": dict(self.survey),
                "networks": dict(self.networks),
                "event_log": list(self.event_log),
                "alerts": list(self.alerts),
            }

    def wait_after(self, last_seq, timeout=1.0):
        with self._cond:
            if self.seq <= last_seq:
                self._cond.wait(timeout=timeout)
            return self.seq


def make_handler(state, stop_event):
    sse_lock = threading.Lock()
    sse_clients = [0]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002
            return

        def _host_allowed(self):
            hosts = self.headers.get_all("Host")
            if not hosts or len(hosts) != 1:
                return False
            bound_port = self.server.server_address[1]
            host_val = hosts[0].strip()
            return host_val in ("127.0.0.1", f"127.0.0.1:{bound_port}")

        def _send_headers(self, code, content_type, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "connect-src 'self'; img-src 'self' data:",
            )
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)

        def do_GET(self):
            if not self._host_allowed():
                body = b'{"error":"forbidden host"}\n'
                self._send_headers(403, "application/json; charset=utf-8", {
                    "Content-Length": str(len(body)),
                    "Cache-Control": "no-store",
                })
                self.end_headers()
                self.wfile.write(body)
                return

            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                body = INDEX_HTML.encode("utf-8")
                self._send_headers(200, "text/html; charset=utf-8", {
                    "Content-Length": str(len(body)),
                    "Cache-Control": "no-store",
                })
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/state":
                body = json.dumps(state.snapshot()).encode("utf-8")
                self._send_headers(200, "application/json; charset=utf-8", {
                    "Content-Length": str(len(body)),
                    "Cache-Control": "no-store",
                })
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/events":
                with sse_lock:
                    if sse_clients[0] >= MAX_SSE_CLIENTS:
                        body = b'{"error":"too many sse clients"}\n'
                        self._send_headers(503, "application/json; charset=utf-8", {
                            "Content-Length": str(len(body)),
                            "Cache-Control": "no-store",
                        })
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    sse_clients[0] += 1
                try:
                    self._send_headers(200, "text/event-stream; charset=utf-8", {
                        "Cache-Control": "no-cache",
                        "Connection": "keep-alive",
                    })
                    self.end_headers()
                    snap = state.snapshot()
                    last_seq = snap["seq"]
                    self.wfile.write(f"id: {last_seq}\nevent: state\ndata: {json.dumps(snap)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    last_ping = time.monotonic()
                    while not stop_event.is_set():
                        cur = state.wait_after(last_seq, timeout=0.5)
                        if cur > last_seq:
                            snap = state.snapshot()
                            last_seq = snap["seq"]
                            self.wfile.write(
                                f"id: {last_seq}\nevent: update\ndata: {json.dumps(snap)}\n\n".encode("utf-8")
                            )
                            self.wfile.flush()
                            last_ping = time.monotonic()
                        elif time.monotonic() - last_ping >= 15.0:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            last_ping = time.monotonic()
                        else:
                            # Detect idle peer disconnect so freed SSE slots return promptly.
                            readable, _, _ = select.select([self.connection], [], [], 0)
                            if readable:
                                try:
                                    if not self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT):
                                        return
                                except BlockingIOError:
                                    pass
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                finally:
                    with sse_lock:
                        sse_clients[0] -= 1
                return

            body = b'{"error":"not found"}\n'
            self._send_headers(404, "application/json; charset=utf-8", {
                "Content-Length": str(len(body)),
            })
            self.end_headers()
            self.wfile.write(body)

    return Handler


def validate_loopback_host(host):
    """Strictly allow only 127.0.0.1 loopback binding."""
    h = host.strip()
    if h == "127.0.0.1":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        raise ValueError(f"refusing non-127.0.0.1 bind host: {host!r}")
    if addr != ipaddress.ip_address("127.0.0.1"):
        raise ValueError(f"refusing non-loopback bind host: {host!r} (only 127.0.0.1 is allowed)")
    return "127.0.0.1"


def open_regular_input_text(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink input path: {path}")
        raise ValueError(f"cannot open input {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular input path: {path}")
        cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        return os.fdopen(fd, "r", encoding="utf-8", errors="replace")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def build_parser():
    p = argparse.ArgumentParser(
        description="Local 127.0.0.1 live web dashboard (HTTP + SSE) for t2u --json NDJSON."
    )
    p.add_argument("--host", default="127.0.0.1", help="bind address (only 127.0.0.1 permitted)")
    p.add_argument("--port", type=int, default=0, help="TCP port (0 = random ephemeral port)")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--input", metavar="FILE", help="replay NDJSON file")
    src.add_argument("--cmd", metavar="CMD", help="spawn live command (shlex.split, no shell=True)")
    p.add_argument("--replay-delay", type=float, default=0.0, help="seconds between replayed lines")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        host = validate_loopback_host(args.host)
        if not (0 <= args.port <= 65535):
            raise ValueError(f"port out of range: {args.port}")
        if args.replay_delay < 0:
            raise ValueError("--replay-delay must be >= 0")
        cmd_argv = None
        if args.cmd is not None:
            cmd_argv = shlex.split(args.cmd)
            if not cmd_argv:
                raise ValueError("--cmd must not be empty")
        replay_fh = open_regular_input_text(args.input) if args.input else None
    except ValueError as exc:
        print(f"t2u-dashboard: error: {exc}", file=sys.stderr)
        return 2

    state = DashboardState()
    stop_event = threading.Event()
    proc_holder = [None]

    class ReuseThreadingServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    try:
        server = ReuseThreadingServer((host, args.port), make_handler(state, stop_event))
    except OSError as exc:
        if replay_fh is not None:
            replay_fh.close()
        print(f"t2u-dashboard: error: bind failed: {exc}", file=sys.stderr)
        return 2

    bound_port = server.server_address[1]
    print(f"http://127.0.0.1:{bound_port}/", flush=True)

    def _ingest_stream():
        try:
            if replay_fh is not None:
                with replay_fh:
                    for line in replay_fh:
                        if stop_event.is_set():
                            break
                        state.ingest_line(line)
                        if args.replay_delay:
                            stop_event.wait(args.replay_delay)
            elif cmd_argv is not None:
                proc = subprocess.Popen(
                    cmd_argv,
                    shell=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                proc_holder[0] = proc
                assert proc.stdout is not None
                for line in proc.stdout:
                    if stop_event.is_set():
                        break
                    state.ingest_line(line)
                proc.wait(timeout=2.0)
            else:
                for line in sys.stdin:
                    if stop_event.is_set():
                        break
                    state.ingest_line(line)
        except Exception as exc:
            print(f"t2u-dashboard: ingest error: {exc}", file=sys.stderr)
        finally:
            state.mark_done()

    def _shutdown(signum, frame):
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    reader = threading.Thread(target=_ingest_stream, daemon=True)
    reader.start()

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        stop_event.set()
        server.server_close()
        proc = proc_holder[0]
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        reader.join(timeout=1.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
