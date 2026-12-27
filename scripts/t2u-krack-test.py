#!/usr/bin/env python3
"""Offline KRACK-style key-reinstallation conformance harness for 4-way handshakes.

Stdlib-only. Parses EAPOL-Key handshake messages from a classic PCAP (DLT 127
Radiotap or DLT 105 raw 802.11) using the sibling t2u-eapol-tool.py module,
then replays messages through two explicit 802.11i peer state models:

  compliant   refuses to reinstall an already-installed key, rejects replayed
              EAPOL replay counters and never resets RX packet numbers.
  vulnerable  the 2017 KRACK behaviour (wpa_supplicant 2.6 class): accepts a
              retransmitted M3 after completion, reopens the handshake on a
              replayed M1 with a different ANonce (and then accepts M3 for that
              replay counter without an ANonce cross-check) or on a replayed
              M2, accepts a retransmitted M4, and reinstalls a GTK on a
              replayed group message 1.  It exists only to prove each scenario
              really exercises the weakness; it is a simulator, not a scanner.

Scenarios (per (AP, STA, replay counter) session):
  m3_retransmission_after_install  M3 accepted once, then M3 replayed
  m1_replay_different_anonce       M1, M3 install, then M1 with a new ANonce,
                                   then the captured M3 again
  m2_replay                        authenticator: M2, M4 complete, then M2 again
  m4_retransmission                authenticator: M2, M4 complete, then M4 again
  group_gtk_reinstall              group-key message 1 (captured or synthetic)
                                   installed, then replayed with the same
                                   replay counter
A compliant model passes when it installs each key exactly once, refuses every
replay, keeps the RX replay counter/PN state intact and does not accept M3
twice.

Active mode (`--active --inject-cmd CMD --pcap PCAP`):
  Writes the selected replay MPDU (default: captured M3; `--scenario m1`:
  captured M1 with its ANonce replaced) to a private temp file, runs CMD
  (split with shlex, no shell) with {file}, {channel} and {iface} substituted,
  waits `--post-delay` seconds, re-parses the monitor PCAP and reports any new
  EAPOL-Key messages seen after the replay. Example for real hardware (t2u
  inject takes the firmware file path; {iface} is kept as a compatible alias):
    t2u-krack-test.py --active --pcap mon.pcap --channel 6 --inject-cmd
        "./build/t2u inject ./references/rtw88/firmware/rtw8821a_fw.bin {channel} {file}"

`--emit-replay DIR` writes raw 802.11 MPDUs (no radiotap, directly usable by
`t2u inject`): m3-replay.bin, m1-replay.bin (ANonce changed) and manifest.json,
all mode 0600. Offline exit codes: 0 all compliant checks pass, 1 a compliant
check failed, 2 input/usage error or no usable handshake.
"""

import argparse
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys
import tempfile
import time


def load_eapol_tool():
    path = Path(__file__).resolve().parent / "t2u-eapol-tool.py"
    spec = importlib.util.spec_from_file_location("t2u_eapol_tool", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


eapol = load_eapol_tool()
KrackError = eapol.EapolError


# -- key-reinstallation models ------------------------------------------------

class SupplicantModel:
    """Station-side 4-way handshake state (pairwise PTK + group GTK)."""

    def __init__(self, vulnerable=False):
        self.vulnerable = vulnerable
        self.state = "INIT"             # INIT -> GOT_M1 -> COMPLETED
        self.rx_replay = -1             # highest accepted pairwise replay counter
        self.anonce = None
        self.snonce = None
        self.ptk_installed = False
        self.ptk_install_count = 0
        self.installed_ptk_replay = None
        self.reinstalls = 0
        self.pn_resets = 0
        self.rx_pn = 0
        self.accepted_m3_twice = False
        self.m1_replay_accepted = False
        self.gtk_replay = -1
        self.gtk_installed = False
        self.gtk_install_count = 0
        self.gtk_reinstall = False
        self.gtk_rx_pn_resets = 0
        self.events = []
        self.last_accepted = False

    def _derive_snonce(self, anonce, replay):
        return hashlib.sha256(b"krack-lab-snonce" + anonce + replay.to_bytes(8, "big")).digest()

    def on_m1(self, replay, anonce):
        if self.vulnerable:
            accept = replay >= self.rx_replay and (self.rx_replay >= 0 or replay >= 0)
        else:
            accept = replay > self.rx_replay
        if not accept:
            self.events.append(f"M1 replay={replay} rejected (replay counter not newer "
                               f"than {self.rx_replay})")
            self.last_accepted = False
            return False
        reopened = self.state == "COMPLETED"
        if reopened and replay == self.rx_replay:
            self.m1_replay_accepted = True
        self.rx_replay = replay
        self.anonce = bytes(anonce)
        self.snonce = self._derive_snonce(self.anonce, replay)
        self.state = "GOT_M1"
        self.events.append(f"M1 replay={replay} accepted" +
                           (" [VULN: completed handshake reopened, new ANonce accepted]" if reopened else ""))
        self.last_accepted = True
        return True

    def on_m3(self, replay, anonce, install=True):
        anonce = bytes(anonce)
        if self.vulnerable:
            if self.state == "COMPLETED" and replay == self.rx_replay and anonce == self.anonce:
                accept = True        # retransmitted M3 after completion
            elif self.state == "GOT_M1" and replay == self.rx_replay:
                # M1-replay variant: after a replayed M1 reopened the handshake, the
                # M3 for the same replay counter is accepted without an ANonce
                # cross-check (models stacks that do not compare it to the M1 nonce).
                accept = True
            else:
                accept = False
        else:
            accept = (self.state == "GOT_M1" and replay == self.rx_replay
                      and anonce == self.anonce
                      and not (self.ptk_installed and self.installed_ptk_replay == replay))
        if not accept:
            if self.state == "COMPLETED" and self.ptk_installed and replay == self.installed_ptk_replay:
                reason = "PTK already installed for this replay counter"
            elif replay != self.rx_replay:
                reason = f"replay counter {replay} does not match accepted M1 counter {self.rx_replay}"
            elif anonce != self.anonce:
                reason = "ANonce does not match the accepted M1"
            else:
                reason = "no M1 accepted for this replay counter"
            self.events.append(f"M3 replay={replay} rejected ({reason})")
            self.last_accepted = False
            return False
        was_installed = self.ptk_installed
        if was_installed and self.installed_ptk_replay == replay:
            self.accepted_m3_twice = True
        if was_installed:
            self.reinstalls += 1
            self.pn_resets += 1
        self.ptk_installed = True
        self.ptk_install_count += 1
        self.installed_ptk_replay = replay
        self.rx_pn = 0
        self.state = "COMPLETED"
        self.events.append(
            f"M3 replay={replay} accepted: PTK installed (count={self.ptk_install_count})" +
            (" [REINSTALL: RX PN reset]" if was_installed else ""))
        self.last_accepted = True
        return True

    def on_group_m1(self, replay):
        if self.vulnerable:
            accept = replay >= self.gtk_replay
        else:
            accept = replay > self.gtk_replay
        if not accept:
            self.events.append(f"Group message 1 replay={replay} rejected (GTK replay counter "
                               f"not newer than {self.gtk_replay})")
            self.last_accepted = False
            return False
        reinstall = self.gtk_installed and replay == self.gtk_replay
        if reinstall:
            self.gtk_reinstall = True
            self.gtk_rx_pn_resets += 1
        self.gtk_installed = True
        self.gtk_install_count += 1
        self.gtk_replay = replay
        self.events.append(
            f"Group message 1 replay={replay} accepted: GTK installed "
            f"(count={self.gtk_install_count})" +
            (" [REINSTALL: GTK RX PN reset]" if reinstall else ""))
        self.last_accepted = True
        return True

    def summary(self):
        return {
            "events": self.events,
            "state": self.state,
            "rx_replay_counter": self.rx_replay,
            "ptk_installed": self.ptk_installed,
            "ptk_install_count": self.ptk_install_count,
            "reinstalls": self.reinstalls,
            "pn_resets": self.pn_resets,
            "rx_pn": self.rx_pn,
            "accepted_m3_twice": self.accepted_m3_twice,
            "m1_replay_accepted": self.m1_replay_accepted,
            "gtk_installed": self.gtk_installed,
            "gtk_install_count": self.gtk_install_count,
            "gtk_reinstall": self.gtk_reinstall,
            "gtk_rx_pn_resets": self.gtk_rx_pn_resets,
        }


class AuthenticatorModel:
    """AP-side 4-way handshake state (receives M2 and M4)."""

    def __init__(self, vulnerable=False):
        self.vulnerable = vulnerable
        self.state = "IDLE"             # IDLE -> WAIT_M4 -> DONE
        self.replay = None
        self.snonce = None
        self.ptk_installed = False
        self.ptk_install_count = 0
        self.reinstalls = 0
        self.pn_resets = 0
        self.accepted_m2_replay = False
        self.accepted_m4_replay = False
        self.m3_retransmits = 0
        self.events = []
        self.last_accepted = False

    def on_m2(self, replay, snonce):
        snonce = bytes(snonce)
        if self.state == "IDLE":
            self.replay = replay
            self.snonce = snonce
            self.state = "WAIT_M4"
            self.events.append(f"M2 replay={replay} accepted: handshake starts, M3 sent")
            self.last_accepted = True
            return True
        if self.state == "WAIT_M4" and replay == self.replay and snonce == self.snonce:
            self.events.append(f"M2 replay={replay} duplicate ignored (waiting for M4)")
            self.last_accepted = False
            return False
        if self.state == "DONE" and replay == self.replay and self.ptk_installed:
            if self.vulnerable:
                self.accepted_m2_replay = True
                self.m3_retransmits += 1
                self.state = "WAIT_M4"
                self.events.append(f"M2 replay={replay} accepted [VULN: completed handshake "
                                   "reopened, M3 retransmitted]")
                self.last_accepted = True
                return True
            self.events.append(f"M2 replay={replay} rejected (handshake already completed for "
                               f"replay counter {self.replay})")
            self.last_accepted = False
            return False
        self.events.append(f"M2 replay={replay} rejected (unexpected replay counter or state)")
        self.last_accepted = False
        return False

    def on_m4(self, replay, snonce):
        snonce = bytes(snonce)
        if self.state == "WAIT_M4" and replay == self.replay and snonce == self.snonce:
            was = self.ptk_installed
            if was:
                self.reinstalls += 1
                self.pn_resets += 1
            self.ptk_installed = True
            self.ptk_install_count += 1
            self.state = "DONE"
            self.events.append(f"M4 replay={replay} accepted: PTK installed "
                               f"(count={self.ptk_install_count})")
            self.last_accepted = True
            return True
        if self.state == "DONE" and replay == self.replay and self.ptk_installed:
            if self.vulnerable:
                self.accepted_m4_replay = True
                self.reinstalls += 1
                self.pn_resets += 1
                self.ptk_install_count += 1
                self.events.append(f"M4 replay={replay} accepted [VULN: PTK reinstalled, "
                                   "RX PN reset]")
                self.last_accepted = True
                return True
            self.events.append(f"M4 replay={replay} rejected (handshake already completed, "
                               "replay counter not newer)")
            self.last_accepted = False
            return False
        if self.state == "DONE" and replay < self.replay:
            self.events.append(f"M4 replay={replay} rejected (stale replay counter)")
        else:
            self.events.append(f"M4 replay={replay} rejected (no matching handshake / bad SNonce)")
        self.last_accepted = False
        return False

    def summary(self):
        return {
            "events": self.events,
            "state": self.state,
            "replay_counter": self.replay,
            "ptk_installed": self.ptk_installed,
            "ptk_install_count": self.ptk_install_count,
            "reinstalls": self.reinstalls,
            "pn_resets": self.pn_resets,
            "accepted_m2_replay": self.accepted_m2_replay,
            "accepted_m4_replay": self.accepted_m4_replay,
            "m3_retransmits": self.m3_retransmits,
        }


# -- replay frame helpers ------------------------------------------------------

def mpdu_eapol_offset(raw):
    """Offset of the EAPOL version byte inside a raw 802.11 Data MPDU, or None."""
    if len(raw) < 24:
        return None
    ftype = (raw[0] >> 2) & 3
    subtype = (raw[0] >> 4) & 0xF
    if ftype != 2:
        return None
    ds = raw[1] & 0x3
    hdr_len = 24 + (6 if ds == 3 else 0)
    if subtype & 0x8:
        hdr_len += 2
        if raw[1] & 0x80:
            hdr_len += 4
    off = hdr_len + 8
    if len(raw) < off + 4 or raw[hdr_len:hdr_len + 8] != eapol.EAPOL_LLC:
        return None
    return off


def replay_m1_mpdu(m1):
    """Captured M1 raw MPDU with its ANonce replaced (same replay counter)."""
    raw = bytearray(m1["raw_frame"])
    off = mpdu_eapol_offset(raw)
    if off is None or off + 99 > len(raw):
        return None
    nonce_off = off + 17
    old = bytes(raw[nonce_off:nonce_off + 32])
    new = bytes(b ^ 0xFF for b in old)
    if not any(new):
        new = bytes([1]) + b"\x00" * 31
    raw[nonce_off:nonce_off + 32] = new
    return bytes(raw)


def build_eapol_key(key_info, replay, nonce, key_data, kdv=2):
    """Build an EAPOL-Key frame (EAPOL version 2, RSN descriptor)."""
    key_info = (key_info & ~eapol.K_VERSION_MASK) | kdv
    body = (bytes([eapol.DESC_RSN]) + struct.pack(">HHQ", key_info, 16, replay) + nonce
            + b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + b"\x00" * 16
            + struct.pack(">H", len(key_data)) + key_data)
    return b"\x02\x03" + struct.pack(">H", len(body)) + body


def data_mpdu(ap_bytes, sta_bytes, direction, payload):
    """Wrap an EAPOL payload in an 802.11 Data frame (direction 'ap' or 'sta')."""
    if direction == "ap":     # FromDS: AP -> STA
        hdr = b"\x08\x02\x00\x00" + sta_bytes + ap_bytes + ap_bytes + b"\x00\x00"
    else:                     # ToDS: STA -> AP
        hdr = b"\x08\x01\x00\x00" + ap_bytes + sta_bytes + ap_bytes + b"\x00\x00"
    return hdr + eapol.EAPOL_LLC + payload


def synth_group_m1(ap_bytes, sta_bytes, replay):
    """Synthesize an AP->STA group-key message 1 (Key Type=0, Ack+MIC+Secure)."""
    key_info = eapol.K_ACK | eapol.K_MIC | eapol.K_SECURE | eapol.K_ENC_KEY_DATA
    eap = build_eapol_key(key_info, replay, b"\x00" * 32, b"\x33" * 24)
    return data_mpdu(ap_bytes, sta_bytes, "ap", eap)


# -- scenarios ------------------------------------------------------------------

def _m(msg):
    return {
        "msg": msg["msg"], "replay": msg["replay_counter"],
        "nonce": bytes.fromhex(msg["nonce"]), "mic": bytes.fromhex(msg["mic"]),
        "raw_frame": bytes.fromhex(msg.get("raw_frame", "")),
    }


def scenario_m3_retransmission(m1, m3, replay):
    def run(vulnerable):
        sm = SupplicantModel(vulnerable=vulnerable)
        sm.on_m1(replay, m1["nonce"])
        sm.on_m3(replay, m3["nonce"])
        replay_accepted = sm.on_m3(replay, m3["nonce"])
        return sm, replay_accepted

    c, c_replayed = run(False)
    v, v_replayed = run(True)
    cs = c.summary()
    vs = v.summary()
    passed = (not c_replayed and cs["ptk_install_count"] == 1 and cs["reinstalls"] == 0
              and cs["pn_resets"] == 0 and not cs["accepted_m3_twice"]
              and cs["state"] == "COMPLETED")
    return {
        "scenario": "m3_retransmission_after_install",
        "description": "M1, M3 (install), then the captured M3 replayed with the same replay counter",
        "target": "supplicant", "sequence": ["M1", "M3", "M3 (replay)"],
        "compliant": {**cs, "replay_accepted": c_replayed, "pass": passed},
        "vulnerable_model": {**vs, "replay_accepted": v_replayed,
                             "reinstalled": vs["reinstalls"] > 0},
        "replay_frame": m3["raw_frame"].hex() if m3["raw_frame"] else None,
        "replay_kind": "m3",
    }


def scenario_m1_replay(m1, m3, replay):
    alter = replay_m1_mpdu(m1)
    if alter is not None:
        off = mpdu_eapol_offset(bytearray(alter))
        new_anonce = alter[off + 17:off + 49]
    else:
        new_anonce = bytes(b ^ 0xFF for b in m1["nonce"])

    def run(vulnerable):
        sm = SupplicantModel(vulnerable=vulnerable)
        sm.on_m1(replay, m1["nonce"])
        sm.on_m3(replay, m3["nonce"])
        m1_accepted = sm.on_m1(replay, new_anonce)
        m3_accepted = sm.on_m3(replay, m3["nonce"])
        return sm, m1_accepted, m3_accepted

    c, c_m1, c_m3 = run(False)
    v, v_m1, v_m3 = run(True)
    cs, vs = c.summary(), v.summary()
    passed = (not c_m1 and not c_m3 and not cs["m1_replay_accepted"]
              and cs["ptk_install_count"] == 1 and cs["reinstalls"] == 0
              and cs["pn_resets"] == 0 and cs["rx_replay_counter"] == replay)
    return {
        "scenario": "m1_replay_different_anonce",
        "description": "M1, M3 (install), then M1 replayed with a different ANonce and the captured M3",
        "target": "supplicant",
        "sequence": ["M1", "M3", "M1' (replay, new ANonce)", "M3 (replay)"],
        "new_anonce": new_anonce.hex(),
        "compliant": {**cs, "m1_replay_accepted": c_m1, "m3_after_replay_accepted": c_m3,
                      "pass": passed},
        "vulnerable_model": {**vs, "m1_replay_accepted": v_m1, "m3_after_replay_accepted": v_m3,
                             "reinstalled": vs["reinstalls"] > 0},
        "replay_frame": alter.hex() if alter is not None else None,
        "replay_kind": "m1",
    }


def scenario_m2_replay(m2, m4, replay):
    def run(vulnerable):
        am = AuthenticatorModel(vulnerable=vulnerable)
        am.on_m2(replay, m2["nonce"])
        am.on_m4(replay, m2["nonce"])
        accepted = am.on_m2(replay, m2["nonce"])
        return am, accepted

    c, c_acc = run(False)
    v, v_acc = run(True)
    cs, vs = c.summary(), v.summary()
    passed = (not c_acc and not cs["accepted_m2_replay"] and cs["m3_retransmits"] == 0
              and cs["ptk_install_count"] == 1 and cs["reinstalls"] == 0 and cs["state"] == "DONE")
    return {
        "scenario": "m2_replay",
        "description": "authenticator: M2, M4 (complete, PTK installed), then the captured M2 replayed",
        "target": "authenticator", "sequence": ["M2", "M4", "M2 (replay)"],
        "compliant": {**cs, "replay_accepted": c_acc, "pass": passed},
        "vulnerable_model": {**vs, "replay_accepted": v_acc,
                             "reinstalled": vs["accepted_m2_replay"]},
    }


def scenario_m4_retransmission(m2, m4, replay):
    def run(vulnerable):
        am = AuthenticatorModel(vulnerable=vulnerable)
        am.on_m2(replay, m2["nonce"])
        am.on_m4(replay, m2["nonce"])
        accepted = am.on_m4(replay, m2["nonce"])
        return am, accepted

    c, c_acc = run(False)
    v, v_acc = run(True)
    cs, vs = c.summary(), v.summary()
    passed = (not c_acc and not cs["accepted_m4_replay"] and cs["ptk_install_count"] == 1
              and cs["reinstalls"] == 0 and cs["pn_resets"] == 0)
    return {
        "scenario": "m4_retransmission",
        "description": "authenticator: M2, M4 (complete, PTK installed), then the captured M4 replayed",
        "target": "authenticator", "sequence": ["M2", "M4", "M4 (replay)"],
        "compliant": {**cs, "replay_accepted": c_acc, "pass": passed},
        "vulnerable_model": {**vs, "replay_accepted": v_acc,
                             "reinstalled": vs["reinstalls"] > 0},
    }


def scenario_gtk_reinstall(group_frame, replay, synthetic=False):
    def run(vulnerable):
        sm = SupplicantModel(vulnerable=vulnerable)
        sm.on_group_m1(replay)
        accepted = sm.on_group_m1(replay)
        return sm, accepted

    c, c_acc = run(False)
    v, v_acc = run(True)
    cs, vs = c.summary(), v.summary()
    passed = (not c_acc and cs["gtk_install_count"] == 1 and not cs["gtk_reinstall"]
              and cs["gtk_rx_pn_resets"] == 0)
    return {
        "scenario": "group_gtk_reinstall",
        "description": ("group-key message 1 (synthetic)" if synthetic else
                        "captured group-key message 1") +
                       " installed, then replayed with the same replay counter",
        "target": "supplicant", "sequence": ["Group M1", "Group M1 (replay)"],
        "synthetic_group_frame": synthetic,
        "compliant": {**cs, "replay_accepted": c_acc, "pass": passed},
        "vulnerable_model": {**vs, "replay_accepted": v_acc,
                             "reinstalled": vs["gtk_reinstall"]},
        "replay_frame": group_frame.hex() if group_frame else None,
        "replay_kind": "gtk",
    }


def baseline_checks(msgs, replay, group_ok=None):
    """Feed the captured messages in order and confirm one install, no replay."""
    out = {}
    if msgs["M1"] and msgs["M3"]:
        sm = SupplicantModel(vulnerable=False)
        sm.on_m1(replay, msgs["M1"]["nonce"])
        sm.on_m3(replay, msgs["M3"]["nonce"])
        out["supplicant"] = {"pass": sm.ptk_install_count == 1 and sm.reinstalls == 0
                             and sm.state == "COMPLETED" and sm.pn_resets == 0,
                             "ptk_install_count": sm.ptk_install_count, "state": sm.state}
    if msgs["M2"] and msgs["M4"]:
        am = AuthenticatorModel(vulnerable=False)
        am.on_m2(replay, msgs["M2"]["nonce"])
        am.on_m4(replay, msgs["M2"]["nonce"])
        out["authenticator"] = {"pass": am.ptk_install_count == 1 and am.reinstalls == 0
                                and am.state == "DONE",
                                "ptk_install_count": am.ptk_install_count, "state": am.state}
    return out


def analyze_sessions(az, only=None):
    """Run the scenarios for every EAPOL-Key session in the analyzed capture."""
    results = []
    for key in az.session_order:
        rep = az.session_report(key, with_raw=True)
        by = {m: [x for x in rep["messages"] if x["msg"] == m] for m in ("M1", "M2", "M3", "M4")}
        R = rep["replay_counter"]
        sess_out = {
            "ap": rep["ap"], "sta": rep["sta"], "replay_counter": R,
            "essid": rep["essid"], "messages_seen": rep["messages_seen"],
            "baseline": {}, "scenarios": [], "complete_4way": rep["complete_4way"],
        }
        if not (by["M1"] and by["M3"]):
            sess_out["status"] = "insufficient_messages"
            sess_out["note"] = "need at least M1 and M3 for a pairwise reinstall scenario"
            results.append(sess_out)
            continue
        sess_out["status"] = "tested"
        msgs = {k: (_m(v[0]) if v else None) for k, v in by.items()}
        sess_out["baseline"] = baseline_checks(msgs, R)
        scenarios = {}
        scenarios["m3"] = scenario_m3_retransmission(msgs["M1"], msgs["M3"], R)
        scenarios["m1"] = scenario_m1_replay(msgs["M1"], msgs["M3"], R)
        if msgs["M2"] and msgs["M4"]:
            scenarios["m2"] = scenario_m2_replay(msgs["M2"], msgs["M4"], R)
            scenarios["m4"] = scenario_m4_retransmission(msgs["M2"], msgs["M4"], R)
        group = None
        grp_replay = R + 1
        for g in az.group_frames:
            if g.ap == rep["ap"] and g.sta == rep["sta"] and g.replay > R:
                group = bytes(g.raw_frame)
                grp_replay = g.replay
                break
        synthetic = group is None
        if group is None:
            group = synth_group_m1(bytes.fromhex(rep["ap"].replace(":", "")),
                                   bytes.fromhex(rep["sta"].replace(":", "")), grp_replay)
        scenarios["gtk"] = scenario_gtk_reinstall(group, grp_replay, synthetic=synthetic)
        order = ["m3", "m1", "m2", "m4", "gtk"]
        sel = order if only in (None, "all") else ([only] if only in scenarios else [])
        sess_out["scenarios"] = [scenarios[k] for k in order if k in scenarios and k in sel]
        sess_out["insufficient_scenarios"] = [k for k in ("m2", "m4") if k not in scenarios]
        results.append(sess_out)
    return results


def overall_pass(results):
    tested = [s for s in results if s["status"] == "tested"]
    if not tested:
        return False
    for s in tested:
        for b in s["baseline"].values():
            if not b["pass"]:
                return False
        for sc in s["scenarios"]:
            if not sc["compliant"]["pass"]:
                return False
    return True


# -- replay file output ----------------------------------------------------------

def open_regular_output(path, mode=0o600, binary=True):
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise KrackError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise KrackError(f"refusing non-regular output path: {path}")
        raise KrackError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KrackError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "wb" if binary else "w")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def emit_replay_files(directory, sessions):
    """Write m3-replay.bin, m1-replay.bin and manifest.json for the first tested session."""
    chosen = next((s for s in sessions if s["status"] == "tested"), None)
    if chosen is None:
        raise KrackError("no usable handshake session for replay emission")
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        st = os.lstat(directory)
    except OSError as exc:
        raise KrackError(f"cannot create replay directory {directory}: {exc.strerror or exc}")
    if not stat.S_ISDIR(st.st_mode):
        raise KrackError(f"replay path is not a directory: {directory}")
    written = {}
    for sc in chosen["scenarios"]:
        kind = sc.get("replay_kind")
        frame_hex = sc.get("replay_frame")
        if kind == "m3" and frame_hex:
            name = "m3-replay.bin"
        elif kind == "m1" and frame_hex:
            name = "m1-replay.bin"
        else:
            continue
        data = bytes.fromhex(frame_hex)
        with open_regular_output(os.path.join(directory, name), 0o600) as fh:
            fh.write(data)
        written[name] = {"bytes": len(data), "scenario": sc["scenario"]}
    manifest = {
        "ap": chosen["ap"], "sta": chosen["sta"], "replay_counter": chosen["replay_counter"],
        "essid": chosen["essid"], "note": "Raw 802.11 MPDUs (no radiotap) for t2u inject",
        "files": written,
    }
    with open_regular_output(os.path.join(directory, "manifest.json"), 0o600, binary=False) as fh:
        fh.write(json.dumps(manifest, indent=2) + "\n")
    return manifest, chosen


# -- active replay ----------------------------------------------------------------

def pick_channel(args, sess, messages):
    if args.channel is not None:
        if not 1 <= args.channel <= 196:
            raise KrackError("--channel out of range")
        return args.channel
    for key in ("M3", "M1", "M2", "M4"):
        vals = [m for m in messages if m["msg"] == key and m.get("channel")]
        if vals:
            return vals[0]["channel"]
    return 1


def substitute_command(template, file_path, channel, iface):
    if iface is not None and iface.startswith("-"):
        raise KrackError("--iface must not start with '-'")
    try:
        parts = shlex.split(template)
    except ValueError as exc:
        raise KrackError(f"cannot parse --inject-cmd: {exc}")
    if not parts:
        raise KrackError("--inject-cmd is empty")
    if not any("{file}" in p for p in parts):
        raise KrackError("--inject-cmd must contain the {file} placeholder")
    allowed = {"file": str(file_path), "channel": str(channel), "iface": iface or ""}
    placeholder_re = re.compile(r"\{([^{}]*)\}")
    out = []
    for p in parts:
        for m in placeholder_re.finditer(p):
            if m.group(1) not in allowed:
                raise KrackError(f"unsupported placeholder in --inject-cmd: {{{m.group(1)}}}")
        stripped = placeholder_re.sub("", p)
        if "{" in stripped or "}" in stripped:
            raise KrackError("unsupported placeholder in --inject-cmd: unmatched brace")
        if "{iface}" in p and iface is None:
            raise KrackError("--inject-cmd uses {iface}; pass --iface")
        out.append(placeholder_re.sub(lambda m: allowed[m.group(1)], p))
    return out


def _parse_pcap_file(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise KrackError(f"refusing symlink pcap path: {path}")
        raise KrackError(f"cannot read pcap {path}: {exc.strerror or exc}")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise KrackError(f"refusing non-regular pcap path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            az, _stats = eapol.analyze_stream(fh, None, path)
        return az
    except KrackError:
        raise
    except OSError as exc:
        raise KrackError(f"cannot read pcap {path}: {exc.strerror or exc}")
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def run_active(args):
    if not args.inject_cmd:
        raise KrackError("--active requires --inject-cmd")
    pcap_path = args.pcap_file or args.pcap
    if not pcap_path:
        raise KrackError("--active requires --pcap or a positional PCAP")
    if not args.timeout > 0:
        raise KrackError("--timeout must be > 0")
    if args.post_delay < 0:
        raise KrackError("--post-delay must be >= 0")
    az_before = _parse_pcap_file(pcap_path)
    sessions = analyze_sessions(az_before)
    chosen = next((s for s in sessions if s["status"] == "tested"), None)
    if chosen is None:
        raise KrackError("no usable handshake session (need M1 and M3) in the PCAP")
    keys = [k for k in az_before.session_order
            if (az_before.sessions[k]["ap"], az_before.sessions[k]["sta"],
                az_before.sessions[k]["replay"]) == (chosen["ap"], chosen["sta"],
                                                     chosen["replay_counter"])]
    rep = az_before.session_report(keys[0], with_raw=True)
    if args.scenario not in ("all", "m1", "m3"):
        raise KrackError("--active supports --scenario m3 (default) or m1")
    kind = "m1" if args.scenario == "m1" else "m3"
    sc = next((s for s in chosen["scenarios"] if s.get("replay_kind") == kind), None)
    if sc is None or not sc.get("replay_frame"):
        raise KrackError(f"scenario '{kind}' has no replay frame for this session")
    frame = bytes.fromhex(sc["replay_frame"])
    channel = pick_channel(args, chosen, rep["messages"])
    fd, tmp_path = tempfile.mkstemp(prefix="t2u-krack-", suffix=".bin")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(frame)
        argv = substitute_command(args.inject_cmd, tmp_path, channel, args.iface)
        before_count = len(az_before.all_messages)
        before_records = az_before.stats["records"]
        inject = {"argv": argv, "returncode": None, "stdout": "", "stderr": "",
                  "timed_out": False}
        returncode = 2
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=args.timeout)
            inject["returncode"] = proc.returncode
            inject["stdout"] = proc.stdout[-2000:]
            inject["stderr"] = proc.stderr[-2000:]
            returncode = 0 if proc.returncode == 0 else 1
        except subprocess.TimeoutExpired as exc:
            inject["timed_out"] = True
            inject["stdout"] = (exc.stdout or b"")[-2000:].decode(errors="replace") if isinstance(
                exc.stdout, bytes) else (exc.stdout or "")[-2000:]
            inject["stderr"] = (exc.stderr or b"")[-2000:].decode(errors="replace") if isinstance(
                exc.stderr, bytes) else (exc.stderr or "")[-2000:]
            returncode = 1
        except OSError as exc:
            inject["stderr"] = f"{exc.strerror or exc}"
            returncode = 2
        if args.post_delay > 0:
            time.sleep(min(args.post_delay, 60.0))
        az_after = _parse_pcap_file(pcap_path)
        new_msgs = az_after.all_messages[before_count:]
        observed = [{
            "msg": m.msg, "direction": "AP->STA" if m.direction == "ap" else "STA->AP",
            "ts": m.ts, "replay_counter": m.replay, "from_capture": True,
        } for m in new_msgs if not (m.msg == "group")]
        observed += [{
            "msg": "group", "direction": "AP->STA" if m.direction == "ap" else "STA->AP",
            "ts": m.ts, "replay_counter": m.replay, "from_capture": True,
        } for m in new_msgs if m.msg == "group"]
        report = {
            "active": True,
            "pcap": pcap_path,
            "scenario": kind,
            "description": sc["description"],
            "ap": chosen["ap"], "sta": chosen["sta"],
            "replay_counter": chosen["replay_counter"],
            "channel": channel, "iface": args.iface,
            "replay_frame_bytes": len(frame),
            "inject": inject,
            "before": {"records": before_records, "eapol_messages": before_count},
            "after": {"records": az_after.stats["records"],
                      "eapol_messages": len(az_after.all_messages)},
            "new_eapol_messages": len(new_msgs),
            "observed_response": observed,
            "note": ("observed_response lists EAPOL-Key frames that appeared in the monitor "
                     "PCAP after the replay; correlation with the replay is not proven"),
        }
        return report, returncode
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# -- text output --------------------------------------------------------------------

def format_offline_text(results, passed):
    lines = []
    if not results:
        lines.append("insufficient handshake: no EAPOL-Key session with M1 and M3 found")
    for i, s in enumerate(results, 1):
        if s["status"] != "tested":
            lines.append(f"session {i}: {s['ap']} <-> {s['sta']} replay={s['replay_counter']}: "
                         f"{s['status']} ({s.get('note', '')})")
            continue
        lines.append(f"session {i}: {s['ap']} <-> {s['sta']} replay={s['replay_counter']} "
                     f"msgs={','.join(s['messages_seen'])}")
        for name, base in s["baseline"].items():
            lines.append(f"  baseline {name}: {'PASS' if base['pass'] else 'FAIL'} "
                         f"(ptk_install_count={base['ptk_install_count']}, state={base['state']})")
        for sc in s["scenarios"]:
            c, v = sc["compliant"], sc["vulnerable_model"]
            lines.append(f"  {sc['scenario']}: compliant={'PASS' if c['pass'] else 'FAIL'} "
                         f"reinstalls={c['reinstalls']} pn_resets={c['pn_resets']} "
                         f"(vulnerable model would reinstall: {'yes' if v.get('reinstalled') else 'no'})")
            for ev in c["events"]:
                lines.append(f"      compliant: {ev}")
        if s.get("insufficient_scenarios"):
            lines.append(f"  skipped scenarios (missing messages): {', '.join(s['insufficient_scenarios'])}")
    lines.append(f"overall compliant model: {'PASS' if passed else 'FAIL'}")
    return "\n".join(lines) + "\n"


def format_active_text(report):
    inj = report["inject"]
    lines = [
        f"active replay: scenario={report['scenario']} ap={report['ap']} sta={report['sta']} "
        f"replay={report['replay_counter']} channel={report['channel']} "
        f"frame={report['replay_frame_bytes']} bytes",
        f"inject: returncode={inj['returncode']} timed_out={inj['timed_out']} "
        f"argv={' '.join(shlex.quote(a) for a in inj['argv'])}",
    ]
    if inj["stdout"]:
        lines.append(f"inject stdout: {inj['stdout'].strip()}")
    if inj["stderr"]:
        lines.append(f"inject stderr: {inj['stderr'].strip()}")
    lines.append(f"monitor PCAP: records {report['before']['records']} -> {report['after']['records']}, "
                 f"EAPOL-Key messages {report['before']['eapol_messages']} -> "
                 f"{report['after']['eapol_messages']}")
    if report["observed_response"]:
        for m in report["observed_response"]:
            lines.append(f"observed: {m['msg']} {m['direction']} ts={m['ts']} "
                         f"replay={m['replay_counter']}")
    else:
        lines.append("observed: no new EAPOL-Key frames after the replay")
    lines.append(f"note: {report['note']}")
    return "\n".join(lines) + "\n"


# -- CLI ------------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        description="Offline KRACK-style key-reinstallation conformance harness")
    p.add_argument("pcap", nargs="?", help="PCAP file (DLT 127/105)")
    p.add_argument("--pcap", dest="pcap_file", help="PCAP file (alternative to positional)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--scenario", choices=("all", "m3", "m1", "m2", "m4", "gtk"),
                   default="all", help="offline: only run this scenario; active: m3 or m1 replay")
    p.add_argument("--emit-replay", metavar="DIR",
                   help="write raw replay MPDUs (m3-replay.bin, m1-replay.bin) and manifest")
    p.add_argument("--active", action="store_true",
                   help="inject a replay MPDU via --inject-cmd and inspect the monitor PCAP")
    p.add_argument("--inject-cmd", metavar="CMD",
                   help="command template with {file} {channel} (and optional {iface}); "
                        "e.g. './build/t2u inject /path/to/fw.bin {channel} {file}'")
    p.add_argument("--channel", type=int, help="channel for {channel} (default: from radiotap)")
    p.add_argument("--iface", help="firmware path or interface value for {iface}")
    p.add_argument("--timeout", type=float, default=15.0, help="inject command timeout (default 15s)")
    p.add_argument("--post-delay", type=float, default=0.0,
                   help="seconds to wait after the inject command before re-reading the PCAP")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    pcap_path = args.pcap_file or args.pcap
    try:
        if args.active:
            report, rc = run_active(args)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                sys.stdout.write(format_active_text(report))
            return rc
        if not pcap_path:
            raise KrackError("give a PCAP file (or --pcap) unless --active is used")
        az = _parse_pcap_file(pcap_path)
        results = analyze_sessions(az, None if args.scenario == "all" else args.scenario)
        passed = overall_pass(results) if results else False
        emitted = None
        if args.emit_replay:
            if args.scenario not in ("all", "m3", "m1"):
                raise KrackError("--emit-replay only applies to the full run or --scenario m3|m1")
            full = results if args.scenario == "all" else analyze_sessions(az)
            picked = next((s for s in full if s["status"] == "tested"), None)
            if picked is None:
                raise KrackError("no usable handshake session for --emit-replay")
            if args.scenario in ("m3", "m1"):
                picked = dict(picked)
                picked["scenarios"] = [sc for sc in picked["scenarios"]
                                       if sc.get("replay_kind") == args.scenario]
            emitted, _ = emit_replay_files(args.emit_replay, [picked])
        report = {
            "pcap": pcap_path, "overall_pass": passed,
            "sessions": results, "emitted": emitted,
        }
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            sys.stdout.write(format_offline_text(results, passed))
            if emitted:
                print(f"wrote replay files to {args.emit_replay}: "
                      f"{', '.join(sorted(emitted['files']))}", file=sys.stderr)
        if not any(s["status"] == "tested" for s in results):
            return 2
        return 0 if passed else 1
    except KrackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
