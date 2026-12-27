#!/usr/bin/env python3
"""Manage Passpoint / Hotspot 2.0 credential stores for the t2u CLI (stdlib only).

Credentials are stored in a mode-0600 JSON file:
  {"version": 1, "credentials": [{"id", "realm", "eap_methods": [...], "identity",
   "anonymous_identity"?, "ca_cert"?, "client_cert"?, "private_key"?, "pac_file"?,
   "phase2"?, "domain"?, "priority"?, "plmn"?}]}

No password is ever stored in this file. EAP passwords / private-key passphrases are
supplied at connect time via `t2u --passphrase-fd N` or the hidden TTY prompt.
"""

import argparse
import errno
import fcntl
import json
import os
import re
import shlex
import stat
import sys
import tempfile

MAX_CREDENTIALS = 16
MAX_METHODS = 6
STORE_MAX_BYTES = 32768

METHODS = ("tls", "peap", "ttls", "fast", "teap", "pwd")
EAP_NAME_TO_TYPE = {"tls": 13, "peap": 25, "ttls": 21, "fast": 43, "teap": 55, "pwd": 52}
EAP_TYPE_TO_NAME = {v: k for k, v in EAP_NAME_TO_TYPE.items()}
# Preference tiers: TLS (0) > PEAP/TTLS (1) > FAST/TEAP (2) > PWD (3).
METHOD_TIER = {"tls": 0, "peap": 1, "ttls": 1, "fast": 2, "teap": 2, "pwd": 3}
METHOD_TIEBREAK = {name: i for i, name in enumerate(METHODS)}
SIM_CRED_TYPES = {1, 2, 3, 4}  # SIM, USIM, NFC secure element, hardware token (NAI_REALM_CRED_TYPE_)

CRED_OPTIONAL_FIELDS = (
    "anonymous_identity", "ca_cert", "client_cert", "private_key",
    "pac_file", "phase2", "domain", "plmn",
)
ALLOWED_CRED_KEYS = {"id", "realm", "eap_methods", "identity", "priority", *CRED_OPTIONAL_FIELDS}


class PpError(Exception):
    pass


def _validate_clean_str(value, field, max_len, allow_empty=False):
    if not isinstance(value, str):
        raise PpError(f"{field} must be a string")
    if len(value) >= max_len or (not allow_empty and not value):
        raise PpError(f"{field} length invalid (1..{max_len - 1} chars required)" if not allow_empty
                      else f"{field} too long (max {max_len - 1} chars)")
    for ch in value:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            raise PpError(f"{field} contains control characters")
    return value


def _valid_realm_syntax(realm):
    _validate_clean_str(realm, "realm", 128, allow_empty=False)
    if realm.startswith(".") or realm.endswith(".") or ";" in realm or any(c.isspace() for c in realm):
        raise PpError("realm has invalid syntax (no leading/trailing dot, semicolons, or whitespace)")
    return True


def _valid_plmn(plmn):
    if not isinstance(plmn, str) or not re.fullmatch(r"\d{3}-\d{2,3}", plmn):
        raise PpError("plmn must be MCC-MNC digits (e.g. 310-410 or 234-15)")
    return True


def validate_credential(entry):
    if not isinstance(entry, dict):
        raise PpError("credential entry must be a JSON object")
    extra = set(entry.keys()) - ALLOWED_CRED_KEYS
    if extra:
        raise PpError(f"unknown/disallowed credential key(s): {', '.join(sorted(extra))} "
                      "(cleartext passwords are never stored)")
    _validate_clean_str(entry.get("id"), "id", 65)
    _valid_realm_syntax(entry.get("realm"))
    methods = entry.get("eap_methods")
    if not isinstance(methods, list) or not methods or len(methods) > MAX_METHODS:
        raise PpError(f"{entry.get('id', '?')}: eap_methods must be a non-empty array (max {MAX_METHODS})")
    seen = set()
    for m in methods:
        if not isinstance(m, str) or m not in METHODS or m in seen:
            raise PpError(f"{entry.get('id', '?')}: invalid or duplicate eap_methods entry {m!r} "
                          f"(allowed: {', '.join(METHODS)})")
        seen.add(m)
    _validate_clean_str(entry.get("identity"), "identity", 128)
    for f in ("anonymous_identity", "ca_cert", "client_cert", "private_key", "pac_file", "phase2", "domain"):
        if f in entry:
            _validate_clean_str(entry[f], f, 64 if f == "phase2" else 128 if f == "domain" else 256, allow_empty=True)
    if entry.get("domain") and not _valid_realm_syntax(entry["domain"]):
        raise PpError("domain has invalid syntax")
    if "fast" in methods and not entry.get("pac_file"):
        raise PpError("eap_methods includes 'fast' but pac_file is missing")
    if entry.get("pac_file"):
        if "fast" not in methods or entry["pac_file"] == "-" or entry["pac_file"].startswith("blob://"):
            raise PpError("pac_file requires 'fast' in eap_methods and a regular file path")
    if "priority" in entry:
        p = entry["priority"]
        if isinstance(p, bool) or not isinstance(p, int) or p < -1000 or p > 100000:
            raise PpError("priority must be an integer in -1000..100000")
    if "plmn" in entry:
        _valid_plmn(entry["plmn"])
    return True


def validate_store(doc):
    if not isinstance(doc, dict):
        raise PpError("credential store root must be a JSON object")
    if set(doc.keys()) - {"version", "credentials"}:
        raise PpError("unknown top-level key in credential store")
    if doc.get("version") != 1 or isinstance(doc.get("version"), bool):
        raise PpError("credential store version must be integer 1")
    creds = doc.get("credentials")
    if not isinstance(creds, list) or len(creds) > MAX_CREDENTIALS:
        raise PpError(f"credentials must be an array of at most {MAX_CREDENTIALS} entries")
    ids = set()
    for c in creds:
        validate_credential(c)
        if c["id"] in ids:
            raise PpError(f"duplicate credential id {c['id']!r}")
        ids.add(c["id"])
    return True


def _reject_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise PpError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _read_regular_0600(path):
    fd = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise PpError(f"refusing symlink credential store: {path}")
        raise PpError(f"cannot open credential store {path}: {e.strerror}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PpError(f"credential store is not a regular file: {path}")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o077):
            raise PpError(f"credential store {path} must be owned by you and mode 0600 (group/other permissions forbidden)")
        if st.st_size <= 0 or st.st_size > STORE_MAX_BYTES:
            raise PpError(f"credential store size invalid (must be 1..{STORE_MAX_BYTES} bytes)")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        chunks = []
        total = 0
        while True:
            b = os.read(fd, min(65536, STORE_MAX_BYTES + 1 - total))
            if not b:
                break
            chunks.append(b)
            total += len(b)
            if total > STORE_MAX_BYTES:
                raise PpError("credential store exceeded maximum size")
        return b"".join(chunks).decode("utf-8")
    finally:
        if fd is not None:
            os.close(fd)


def load_store(path):
    raw = _read_regular_0600(path)
    try:
        doc = json.loads(raw, object_pairs_hook=_reject_dup_pairs)
    except (json.JSONDecodeError, UnicodeDecodeError, PpError) as e:
        raise PpError(f"invalid JSON in credential store: {e}")
    validate_store(doc)
    return doc


def save_store_atomic(path, doc):
    validate_store(doc)
    data = json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
    if len(data.encode("utf-8")) > STORE_MAX_BYTES:
        raise PpError("serialized credential store exceeds maximum size")
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise PpError(f"refusing symlink credential store: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise PpError(f"credential store target is not a regular file: {path}")
        if st.st_uid != os.geteuid():
            raise PpError(f"credential store not owned by current user: {path}")
    parent = os.path.dirname(os.path.abspath(path)) or "."
    if not os.path.isdir(parent):
        raise PpError(f"parent directory does not exist: {parent}")
    tmp = None
    fd = None
    try:
        fd, tmp = tempfile.mkstemp(dir=parent, suffix=".tmp")
        os.fchmod(fd, 0o600)
        payload = data.encode("utf-8")
        written = 0
        while written < len(payload):
            n = os.write(fd, payload[written:])
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
        tmp = None
        return
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None and os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Provider / credential selection (mirrors C ppSelectCredential)
# ---------------------------------------------------------------------------

def _norm_realm_label(s):
    if not isinstance(s, str):
        return ""
    return s.strip().rstrip(".").lower()


def label_suffix_match(advertised, wanted):
    a = _norm_realm_label(advertised)
    w = _norm_realm_label(wanted)
    if not a or not w or len(a) > 127 or len(w) > 127:
        return False
    return a == w or (a.endswith(w) and a[len(a) - len(w) - 1] == ".")


def realm_or_domain_match(advertised, wanted):
    # One-way: advertised label must equal or be a subdomain of the credential realm.
    return label_suffix_match(advertised, wanted)


def realm_list_matches(realm_list, target):
    if not isinstance(realm_list, str) or not realm_list:
        return False
    for item in realm_list.split(";"):
        if label_suffix_match(item, target):
            return True
    return False


def _method_name_from_any(value):
    if isinstance(value, str):
        return value.lower() if value.lower() in METHODS else None
    if isinstance(value, int) and not isinstance(value, bool):
        return EAP_TYPE_TO_NAME.get(value)
    return None


def _realm_methods(realm_entry):
    raw_methods = realm_entry.get("eap_methods", [])
    auth = realm_entry.get("auth") if isinstance(realm_entry.get("auth"), dict) else {}
    out = []
    if isinstance(raw_methods, list):
        for m in raw_methods:
            name = _method_name_from_any(m)
            if name and name not in [x[0] for x in out]:
                eap_id = EAP_NAME_TO_TYPE.get(name)
                params = []
                for key in (name, str(eap_id), eap_id):
                    val = auth.get(key)
                    if isinstance(val, list):
                        params.extend(val)
                out.append((name, params))
    return out


def _auth_params_compatible(params):
    if not isinstance(params, list):
        return True
    cred_types = []
    for p in params:
        if not isinstance(p, dict):
            continue
        ptype = p.get("type")
        pval = p.get("value")
        if type(ptype) is int and ptype == 5 and type(pval) is int:
            cred_types.append(pval)
    if not cred_types:
        return True
    return any(v not in SIM_CRED_TYPES for v in cred_types)


def _method_has_material(cred, method):
    if method == "tls":
        return bool(cred.get("client_cert") and cred.get("private_key"))
    if method == "fast":
        return bool(cred.get("pac_file"))
    return True


def _provider_blobs(anqp_obj):
    """Normalize an `anqp` sub-object (or whole anqp record) into realm/domain inputs."""
    realms = []
    raw_realms = anqp_obj.get("nai_realms")
    if isinstance(raw_realms, list):
        for r in raw_realms:
            if isinstance(r, dict):
                name = r.get("realm", "")
                if isinstance(name, str) and name:
                    realms.append((name, _realm_methods(r)))
            elif isinstance(r, str) and r:
                realms.append((r, []))
    # Older/alternate shape: nai_realm string or list.
    if not realms and isinstance(anqp_obj.get("nai_realm"), str):
        realms.append((anqp_obj["nai_realm"], []))
    if not realms and isinstance(anqp_obj.get("nai_realm"), list):
        for r in anqp_obj["nai_realm"]:
            if isinstance(r, str) and r:
                realms.append((r, []))
    domains = [d for d in anqp_obj.get("domains", []) if isinstance(d, str) and d] \
        if isinstance(anqp_obj.get("domains"), list) else []
    if not domains and isinstance(anqp_obj.get("domain_name"), str):
        domains = [anqp_obj["domain_name"]]
    rc_oi = anqp_obj.get("roaming_consortium", [])
    if not isinstance(rc_oi, list):
        rc_oi = []
    return realms, domains, rc_oi


def select_credential(anqp_obj, store, want_realm=None, restrict_method=None):
    """Select best (credential, method) for one provider's parsed ANQP dict."""
    realms, domains, _ = _provider_blobs(anqp_obj)
    creds = store.get("credentials", [])
    best = None  # (key_tuple, cred_dict, method_str, matched_realm_str)

    for idx, c in enumerate(creds):
        realm = c.get("realm", "")
        if want_realm and not (label_suffix_match(realm, want_realm) or label_suffix_match(want_realm, realm)):
            continue

        cred_realm_matched = False
        c_best = None  # (tier, tiebreak, method, matched_label, match_kind)
        for adv_name, methods in realms:
            if not realm_list_matches(adv_name, realm):
                continue
            if want_realm and not realm_list_matches(adv_name, want_realm):
                continue
            cred_realm_matched = True
            # Specific matching label from semicolon-separated NAI Realm string.
            matched_label = ""
            for lbl in adv_name.split(";"):
                if realm_or_domain_match(lbl, realm) and (not want_realm or label_suffix_match(lbl, want_realm)):
                    matched_label = lbl
                    break
            for m, params in methods:
                if restrict_method and m != restrict_method:
                    continue
                if m not in c["eap_methods"] or not _method_has_material(c, m):
                    continue
                if not _auth_params_compatible(params):
                    continue
                cand = (METHOD_TIER[m], METHOD_TIEBREAK[m], m, matched_label or adv_name, "realm")
                if c_best is None or cand[:2] < c_best[:2]:
                    c_best = cand

        if c_best is None and not cred_realm_matched and c.get("domain") and domains:
            dom_ok = any(realm_or_domain_match(d, c["domain"]) for d in domains)
            if dom_ok and want_realm:
                dom_ok = any(label_suffix_match(d, want_realm) for d in domains) or \
                    any(label_suffix_match(lbl, want_realm) for adv_name, _ in realms for lbl in adv_name.split(";"))
            if dom_ok:
                adv_methods = [mp for _, methods in realms for mp in methods]
                c_best_list = []
                for m in c["eap_methods"]:
                    if restrict_method and m != restrict_method:
                        continue
                    if not _method_has_material(c, m):
                        continue
                    if adv_methods:
                        if not any(am == m and _auth_params_compatible(params) for am, params in adv_methods):
                            continue
                    c_best_list.append((METHOD_TIER[m], METHOD_TIEBREAK[m], m, c["domain"], "domain"))
                if c_best_list:
                    c_best_list.sort(key=lambda x: (x[0], x[1]))
                    c_best = c_best_list[0]

        if c_best is None:
            continue
        key = (c_best[0], -int(c.get("priority", 0)), c_best[1], idx)
        if best is None or key < best[0]:
            best = (key, c, c_best[2], c_best[3], c_best[4])

    if best is not None:
        _, c, m, matched_realm, match_kind = best[:5]
        reason = (f"{match_kind} match on {matched_realm}; selected {m} by method preference "
                  f"(tier {METHOD_TIER[m]}), credential priority {int(c.get('priority', 0))}")
        return {
            "matched": True,
            "credential_id": c["id"],
            "method": m,
            "eap_type": EAP_NAME_TO_TYPE[m],
            "realm": matched_realm,
            "reason": reason,
            "credential": c,
        }
    reason = ("no credential realm/domain and EAP method intersect advertised providers"
              if (realms or domains) else
              "provider advertised no NAI realm or domain lists and no credential domain-only match")
    return {
        "matched": False, "credential_id": None, "method": None, "eap_type": None,
        "realm": want_realm or "", "reason": reason, "credential": None,
    }


def connect_args_for(selection):
    """Build t2u connect EAP flags for a successful selection."""
    if not selection.get("matched"):
        raise PpError("no matching Passpoint credential; cannot build connect flags")
    c = selection["credential"]
    method = selection["method"]
    args = ["--eap", method, "--identity", c["identity"]]
    if c.get("anonymous_identity"):
        args += ["--anon-identity", c["anonymous_identity"]]
    if c.get("ca_cert"):
        args += ["--ca-cert", c["ca_cert"]]
    if method == "tls" or c.get("client_cert") or c.get("private_key"):
        # Emit cert pair for TLS (or TLS client cert in tunneled modes if explicitly configured and method==tls).
        if method == "tls":
            args += ["--client-cert", c["client_cert"], "--private-key", c["private_key"]]
    if method in ("peap", "ttls", "teap", "fast") and c.get("phase2"):
        args += ["--phase2", c["phase2"]]
    if method == "fast" and c.get("pac_file"):
        args += ["--pac-file", c["pac_file"]]
    return args


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def _load_anqp_candidates(path):
    """Read anqp-scan --json NDJSON, a single JSON record, or a JSON array of records."""
    fd = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PpError(f"--anqp-json is not a regular file: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            text = fh.read(STORE_MAX_BYTES * 16 + 1)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise PpError(f"refusing symlink --anqp-json: {path}")
        raise PpError(f"cannot read --anqp-json {path}: {e.strerror}")
    except UnicodeDecodeError as e:
        raise PpError(f"--anqp-json is not valid UTF-8: {e}")
    finally:
        if fd is not None and fd >= 0:
            os.close(fd)
    if len(text) > STORE_MAX_BYTES * 16:
        raise PpError("--anqp-json file too large")

    records = []
    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                records = [parsed]
            elif isinstance(parsed, list):
                records = [x for x in parsed if isinstance(x, dict)]
            else:
                raise PpError("--anqp-json JSON must be an object or array of objects")
            return _extract_anqp_objs(records)
        except json.JSONDecodeError:
            # Multiple concatenated NDJSON objects starting with '{' fall through to NDJSON below.
            pass

    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise PpError(f"invalid JSON on line {lineno} of --anqp-json: {e}")
        if isinstance(obj, dict):
            records.append(obj)
    return _extract_anqp_objs(records)


def _extract_anqp_objs(records):
    out = []
    for obj in records:
        if isinstance(obj.get("anqp"), dict):
            merged = dict(obj["anqp"])
            if obj.get("bssid"):
                merged["bssid"] = obj["bssid"]
            # Carry top-level fields if anqp sub-object left them out.
            for k in ("nai_realms", "domains", "domain_name", "roaming_consortium"):
                if k not in merged and k in obj:
                    merged[k] = obj[k]
            out.append(merged)
        elif obj.get("type") == "anqp" or "nai_realms" in obj or "nai_realm" in obj:
            out.append(obj)
    return out


def _select_from_file(anqp_path, cred_path, want_realm=None, restrict_method=None):
    candidates = _load_anqp_candidates(anqp_path)
    if not candidates:
        raise PpError("no parsed ANQP records found in --anqp-json (expected anqp-scan --json output)")
    store = load_store(cred_path)
    best_overall = None
    for cand in candidates:
        sel = select_credential(cand, store, want_realm=want_realm, restrict_method=restrict_method)
        if cand.get("bssid"):
            sel["bssid"] = cand["bssid"]
        # Prefer first match (single-target anqp-scan has exactly one record).
        if best_overall is None or (sel["matched"] and not best_overall["matched"]):
            best_overall = sel
    return best_overall


def _cmd_cred_add(args):
    methods = []
    for raw in args.method:
        for m in raw.split(","):
            m = m.strip().lower()
            if m:
                methods.append(m)
    new_entry = {"id": args.id, "realm": args.realm, "eap_methods": methods, "identity": args.identity}
    for cli_name, key in (("anon_identity", "anonymous_identity"), ("ca_cert", "ca_cert"),
                          ("client_cert", "client_cert"), ("private_key", "private_key"),
                          ("pac_file", "pac_file"), ("phase2", "phase2"),
                          ("domain", "domain"), ("plmn", "plmn")):
        val = getattr(args, cli_name, None)
        if val is not None:
            new_entry[key] = val
    if args.priority is not None:
        new_entry["priority"] = args.priority

    if os.path.lexists(args.file):
        doc = load_store(args.file)  # Validates 0600, owner, O_NOFOLLOW, schema.
        replaced = False
        creds = []
        for existing in doc["credentials"]:
            if existing["id"] == args.id:
                # Preserve existing optional fields not supplied on this invocation.
                merged = dict(existing)
                merged.update(new_entry)
                if "fast" not in methods and args.pac_file is None:
                    merged.pop("pac_file", None)
                creds.append(merged)
                replaced = True
            else:
                creds.append(existing)
        if not replaced:
            creds.append(new_entry)
        doc["credentials"] = creds
    else:
        doc = {"version": 1, "credentials": [new_entry]}
    save_store_atomic(args.file, doc)
    print(f"passpoint credential {args.id} saved to {args.file} (0600; no password stored)")
    return 0


def _cmd_cred_list(args):
    doc = load_store(args.file)
    if args.json:
        print(json.dumps({"version": 1, "credentials": doc["credentials"]}, indent=2))
    else:
        for c in doc["credentials"]:
            pri = c.get("priority", 0)
            extra = []
            for k in ("anonymous_identity", "ca_cert", "client_cert", "private_key", "pac_file", "phase2", "domain", "plmn"):
                if c.get(k):
                    extra.append(f"{k}={c[k]}")
            print(f"{c['id']} realm={c['realm']} methods={','.join(c['eap_methods'])} "
                  f"identity={c['identity']} priority={pri}" + (" " + " ".join(extra) if extra else ""))
        if not doc["credentials"]:
            print("(no credentials)")
    return 0


def _cmd_cred_remove(args):
    doc = load_store(args.file)
    before = len(doc["credentials"])
    doc["credentials"] = [c for c in doc["credentials"] if c["id"] != args.id]
    if len(doc["credentials"]) == before:
        raise PpError(f"credential id {args.id!r} not found in {args.file}")
    save_store_atomic(args.file, doc)
    print(f"removed passpoint credential {args.id} from {args.file}")
    return 0


def _cmd_match(args):
    sel = _select_from_file(args.anqp_json, args.cred, want_realm=args.realm)
    pub = {k: sel[k] for k in ("matched", "credential_id", "method", "realm", "reason")}
    if "bssid" in sel:
        pub["bssid"] = sel["bssid"]
    if args.json:
        print(json.dumps(pub, indent=2))
    else:
        if pub["matched"]:
            print(f"matched credential_id={pub['credential_id']} method={pub['method']} "
                  f"realm={pub['realm']} reason=\"{pub['reason']}\"")
        else:
            print(f"no match reason=\"{pub['reason']}\"")
    return 0


def _cmd_connect_args(args):
    sel = _select_from_file(args.anqp_json, args.cred, want_realm=args.realm)
    if not sel["matched"]:
        if args.json:
            print(json.dumps({"matched": False, "args": [], "reason": sel["reason"]}, indent=2))
        else:
            print(f"connect-args: {sel['reason']}", file=sys.stderr)
        return 1
    flags = connect_args_for(sel)
    if args.json:
        print(json.dumps({"matched": True, "credential_id": sel["credential_id"],
                          "method": sel["method"], "realm": sel["realm"],
                          "args": flags}, indent=2))
    else:
        print(shlex.join(flags))
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("cred-add", help="add or update a Passpoint credential (mode 0600, no password stored)")
    pa.add_argument("file", metavar="FILE")
    pa.add_argument("--id", required=True)
    pa.add_argument("--realm", required=True)
    pa.add_argument("--method", action="append", required=True,
                    help="EAP method: tls, peap, ttls, fast, teap, pwd (repeatable or comma-separated)")
    pa.add_argument("--identity", required=True)
    pa.add_argument("--anon-identity")
    pa.add_argument("--ca-cert")
    pa.add_argument("--client-cert")
    pa.add_argument("--private-key")
    pa.add_argument("--pac-file")
    pa.add_argument("--phase2")
    pa.add_argument("--priority", type=int)
    pa.add_argument("--domain")
    pa.add_argument("--plmn")
    pa.set_defaults(func=_cmd_cred_add)

    pl = sub.add_parser("cred-list", help="list credentials")
    pl.add_argument("file", metavar="FILE")
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=_cmd_cred_list)

    pr = sub.add_parser("cred-remove", help="remove a credential by id")
    pr.add_argument("file", metavar="FILE")
    pr.add_argument("--id", required=True)
    pr.set_defaults(func=_cmd_cred_remove)

    pm = sub.add_parser("match", help="select best credential for parsed ANQP JSON")
    pm.add_argument("--anqp-json", required=True, metavar="FILE")
    pm.add_argument("--cred", required=True, metavar="FILE")
    pm.add_argument("--realm")
    pm.add_argument("--json", action="store_true")
    pm.set_defaults(func=_cmd_match)

    pc = sub.add_parser("connect-args", help="print t2u connect EAP flags for selected credential")
    pc.add_argument("--anqp-json", required=True, metavar="FILE")
    pc.add_argument("--cred", required=True, metavar="FILE")
    pc.add_argument("--realm")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=_cmd_connect_args)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PpError as e:
        print(f"t2u-passpoint: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
