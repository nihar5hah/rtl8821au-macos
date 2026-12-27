#!/usr/bin/env python3
"""Unified wireless-testing console for the t2u lab tools (stdlib only).

Wraps the t2u binary and the companion scripts/t2u-*.py tools behind one
command surface with a dry-run mode and an interactive console.

Global options (before the subcommand):
  --dry-run             print the exact argv that would run; do not execute
  --binary PATH         t2u binary for binary subcommands (default ./build/t2u)
  --scripts-dir PATH    directory holding t2u-*.py tools (default: this script's dir)
  --json                emit one JSON summary object on stdout (child output on stderr)
  --log PATH            append one JSONL record per command (0600, O_NOFOLLOW):
                        {ts, argv, dry_run, exit_code, duration_ms}; errors are logged
                        with exit_code 2. Console: `log PATH` starts, `log off` stops.

Everything after the subcommand is passed verbatim to the underlying tool.
"""

import errno
import fcntl
import json
import os
import shlex
import stat
import subprocess
import sys
import time

DEFAULT_BINARY = "./build/t2u"

# Order matches the capability roadmap section 4.
COMMANDS = [
    ("inject", "binary", None, "raw 802.11 frame injection (t2u inject FIRMWARE CHANNEL FRAME ...)"),
    ("monitor", "binary", None, "monitor-mode capture to PCAP (t2u monitor FIRMWARE CHANNELS SECONDS OUT ...)"),
    ("deauth", "binary", None, "management-frame deauth/disassoc teardown tester (t2u deauth FIRMWARE CHANNEL BSSID TARGET ...)"),
    ("teardown", "binary", None, "alias of deauth"),
    ("nav", "binary", None, "virtual carrier-sense (NAV) tester (t2u nav-test FIRMWARE CHANNEL DURATION_US ...)"),
    ("beacon-gen", "binary", None, "beacon / probe-response generator (t2u beacon-gen FIRMWARE SSID CHANNEL ...)"),
    ("auth-stress", "binary", None, "authentication/association stress generator"),
    ("btm-steer", "binary", None, "802.11v BSS-transition steering"),
    ("eapol-logoff", "binary", None, "EAPOL-Logoff generator"),
    ("karma", "binary", None, "probe-request responder (Karma)"),
    ("lookalike-ap", "binary", None, "lookalike AP builder (t2u lookalike-ap FIRMWARE PCAP [SSID] [CHANNEL])"),
    ("lure", "script", "t2u-lure.py", "lookalike AP orchestrator (captive portal/lure/relay)"),
    ("ap-local", "binary", None, "local AP/hotspot (t2u ap-local FIRMWARE SSID CHANNEL [flags])"),
    ("eapol", "script", "t2u-eapol-tool.py", "EAPOL 4-way handshake / PMKID capture and export"),
    ("wps", "script", "t2u-wps-toolkit.py", "WPS test toolkit"),
    ("krack", "script", "t2u-krack-test.py", "key-reinstallation conformance tests"),
    ("sae", "script", "t2u-sae-audit.py", "WPA3/SAE analysis helpers"),
    ("pmf", "script", "t2u-pmf-probe.py", "PMF capability probe"),
    ("frag", "script", "t2u-frag-audit.py", "fragmentation/aggregation conformance tester"),
    ("fuzz", "script", "t2u-fuzzer.py", "protocol fuzzing harness"),
    ("passpoint", "script", "t2u-passpoint.py", "Passpoint credential store and provider match"),
    ("netsim", "script", "t2u-netsim.py", "local network services (http|dns|leases|dhcp)"),
    ("audit", "script", "t2u-conformance-audit.py", "capture conformance audit"),
    ("pcap", "script", "t2u-pcap-analyze.py", "passive PCAP inventory and anomaly analysis"),
    ("wardrive", "script", "t2u-gps-wardrive.py", "GPS wardrive tagger and exporter"),
]
COMMANDS_BY_NAME = {c[0]: c for c in COMMANDS}
# Display names that map to a different t2u binary subcommand.
BINARY_ALIASES = {"teardown": "deauth", "nav": "nav-test"}


class LabError(Exception):
    pass


def default_scripts_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _open_log_file(path):
    """Open a JSONL session log (append, 0600, O_NOFOLLOW, regular files only)."""
    if not path or path == "-":
        raise LabError("log path must be a regular file (never '-')")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LabError(f"refusing symlink log path: {path}")
        if exc.errno in (errno.EISDIR, errno.ENXIO, errno.ENOTDIR):
            raise LabError(f"refusing non-regular log path: {path}")
        raise LabError(f"cannot open log {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LabError(f"refusing non-regular log path: {path}")
        os.fchmod(fd, 0o600)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "a", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


SECRET_ARG_FLAGS = {"--passphrase", "--password", "--dpp-uri", "--pin",
                    "--device-password", "--dh-private"}
FD_ARG_FLAGS = {"--passphrase-fd", "--wps-pin-fd", "--ap-passphrase-fd"}


def redact_argv(argv):
    """Return a copy safe to log: hide values of secret-bearing options."""
    out = []
    hide_next = False
    for tok in argv:
        if hide_next:
            out.append("[redacted]")
            hide_next = False
            continue
        if "=" in tok:
            flag = tok.split("=", 1)[0]
            if flag in SECRET_ARG_FLAGS:
                out.append(f"{flag}=[redacted]")
                continue
        out.append(tok)
        if tok in SECRET_ARG_FLAGS:
            hide_next = True
    return out


def inherited_fds(argv):
    """Collect explicit fd-number arguments that the child must inherit."""
    fds = []
    for i, tok in enumerate(argv):
        raw = None
        if tok in FD_ARG_FLAGS and i + 1 < len(argv):
            raw = argv[i + 1]
        elif "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in FD_ARG_FLAGS:
                raw = val
        if raw is None:
            continue
        try:
            fd = int(raw)
        except ValueError:
            continue
        if fd >= 3 and fd not in fds:
            fds.append(fd)
    return tuple(fds)


class SessionLog:
    """Append-only JSONL log: {ts, argv, dry_run, exit_code, duration_ms} per command."""

    def __init__(self):
        self.path = None
        self.fp = None

    def open(self, path):
        fp = _open_log_file(path)
        self.close()
        self.fp = fp
        self.path = path

    def close(self):
        if self.fp is not None:
            try:
                self.fp.close()
            except OSError:
                pass
            self.fp = None
            self.path = None

    def record(self, argv, dry_run, exit_code, duration_ms):
        if self.fp is None:
            return
        rec = {"ts": round(time.time(), 6), "argv": redact_argv(list(argv)), "dry_run": bool(dry_run),
               "exit_code": exit_code, "duration_ms": round(duration_ms, 3)}
        try:
            self.fp.write(json.dumps(rec) + "\n")
            self.fp.flush()
        except OSError as exc:
            print(f"t2u-lab: cannot write log: {exc}", file=sys.stderr)


def split_globals(argv):
    opts = {"dry_run": False, "json": False, "binary": DEFAULT_BINARY,
            "scripts_dir": None, "log": None, "help": False}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--dry-run":
            opts["dry_run"] = True
            i += 1
        elif a == "--json":
            opts["json"] = True
            i += 1
        elif a in ("--binary", "--scripts-dir", "--log"):
            if i + 1 >= len(argv):
                raise LabError(f"{a} requires a value")
            key = {"--binary": "binary", "--scripts-dir": "scripts_dir", "--log": "log"}[a]
            opts[key] = argv[i + 1]
            i += 2
        elif a.startswith("--binary="):
            opts["binary"] = a.split("=", 1)[1]
            i += 1
        elif a.startswith("--scripts-dir="):
            opts["scripts_dir"] = a.split("=", 1)[1]
            i += 1
        elif a.startswith("--log="):
            opts["log"] = a.split("=", 1)[1]
            i += 1
        elif a in ("-h", "--help"):
            opts["help"] = True
            i += 1
        elif a.startswith("-"):
            raise LabError(f"unknown global option: {a}")
        else:
            break
    return opts, argv[i:]


def scripts_dir_of(opts):
    return opts["scripts_dir"] if opts["scripts_dir"] is not None else default_scripts_dir()


def build_argv(entry, args, binary, scripts_dir):
    name, kind, script, _desc = entry
    if kind == "binary":
        return [binary, BINARY_ALIASES.get(name, name)] + list(args)
    return [sys.executable, os.path.join(scripts_dir, script)] + list(args)


def print_usage(stream):
    stream.write("usage: t2u-lab.py [--dry-run] [--binary PATH] [--scripts-dir PATH] [--json] "
                 "[--log PATH] <command> [args...]\n")
    stream.write("       t2u-lab.py help [command]\n")
    stream.write("       t2u-lab.py [global options] console\n\n")
    stream.write("commands:\n")
    for name, kind, script, desc in COMMANDS:
        stream.write(f"  {name:13} {desc}\n")
    stream.write("\nglobal options:\n")
    stream.write("  --dry-run          print the exact argv; do not execute\n")
    stream.write(f"  --binary PATH      t2u binary for binary commands (default {DEFAULT_BINARY})\n")
    stream.write("  --scripts-dir PATH directory holding t2u-*.py tools (default: this script's dir)\n")
    stream.write("  --json             print one JSON summary object on stdout (child output goes to stderr)\n")
    stream.write("  --log PATH         append one JSONL record per command (0600, O_NOFOLLOW; never '-')\n")
    stream.write("\nArguments after the command are passed verbatim to the underlying tool.\n")


def print_command_help(name, stream, binary=DEFAULT_BINARY, scripts_dir=None):
    entry = COMMANDS_BY_NAME.get(name)
    if entry is None:
        return False
    cname, kind, script, desc = entry
    sdir = scripts_dir if scripts_dir is not None else default_scripts_dir()
    stream.write(f"{cname} - {desc}\n")
    if kind == "binary":
        stream.write(f"  tool:    t2u binary ({binary})\n")
        stream.write(f"  argv:    {binary} {BINARY_ALIASES.get(cname, cname)} [args...]\n")
    else:
        path = os.path.join(sdir, script)
        state = "present" if os.path.isfile(path) else "not found"
        stream.write(f"  tool:    python script {path} ({state})\n")
        stream.write(f"  argv:    python3 {path} [args...]\n")
    if cname == "teardown":
        stream.write("  note:    alias of 'deauth'\n")
    if cname == "netsim":
        stream.write("  modes:   http | dns | leases | dhcp (e.g. t2u-lab.py netsim http --port 8080)\n")
    stream.write(f"  example: t2u-lab.py [global options] {cname} [args...]\n")
    return True


def run_argv(argv, opts, entry, env_extra=None, echo_stream=None):
    """Run (or dry-run) one prepared argv, record it in the session log, return the exit code."""
    t0 = time.monotonic()
    rc = _run_argv_inner(argv, opts, entry, env_extra=env_extra, echo_stream=echo_stream)
    logger = opts.get("logger")
    if logger is not None:
        logger.record(argv, opts["dry_run"], rc, (time.monotonic() - t0) * 1000.0)
    return rc


def _run_argv_inner(argv, opts, entry, env_extra=None, echo_stream=None):
    safe_argv = redact_argv(argv)
    if echo_stream is not None:
        print("+ " + shlex.join(safe_argv), file=echo_stream, flush=True)
    if opts["dry_run"]:
        if opts["json"]:
            print(json.dumps({"argv": safe_argv, "dry_run": True}))
        elif echo_stream is None:
            print(shlex.join(safe_argv))
        return 0

    name, kind = entry[0], entry[1]
    if kind == "script":
        path = argv[1]
        if not os.path.isfile(path):
            print(f"t2u-lab: tool script not found: {path} (subcommand '{name}'); "
                  f"check --scripts-dir or wait for the tool branch to merge", file=sys.stderr)
            return 2
    else:
        binary = argv[0]
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            print(f"t2u-lab: binary not found or not executable: {binary} "
                  f"(use --binary PATH or 'set binary PATH')", file=sys.stderr)
            return 2

    env = None
    if env_extra:
        env = os.environ.copy()
        env.update({k: v for k, v in env_extra.items() if v is not None})

    pass_fds = inherited_fds(argv)
    try:
        if opts["json"]:
            proc = subprocess.Popen(argv, stdout=sys.stderr, stderr=sys.stderr, env=env,
                                    pass_fds=pass_fds)
            try:
                rc = proc.wait()
            except KeyboardInterrupt:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                rc = 130
            print(json.dumps({"argv": safe_argv, "dry_run": False, "exit_code": rc}), flush=True)
            return rc
        return subprocess.call(argv, env=env, pass_fds=pass_fds)
    except FileNotFoundError as exc:
        print(f"t2u-lab: cannot execute {argv[0]}: {exc}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        print(f"t2u-lab: cannot execute {argv[0]}: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def run_command(opts, entry, args, echo_stream=None, env_extra=None):
    argv = build_argv(entry, args, opts["binary"], scripts_dir_of(opts))
    return run_argv(argv, opts, entry, env_extra=env_extra, echo_stream=echo_stream)


def repl(opts):
    state = {"binary": opts["binary"], "channel": None, "interface": None}
    logger = opts.get("logger")
    interactive = sys.stdin.isatty()
    echo_stream = sys.stderr if opts["json"] else sys.stdout
    if interactive:
        print("t2u-lab console; commands: help, set binary|channel|interface, run <cmd ...>, "
              "log PATH|off, quit")
    while True:
        try:
            if interactive:
                line = input("t2u-lab> ")
            else:
                line = sys.stdin.readline()
                if line == "":
                    break
        except KeyboardInterrupt:
            if interactive:
                print("^C")
                continue
            break
        except EOFError:
            break
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"error: {exc}")
            continue
        if not parts:
            continue
        cmd, rest = parts[0], parts[1:]
        if cmd in ("quit", "exit"):
            break
        if cmd == "help":
            if rest:
                if not print_command_help(rest[0], sys.stdout, state["binary"], scripts_dir_of(opts)):
                    print(f"error: unknown subcommand '{rest[0]}' (try `help`)", file=sys.stderr)
            else:
                print_usage(sys.stdout)
        elif cmd == "log":
            if not rest:
                print(f"log = {logger.path if logger is not None and logger.path else '(off)'}")
            elif rest[0] == "off" and len(rest) == 1:
                if logger is not None:
                    logger.close()
                print("logging off")
            elif len(rest) == 1:
                if logger is None:
                    logger = SessionLog()
                    opts["logger"] = logger
                try:
                    logger.open(rest[0])
                except LabError as exc:
                    print(f"error: {exc}")
                else:
                    print(f"logging to {rest[0]}")
            else:
                print("usage: log [PATH | off]")
        elif cmd == "set":
            if not rest:
                print(f"binary = {state['binary']}")
                print(f"channel = {state['channel'] if state['channel'] is not None else '(unset)'}")
                print(f"interface = {state['interface'] if state['interface'] is not None else '(unset)'}")
                print(f"log = {logger.path if logger is not None and logger.path else '(off)'}")
            elif rest[0] == "binary" and len(rest) == 2:
                state["binary"] = rest[1]
            elif rest[0] == "channel" and len(rest) == 2:
                if not rest[1].isdigit() or not (1 <= int(rest[1]) <= 196):
                    print("error: channel must be 1..196")
                else:
                    state["channel"] = rest[1]
            elif rest[0] == "interface" and len(rest) >= 2:
                state["interface"] = " ".join(rest[1:])
            else:
                print("usage: set binary PATH | set channel N | set interface DEV | set")
        elif cmd == "run":
            if not rest:
                print("usage: run <subcommand> [args...]")
                continue
            sub = rest[0]
            if sub in ("console", "help"):
                print(f"error: '{sub}' cannot be run from the console")
                continue
            entry = COMMANDS_BY_NAME.get(sub)
            if entry is None:
                print(f"error: unknown subcommand '{sub}' (try `help`)")
                continue
            run_opts = dict(opts)
            run_opts["binary"] = state["binary"]
            env_extra = {"T2U_LAB_CHANNEL": state["channel"], "T2U_LAB_INTERFACE": state["interface"]}
            rc = run_command(run_opts, entry, rest[1:], echo_stream=echo_stream, env_extra=env_extra)
            if rc != 0:
                print(f"[exit {rc}]", file=sys.stderr)
        else:
            print(f"error: unknown console command '{cmd}' (commands: help, set, run, log, quit)")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        opts, rest = split_globals(argv)
    except LabError as exc:
        print(f"t2u-lab: {exc}", file=sys.stderr)
        print_usage(sys.stderr)
        return 2
    if opts["help"]:
        print_usage(sys.stdout)
        return 0
    if not rest:
        print_usage(sys.stderr)
        return 2
    cmd, args = rest[0], rest[1:]
    if cmd == "help":
        if args:
            if not print_command_help(args[0], sys.stdout, opts["binary"], scripts_dir_of(opts)):
                print(f"t2u-lab: unknown subcommand '{args[0]}'", file=sys.stderr)
                return 2
        else:
            print_usage(sys.stdout)
        return 0
    if cmd == "console":
        return with_session_log(opts, lambda: repl(opts))
    entry = COMMANDS_BY_NAME.get(cmd)
    if entry is None:
        print(f"t2u-lab: unknown subcommand '{cmd}' (try `help`)", file=sys.stderr)
        return 2
    return with_session_log(opts, lambda: run_command(opts, entry, args))


def with_session_log(opts, fn):
    logger = SessionLog()
    if opts.get("log") is not None:
        try:
            logger.open(opts["log"])
        except LabError as exc:
            print(f"t2u-lab: {exc}", file=sys.stderr)
            return 2
    opts["logger"] = logger
    try:
        return fn()
    finally:
        logger.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
