"""Manual broker DHCP test, or --ap FILE NEW_SSID CHANNEL for a bounded radio trial."""
import argparse
import array
import ctypes
import fcntl
import os
import pty
import termios
from pathlib import Path
import secrets
import select
import shlex
import socket
import string
import signal
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--ap", nargs=3, metavar=("FILE", "SSID", "CHANNEL"))
parser.add_argument("--seconds", type=int, default=0,
                    help="optional duration limit in seconds (default: 0 = run until Ctrl-C or exit)")
options = parser.parse_args()
if options.seconds < 0:
    parser.error("--seconds must be non-negative")
if options.ap:
    firmware, ssid, channel = options.ap
    # Transmit-capable channels: 2.4 GHz 1-13, UNII-1 36-48, UNII-3 149-165.
    def managed(value):
        number = int(value) if value.isdigit() else 0
        return (1 <= number <= 13 or (36 <= number <= 48 and number % 4 == 0)
                or (149 <= number <= 165 and number % 4 == 1))
    if (not Path(firmware).is_file() or not 1 <= len(ssid.encode()) <= 32
            or not managed(channel)):
        parser.error("AP requires a firmware file, 1..32-byte SSID and channel 1-13, 36-48 or 149-165")
driver_status = None
libc = ctypes.CDLL(None, use_errno=True)
libc.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
libc.getpeereid.restype = ctypes.c_int
script = '''on run argv
do shell script (item 1 of argv) with administrator privileges
end run'''

with tempfile.TemporaryDirectory(prefix="t2u-broker-", dir="/tmp") as directory:
    path = str(Path(directory) / "control")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        os.chmod(path, 0o600)
        listener.listen(1)
        listener.settimeout(120)
        shell = ["/bin/sh", str(root / "tests/probe-vmnet-lifecycle.sh"), "broker", path]
        command = shlex.join(shell)
        # Prefer an already-authorised sudo ticket: no GUI session is needed, so
        # this also works from a non-interactive shell. sudo -n fails at once
        # when no ticket exists and the administrator prompt below still applies.
        peer = None
        ticket = None
        # Two non-interactive lanes, both requiring prior set-up by the
        # operator: an existing sudo ticket, or SUDO_ASKPASS when configured.
        # Neither needs a GUI session. This host does not cache a ticket
        # without a TTY, so the askpass lane is the reliable one headless.
        lanes = [["-n"]] + ([["-A"]] if os.environ.get("SUDO_ASKPASS") else [])
        for lane in lanes:
            ticket = subprocess.Popen(["/usr/bin/sudo", *lane, *shell],
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            listener.settimeout(0.25)
            deadline = time.time() + 15
            while time.time() < deadline:
                try:
                    peer, _ = listener.accept()
                    break
                except (socket.timeout, TimeoutError):
                    if ticket.poll() is not None:
                        break
            if peer is not None:
                break
            ticket.wait()
        if peer is None:
            # Say why the quiet lane was abandoned; a silent fallback hides a
            # broken sudo ticket or a failing wrapper behind a GUI prompt.
            detail = ""
            try:
                detail = (ticket.stdout.read() or "").strip()[:200]
            except Exception:
                pass
            print(f"sudo lane unavailable (rc={ticket.returncode}) {detail}", flush=True)
        launcher = None
        if peer is None:
            launcher = subprocess.Popen(["/usr/bin/osascript", "-e", script, command],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        privileged = launcher if launcher is not None else ticket
        try:
            if peer is None:
                print("Waiting for local administrator authentication for bounded broker test", flush=True)
                listener.settimeout(120)
                peer, _ = listener.accept()
            with peer:
                peer.settimeout(10)
                uid, gid = ctypes.c_uint(), ctypes.c_uint()
                if libc.getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid)) or uid.value:
                    raise RuntimeError("Helper root identity check failed")
                if peer.recv(1) != b"5":
                    raise RuntimeError("Unexpected helper protocol")
                if options.ap:
                    # No Python timeout/O_NONBLOCK flag may leak into the driver's control FD.
                    peer.settimeout(None)
                    # The driver takes its new AP password from a TTY and refuses
                    # argv/env for it, so own a PTY here: the trial then runs
                    # unattended, and the generated password is printed so a
                    # phone can join.
                    # Lowercase and digits only: typed on a phone keyboard.
                    ap_password = "".join(secrets.choice(string.ascii_lowercase + string.digits)
                                          for _ in range(12))
                    master, slave = pty.openpty()
                    # readpassphrase opens /dev/tty, not stdin, and refuses without
                    # a controlling terminal. Passing the slave as stdio is not
                    # enough: the child must make it its controlling TTY.
                    def acquire_ctty(slave=slave):
                        os.setsid()
                        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
                    driver = subprocess.Popen([str(root / "build/t2u"), "ap-share-test",
                                               *options.ap, str(peer.fileno())],
                                              stdin=slave, stdout=slave, stderr=slave,
                                              pass_fds=(peer.fileno(),), close_fds=True,
                                              preexec_fn=acquire_ctty)
                    os.close(slave)
                    print(f"AP trial password: {ap_password}", flush=True)
                    seen = b""
                    fed = False
                    deadline = time.time() + options.seconds if options.seconds else None
                    try:
                        while deadline is None or time.time() < deadline:
                            ready, _, _ = select.select([master], [], [], 0.5)
                            if ready:
                                try:
                                    chunk = os.read(master, 4096)
                                except OSError:
                                    chunk = b""
                                if chunk:
                                    seen += chunk
                                    sys.stdout.write(chunk.decode("utf8", "replace"))
                                    sys.stdout.flush()
                                    if not fed and b"password" in seen.lower():
                                        os.write(master, ap_password.encode() + b"\n")
                                        fed = True
                                    continue
                            if driver.poll() is not None:
                                break
                    finally:
                        # Drain the tail before closing: a driver that fails early
                        # is exactly when its output matters most.
                        while True:
                            try:
                                chunk = os.read(master, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            seen += chunk
                            sys.stdout.write(chunk.decode("utf8", "replace"))
                            sys.stdout.flush()
                        if driver.poll() is None:
                            driver.send_signal(signal.SIGINT)
                            try:
                                driver.wait(timeout=12)
                            except subprocess.TimeoutExpired:
                                driver.kill()
                                driver.wait(timeout=5)
                        os.close(master)
                        driver_status = driver.returncode
                        print(f"driver exited {driver_status}", flush=True)
                        # Closing control also triggers broker cleanup; the driver
                        # may already have closed its end, so this must never raise.
                        try:
                            peer.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                else:
                    mac = bytearray(os.urandom(6)); mac[0] = (mac[0] | 2) & 0xfe
                    peer.sendall(mac)
                    data, ancillary, flags, _ = peer.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
                    descriptors = array.array("i")
                    for level, kind, payload in ancillary:
                        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                            descriptors.frombytes(payload)
                    try:
                        if data != b"R" or flags or len(descriptors) != 1:
                            raise RuntimeError("Invalid packet descriptor handoff")
                        result = subprocess.run([str(root / "build/probe-vmnet-dhcp"), "--packet-socket",
                                                 str(descriptors[0]), mac.hex()],
                                                pass_fds=descriptors, timeout=20)
                        if result.returncode:
                            raise RuntimeError("Broker DHCP/DNS exchange failed")
                    finally:
                        for descriptor in descriptors:
                            os.close(descriptor)
                        peer.shutdown(socket.SHUT_WR)
                    if peer.recv(1) != b"C":
                        raise RuntimeError("Native interface cleanup failed")
            output, _ = privileged.communicate(timeout=15)
            print(output, end="", flush=True)
            if privileged.returncode:
                raise RuntimeError("Host restoration wrapper failed")
            if options.ap:
                print(f"AP trial exited{driver_status}; host cleanup succeeded; peer internet not proven", flush=True)
            else:
                print("PASS: unprivileged client DHCP and DNS through authenticated broker and host cleanup", flush=True)
        finally:
            if privileged.poll() is None:
                # Closing control triggers cleanup; leave enough time for bounded native stop.
                try:
                    output, _ = privileged.communicate(timeout=20)
                    print(output, end="", flush=True)
                except subprocess.TimeoutExpired:
                    privileged.terminate()
                    try:
                        privileged.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        privileged.kill()
                        privileged.communicate(timeout=5)
                    print("Launcher terminated; native cleanup remains unconfirmed", flush=True)
                    raise

if driver_status:
    raise SystemExit(driver_status)
