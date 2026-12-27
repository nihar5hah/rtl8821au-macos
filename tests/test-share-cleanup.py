"""Offline regression: a failed restoration must not suppress the other family."""
from pathlib import Path
import os
import signal
import subprocess
import tempfile
import time
import unittest
from itertools import product


def make_launcher_harness(tmp_dir: Path, helper_body: str, sysctl_log: Path | None = None,
                          fail_family: str = "", fail_phase: str = "",
                          baselines: tuple[int, int] = (0, 0)) -> tuple[Path, Path, Path]:
    source = (Path(__file__).resolve().parent.parent / "scripts" / "t2u-share-launcher.sh").read_text()
    helper = tmp_dir / "fake-share-test"
    helper.write_text("#!/bin/sh\n" + helper_body)
    helper.chmod(0o755)
    lockfile = tmp_dir / "launcher.lock"
    state = tmp_dir / "sysctl.state"
    state.write_text(f"{baselines[0]} {baselines[1]}\n")
    log_path = sysctl_log if sysctl_log is not None else (tmp_dir / "events.log")

    stub = f'''fake_id() {{ echo 0; }}
fake_sysctl() {{
  read v4 v6 < "{state}"
  if [ "$1" = -n ]; then
    echo "READ $2" >> "{log_path}"
    if [ "$2" = "{fail_family}" ] && [ "{fail_phase}" = read ] && [ -f "{tmp_dir}/in_cleanup" ]; then
      return 1
    fi
    if [ "$2" = net.inet.ip.forwarding ]; then
      if [ "$2" = "{fail_family}" ] && [ "{fail_phase}" = verify ] && [ -f "{tmp_dir}/in_cleanup" ]; then
        echo 1
      else
        echo "$v4"
      fi
    else
      if [ "$2" = "{fail_family}" ] && [ "{fail_phase}" = verify ] && [ -f "{tmp_dir}/in_cleanup" ]; then
        echo 1
      else
        echo "$v6"
      fi
    fi
    return 0
  fi
  key="${{2%%=*}}"
  val="${{2#*=}}"
  echo "WRITE $key=$val" >> "{log_path}"
  if [ "$key" = "{fail_family}" ] && [ "{fail_phase}" = write ] && [ -f "{tmp_dir}/in_cleanup" ]; then
    return 1
  fi
  if [ "$key" = net.inet.ip.forwarding ]; then
    echo "$val $v6" > "{state}"
  else
    echo "$v4 $val" > "{state}"
  fi
  return 0
}}
'''
    patched = source.replace("/usr/bin/id", "fake_id")
    patched = patched.replace("/usr/sbin/sysctl", "fake_sysctl")
    patched = patched.replace("/Library/Application Support/T2UWiFi/t2u-share-test", str(helper))
    patched = patched.replace("/var/run/t2u-share-launcher.lock", str(lockfile))
    # Remove the original shebang line so our stub defines functions first.
    body_lines = patched.splitlines()
    if body_lines and body_lines[0].startswith("#!"):
        body_lines = body_lines[1:]
    launcher = tmp_dir / "launcher.sh"
    launcher.write_text("#!/bin/sh\n" + stub + "\n".join(body_lines) + "\n")
    launcher.chmod(0o755)
    return launcher, lockfile, log_path


class CleanupTest(unittest.TestCase):
    def test_both_families_attempted_on_failure(self):
        source = (Path(__file__).with_name("probe-vmnet-lifecycle.sh")).read_text()
        cleanup = source[source.index("restore() {"):source.index("trap cleanup EXIT")]
        # Substitute only the privileged primitive; execute the real cleanup flow.
        cleanup = cleanup.replace("/usr/sbin/sysctl", "fake_sysctl")
        for failed, phase in product(("net.inet.ip.forwarding", "net.inet6.ip6.forwarding"),
                                     ("read", "write", "verify")):
            with self.subTest(failed=failed, phase=phase):
                stub = '''fake_sysctl() {
  echo "ATTEMPT $2" >&2
  if [ "${2%%=*}" = "$failed" ]; then
    if [ "$1" = -n ]; then
      [ "$phase" != read ] || return 1
      echo 1
    else
      [ "$phase" != write ] || return 1
    fi
    return 0
  fi
  echo 0
}
'''
                result = subprocess.run(["/bin/sh"], input=stub + cleanup +
                    f'failed={failed}\nphase={phase}\nbaseline=0\nbaseline6=0\ncleanup\n',
                    text=True, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertIn("ATTEMPT net.inet.ip.forwarding", result.stderr)
                self.assertIn("ATTEMPT net.inet6.ip6.forwarding", result.stderr)


class LauncherTest(unittest.TestCase):
    def test_rejects_bad_paths_and_args(self):
        with tempfile.TemporaryDirectory() as td:
            launcher, _, _ = make_launcher_harness(Path(td), "exit 0\n")
            bad_invocations = [
                [],
                ["/tmp/other/control"],
                ["/tmp/t2u-share./control"],
                ["/tmp/t2u-broker-/control"],
                ["/tmp/t2u-share.abc/sub/control"],
                ["/tmp/t2u-broker-abc/sub/control"],
                ["/tmp/t2u-broker-abc/a/b/control"],
                ["/tmp/t2u-share.abc/../t2u-share.xyz/control"],
                ["/tmp/t2u-share.a b/control"],
                ["/tmp/t2u-share.a\tb/control"],
                ["/tmp/t2u-share.a\nb/control"],
                ["/tmp/t2u-share.abc/control", "--bogus"],
                ["/tmp/t2u-share.abc/control", "--no-ipv6", "extra"],
            ]
            for args in bad_invocations:
                with self.subTest(args=args):
                    res = subprocess.run(["/bin/sh", str(launcher), *args],
                                         text=True, capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 2, msg=res.stderr)

    def test_no_ipv6_passthrough(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            args_log = tmp / "args.log"
            launcher, _, _ = make_launcher_harness(
                tmp, f'printf "%s\\n" "$@" > "{args_log}"\nexit 0\n')
            res = subprocess.run(
                ["/bin/sh", str(launcher), "/tmp/t2u-share.abc123/control", "--no-ipv6"],
                text=True, capture_output=True, timeout=3)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(args_log.read_text().splitlines(),
                             ["/tmp/t2u-share.abc123/control", "--no-ipv6"])

    def test_signal_forwarding_waits_before_restore(self):
        for sig, expected_rc in ((signal.SIGTERM, 143), (signal.SIGINT, 130), (signal.SIGHUP, 129)):
            with self.subTest(sig=sig.name):
                with tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    events = tmp / "events.log"
                    ready = tmp / "ready"
                    helper_body = f'''trap 'echo CHILD_TERM >> "{events}"; sleep 0.15; echo CHILD_DONE >> "{events}"; exit 0' TERM
echo READY > "{ready}"
while :; do sleep 0.05; done
'''
                    launcher, _, _ = make_launcher_harness(
                        tmp, helper_body, sysctl_log=events, baselines=(0, 0))
                    def reset_signals():
                        for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                            signal.signal(s, signal.SIG_DFL)
                    proc = subprocess.Popen(["/bin/sh", str(launcher), "/tmp/t2u-share.sig1/control"],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            text=True, preexec_fn=reset_signals)
                    try:
                        deadline = time.monotonic() + 3.0
                        while not ready.exists() and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(ready.exists(), "helper did not become ready")
                        proc.send_signal(sig)
                        _, stderr = proc.communicate(timeout=5)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.communicate()
                    self.assertEqual(proc.returncode, expected_rc, msg=stderr)
                    lines = events.read_text().splitlines()
                    self.assertIn("CHILD_TERM", lines)
                    self.assertIn("CHILD_DONE", lines)
                    done_idx = lines.index("CHILD_DONE")
                    self.assertIn("WRITE net.inet.ip.forwarding=0", lines[done_idx + 1:])
                    self.assertIn("WRITE net.inet6.ip6.forwarding=0", lines[done_idx + 1:])

    def test_exclusive_lock_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ready = tmp / "ready"
            release = tmp / "release"
            helper_body = f'''echo READY > "{ready}"
while [ ! -f "{release}" ]; do sleep 0.05; done
exit 0
'''
            launcher, lockfile, _ = make_launcher_harness(tmp, helper_body)
            first = subprocess.Popen(["/bin/sh", str(launcher), "/tmp/t2u-share.lock1/control"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + 3.0
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists())
            second = subprocess.run(["/bin/sh", str(launcher), "/tmp/t2u-share.lock2/control"],
                                    text=True, capture_output=True, timeout=3)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("already running", second.stderr)
            release.write_text("go\n")
            _, err1 = first.communicate(timeout=5)
            self.assertEqual(first.returncode, 0, msg=err1)
            third = subprocess.run(["/bin/sh", str(launcher), "/tmp/t2u-share.lock3/control"],
                                   text=True, capture_output=True, timeout=3)
            self.assertEqual(third.returncode, 0, msg=third.stderr)
            lockfile.unlink()
            os.symlink(tmp / "target", lockfile)
            symlink_res = subprocess.run(["/bin/sh", str(launcher), "/tmp/t2u-share.lock4/control"],
                                         text=True, capture_output=True, timeout=3)
            self.assertNotEqual(symlink_res.returncode, 0)
            self.assertIn("symlink", symlink_res.stderr)

    def test_launcher_cleanup_attempts_both_families(self):
        for failed, phase in product(("net.inet.ip.forwarding", "net.inet6.ip6.forwarding"),
                                     ("read", "write", "verify")):
            with self.subTest(failed=failed, phase=phase):
                with tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    events = tmp / "events.log"
                    launcher, _, _ = make_launcher_harness(
                        tmp, f'touch "{tmp}/in_cleanup"\nexit 0\n', sysctl_log=events,
                        fail_family=failed, fail_phase=phase, baselines=(0, 0))
                    res = subprocess.run(["/bin/sh", str(launcher), "/tmp/t2u-share.cln1/control"],
                                         text=True, capture_output=True, timeout=3)
                    lines = events.read_text().splitlines()
                    read_after_writes = lines[lines.index("WRITE net.inet6.ip6.forwarding=1") + 1:]
                    self.assertIn("READ net.inet.ip.forwarding", read_after_writes)
                    self.assertIn("READ net.inet6.ip6.forwarding", read_after_writes)
                    self.assertEqual(res.returncode, 1)


if __name__ == "__main__":
    unittest.main()
