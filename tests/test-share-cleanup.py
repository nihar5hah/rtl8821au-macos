"""Offline regression: a failed restoration must not suppress the other family."""
from pathlib import Path
import subprocess
import unittest
from itertools import product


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


if __name__ == "__main__":
    unittest.main()
