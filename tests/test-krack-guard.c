// Offline KRACK key-reinstallation guard proof. No USB, sockets or hardware.
//
// Includes the production driver translation unit so the static guards and
// their existing self-tests run against the real code:
//   - pairwiseOverlapSelftest(): the wpaKey() install callback treats an
//     identical pairwise key as a no-op (state and RX/TX PN counters stay
//     unchanged), refuses rollback to the previous key, and bounds old-key
//     receive overlap after a legitimate rekey.
//   - wpaSelftest(): the station 4-way/rekey path, including
//     pairwiseHandshakeSelftest(), which proves a retransmitted M3 installs the
//     PTK exactly once (keyInstalls == installs + 1 with the same key) and a
//     replayed EAPOL frame with the same replay counter is dropped.
#define main driverMain
#include "../src/t2u.c"
#undef main
#include <assert.h>

int main(void) {
  // Install-layer guard first (self-contained, no eloop state).
  assert(pairwiseOverlapSelftest() == 0);
  // Full station handshake/rekey state machine, including M3 retry and replay.
  assert(wpaSelftest() == 0);
  puts("PASS: KRACK guard: identical-key reinstall is a no-op, rollback refused, M3 retry/replay installs once");
  return 0;
}
