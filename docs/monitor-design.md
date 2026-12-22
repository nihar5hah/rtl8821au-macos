# Passive monitor mode — first milestone

## Phase 1 read-only audit, 2026-12-22

- Hardware facts verified on `2357:0120` (no TX/sudo): USB 2.0 High-Speed
  (`bcdUSB=0x0210`, `speed=3`, behind `USB2.1 Hub@01100000`), 6 endpoints
  (`0x84/05/06/87/08/09`). BOS advertises SuperSpeed bits, but
  `references/rtw88/usb.c:1194-1208` excludes `8821A` from USB 3 mode switching.
  `SYS_CFG1[0x00f0]=0x04412535`, `CHIP_VER=2` (C-cut), `rf_board_option=0x09`
  (`regd=1`, no BT) -> Wi-Fi-only **RTL8811AU**, 1T1R.
- Live passive tests passed (15 consecutive open/init/power-down cycles clean,
  adapter left `MCUFWDL=0x00070600`): `scan` covers all 38 channels (no
  RSSI/noise output); `monitor` passed ch1/20, ch36/20/40/80, ch149/80, pipe
  `-`, and `capture-sweep.py` ch1,36. All captures saw 0 HT / 0 VHT frames.
- Closed 2026-12-22 (see README, Monitor capture): Radiotap TSFT, signal on
  bad-FCS frames, true 20 MHz sub-channel at 40/80 MHz, and 40/80 MHz on DFS blocks.
- Passive gaps noted for Phase 2A/2B: monitor skips the 80 MHz VDF calibration
  path (`references/rtw88/rtw8821a.c:409`), so 1SS VHT passive capture is
  **unqualified** rather than proven purely hardware-limited; 40/80 MHz
  captures omit center-freq/width metadata for legacy-rate frames; `bad_fcs`
  frames omit dBm signal and noise is never populated; signal bound mismatch
  (`-110..19` in `t2u.c:1564` vs `-110..17` in `verify-monitor.py:55`); pre-USB
  monitor errors print `LIBUSB_ERROR_IO`; no `--help` exit-0 path.
- AP & sharing defects queued for Phase 2A: `apBeacon()` writes `ap->channel`
  into ERP IE 42 (`src/t2u.c:1145`); bad Assoc Req exits `apRadioTest()`
  (`src/t2u.c:7211-7228`); dual EAPOL in one RX batch fails `apSessionQueue()`
  (`src/t2u.c:7230,1395`); `apRadioTest()` client-latch / missing ReassocReq /
  repeat-Auth reset (`src/t2u.c:7081,7206-7228`); `apEncrypt()` uses BE queue
  0 instead of HIQ 17 for BMC (`src/t2u.c:2034-2036`); `probe-share-broker.py:130`
  deadline is 660 s vs `share-helper.c:177` 180 s setup + 600 s trial;
  `share-helper.c:106` polls 1 RX packet per 10 ms without event callbacks;
  planned 600 s expiry returns `result=1`/`'E'` instead of `'C'`.

## macOS 27 milestones, 2026-10-24 to 2026-10-25

- **Raw unicast injection verified live (2026-10-24):** 43-byte data MPDU to
  channel-44 AP at legacy rate 6 Mbps returned `requested=1 firmware_acked=1`.
  Application-level payload delivery remains unverified.
- **Real macOS client AP data verified (2026-10-24):** built-in `en0` joined
  `T2U-DN-TEST`, got `192.168.77.2/24` via DHCP, and received an authenticated
  ICMP reply from `192.168.77.1`.
- **AP sharing broker & macOS 27 forwarding fix (2026-10-24 to 2026-10-25):**
  `ap-share-test` trial window extended to 600 s (`share-helper.c:76,177-178`).
  `probe-share-broker.py` allocates a PTY with controlling terminal
  (`TIOCSCTTY`) for `readpassphrase`, tries `sudo -n` / `sudo -A` before
  `osascript`, and prints a generated 12-char AP password. Live radio handoff
  reached `AP sharing packet socket ready` (`fd=6`) ~0.5 s after auth. On
  macOS 27, `vmnet` shared mode no longer enabled `net.inet.ip.forwarding`;
  `tests/probe-vmnet-lifecycle.sh` now enables it for broker/dhcp runs and
  restores the baseline in its `EXIT` trap. Standalone broker probe now answers
  ARP, retries gateway DNS, and queries `youtube.com` (network drops
  `example.com`); NAT DNS passed and forwarding returned to `0`. End-to-end
  client internet delivery through the AP still needs a second device (iPhone).

## AP sharing integration, 2026-09-19

Added launcher-only ap-share-test FILE SSID CHANNEL CONTROL_FD. The existing
Python broker launcher accepts --ap FILE SSID CHANNEL, authenticates root and
consumes greeting4, then passes a blocking control socket to the unprivileged
driver. Root waits up to120s for the admitted MAC before creating any network.
The driver starts the native packet path only after WPA authorization, receives
a validated datagram fd, bridges CCMP-verified SNAP to Ethernet and Ethernet
back to CCMP with the native source MAC preserved. Local DHCP is bypassed in
this mode. Disconnect/key failure/helper failure/120s deadline stop the bounded
session; native cleanup ack and subsequent launcher host restoration are separate.
Existing ap-local behavior stays unchanged. No service or persistent install.

Normal/sanitized authenticator tests cover conversion/bounds/EtherTypes, encrypted
reply and authorization gates, descriptor handoff, wrong marker/type rejection,
idempotence and close/ack. CLI12tests passed. AP-loop scenario15 exercises actual
WPA admission then SCM_RIGHTS handoff, native-side ARP exchange with non-BSSID
destination/source, radio CCMP reply, explicit disconnect and no forwarding of
a stale encrypted frame later in that RX batch. Both normal and sanitizer
AP-loop runs passed. The initial fixture preinstalled a packet fd before WPA;
the driver's admission guard rejected it. The corrected fixture performs the
real post-WPA handoff. Full make check run81742 passed, including static analysis.
Independent integration review23091 found a datagram-close/native-reply race and
two setup/trial timeout budgeting issues. Fixed: packet fd survives until native
stop ack; root accepts AP-ready'S' before starting the120s join deadline, with
a separate180s setup window; launcher permits180+120+30s setup/trial/teardown.
Protocol marker cannot collide with a unicast MAC's first octet. Regression
tests cover a late packet during cleanup, repeated native traffic at EOF and
direct/AP-ready pinning with short-message rejection. Updated authenticator,
broker and actual AP-loop tests passed in normal and sanitizer builds (63140).
Live adapter probe also passed USB transport. Radio-sharing trial24174 was
launched on channel1 with the established isolated test SSID. Run24174 exited1
after the120s accept deadline and20s launcher grace period: administrator
authentication never reached the helper connection. Launcher was terminated
and reaped; no AP startup, WPA attempt or radio sharing occurred. Subsequent
checks found no driver/broker process, the temporary socket directory removed,
and the entry forwarding/default-route/DNS state unchanged. This is an
authentication/availability blocker, not a failed Wi-Fi sharing result. Do not
spawn repeated authorization dialogs without a user-ready signal.
Entry IPv4 forwarding0, IPv6 forwarding1, en0 gateway10.103.10.129,
DNS hash f6634f4c3e8ae897fb56ea08431da71426d39231f559b52737ee6907599bdb1d.
Post-review-fix full make check53369 also passed, including normal/sanitized
tests, CLI checks, broker cleanup regression and static analysis. No remaining
test/review job or active AP trial is pending. The live admin/iPhone availability
blocker persisted across three goal turns; resume only on a user-ready signal.
This is not full-driver completion: radio sharing, advanced monitor reception,
controlled injection and remaining reliability/performance qualifications still
need the appropriate live evidence.
Live radio sharing is not yet verified; concurrent host-sharing changes and
power-save/reconnect/throughput remain outside this bounded implementation.

## Bounded sharing broker implementation, 2026-09-19

src/share-helper.c now implements the next packet boundary, built explicitly as
build/t2u-share-test (not installed or enabled in normal AP commands). It checks
the private control socket owner and peer UID, pins one client MAC, and sends an
AF_UNIX datagram descriptor using SCM_RIGHTS. Ethernet source/destination,
14..1514-byte length and IPv4/ARP EtherTypes are checked; no Wi-Fi keys or frame
decryption enter the root helper. EOF, malformed client traffic, cancellation
or120s deadline stops the native interface. src/vmnet-session.h is the existing
native lifecycle shared with the probes. The outer restoration wrapper remains
required; its no-concurrent-sharing-changes limitation is not solved by this
broker. Native cleanup acknowledgement is not host-restoration acknowledgement.

Normal and ASan/UBSan test-share-broker checks passed: actual descriptor passing,
duplex packets via a stub native service, control EOF, oversized frames and
wrong source MAC fail-closed. The first5000-byte fixture was rejected by the
OS send boundary; a1515-byte fixture exercises the broker's own limit instead.
Static analysis of share-helper passed. Live tests/probe-share-broker.py will
reuse the production DHCP codec as an unprivileged client through the root
broker. Independent review79329 completed with three validated harness issues:
an IPv4 cleanup error skipped IPv6 restoration, a final launcher timeout did
not reap osascript, and Python -O removed runtime assertions. All three were
fixed: both restorations are independently attempted, launcher termination is
bounded with cleanup uncertainty reported, and protocol/results use explicit
exceptions. The new offline cleanup regression injects failures in each family
and verifies both are attempted. Normal/sanitized broker checks still pass.
Review found no independently actionable over-engineering. Live broker run45750
passed under Python -O: unprivileged DHCP OFFER and ACK validated through the
authenticated root broker; native cleanup acknowledgement received; launcher
exited0 after restoring IPv4 forwarding0 and preserving IPv6 forwarding1.
Independent host checks confirmed the same default route and DNS hash.
No broker/client process remained. This qualifies the privilege-separated
Ethernet path, not AP radio integration or internet delivery to the iPhone.
The cleanup regression also covers read, write and verification failures for
each forwarding family (six scenarios), always attempting the other family.

## Hotspot sharing preflight, 2026-09-19

User authorized temporary privileged networking with cleanup, but no ZOLO
portal login. Prefer native vmnet shared networking over custom PF/global
forwarding management. First qualify its start/stop lifecycle with the manual
tests/probe-vmnet.c probe (macOS26); compilation and static analysis pass.
Live run48295 returned VMNET_SUCCESS(1000) for both start and stop, MTU1500,
max Ethernet packet1514, reported subnet192.168.2.1/mask255.255.255.0.
However, net.inet.ip.forwarding remained1 after process exit (baseline0).
Explicit authorized cleanup run37255 restored0, verified independently.
Default route en0/gateway10.103.10.129 and DNS hash remained unchanged.
Thus native interface stop is NOT sufficient to restore host networking.
Manual tests/probe-vmnet-lifecycle.sh now snapshots and restores forwarding,
including failure exits, and verifies the result. Live retry10540 passed:
native stop again left forwarding1, wrapper restored0, IPv6 entry value1 was
preserved. Independent route/DNS/forwarding checks matched the entry state.
Shell syntax validation passed. It requires no
concurrent sharing changes and is not a production cleanup/concurrency design.
IPv6 forwarding was subsequently observed as1, with no pre-first-probe baseline
available. Its cause is unknown; do not assume vmnet changed it or reset it.
The retry wrapper preserves its entry value as well as IPv4 forwarding.

Next bounded preflight uses tests/probe-vmnet-dhcp.c with the existing production
DHCP encoder/decoder (no new protocol implementation). It exchanges Ethernet
DISCOVER/OFFER/REQUEST/ACK inside the private vmnet network, requires matching
transaction/client/server/address and usable IPv4 lease/router/DNS, with3s
per-stage receive deadlines. No USB, external traffic or internet proof.
Build with make build/probe-vmnet-dhcp; run through the authorized lifecycle
wrapper with argument dhcp. Compilation and non-root rejection passed. Live
run13368 passed both OFFER and ACK validation, native stop succeeded, wrapper
restored IPv4 forwarding0 and preserved IPv6 forwarding1. Existing AP commands
unchanged. This verifies real native-service Ethernet packet exchange, not
AP-to-service integration or end-to-end internet sharing.

Integration boundary: existing tunnel helper passes an actual utun descriptor;
vmnet exposes vmnet_read/write rather than a transferable packet descriptor.
Do not treat a vmnet handle as an fd or run the Wi-Fi parser as root. The next
implementation needs an authenticated bounded Ethernet broker in the temporary
helper, with source-peer/EtherType/length checks and cleanup on EOF. The existing
private Unix socket, root-peer check and descriptor-passing pattern can carry a
datagram socket endpoint; AP keys and frame decryption stay in the driver.
The lifecycle-only probe sends no packets, disables NAT66/router advertisements, requests
interface isolation and lets vmnet select the IPv4 subnet. It does not alter
the existing AP commands. A timeout explicitly does not prove cleanup.

Before production integration, account for forwarding ownership and concurrent
network services; never blindly reset a setting another service now needs.
Then use a temporary authenticated local helper for
Ethernet exchange with the single WPA-authorized peer. Reuse AP CCMP and
admission checks; never forward before authorization. Native DHCP replaces
the local-only responder in sharing mode. Bound frame lengths, allowed
EtherTypes (IPv4/ARP), peer identity and queue depth; drop stale traffic across
disconnects. Validate with the iPhone as AP client, not as the Mac's upstream.
Do not claim internet sharing until DHCP, bidirectional traffic, reconnect and
cleanup are observed live. No default-route/DNS changes or persistent service.

## Live5GHz AP join/rejoin, 2026-09-19

Run57546 used ap-local channel36 with the same isolated test SSID/password.
The driver logged WPA authorization, explicit disconnect with key/lease cleanup,
then a second WPA authorization in the same process. User confirmed Joined both
times. Agent stopped the resolved PID91569 with SIGINT; normal LED-off/radio
shutdown completed, exit1/INTERRUPTED as expected. Mac en0 gateway and DNS hash
stayed unchanged. RX IQ did not converge, so prior correction was retained.
This supersedes the earlier unobserved channel36 retry timeout for association
qualification. It establishes dual-band join/rejoin, not throughput, final
local-reply receipt, internet forwarding, or long-duration reliability.

## Explicit-disconnect AP rejoin, 2026-09-19

Live run76269: iPhone first WPA authorization, explicit disconnect with
keys/lease cleanup, then second WPA authorization all occurred in one running
ap-local process. User independently reported Joined both times. Another
disconnect was observed afterward. No claim of repeated DHCP/local-reply
receipt is made from authorization logs alone. Agent then sent SIGINT to
the resolved driver PID89044; LED-off/power-down completed normally with
expected exit1/INTERRUPTED. The wrapper's intentional_stop=False reflects that
the signal came from the agent, not its deadline, and is not a failed cleanup.
Mac en0 gateway and DNS hash remained unchanged. Full check38127 passed.
Independent review52235 completed with no actionable lifecycle/security or
Ponytail findings (report .agent-artifacts/review/ap-explicit-rejoin-review.md).

Design and implementation: ap-local now reuses stopApSession/startApSession
after an addressed, unprotected deauth/disassociation from the admitted client
(PMF is not negotiated). Old admission, WPA keys, association IE and lease are
erased before starting a fresh authenticator. Remaining packets in the same
RX batch are discarded. AP radio/beacon remain active; no driver restart or
OS network change is required. The existing bounded ap-test still terminates
on disconnect. Silent loss, open-auth restart without a disconnect, rekey
recovery, multiple clients and sleeping-client buffering remain unfinished.

Actual AP-loop scenario14 failed before implementation and subsequently
completed two WPA/DHCP/local-data sessions separated by explicit disconnect.
It also checks a different pairwise key in the second session and appends old
encrypted data behind the disconnect to check the stale RX-batch boundary.
Those data/key assertions are simulation evidence; the live leave/rejoin
authorization milestone is separately recorded above.

## Own-Mac traffic without hotspot switching, 2026-09-19

Follow-up metadata-only inspection: the24 valid non-null data MPDUs were
80..1039bytes long;23 were FromDS and one82-byte frame was ToDS. All were
protected. None is a full-size frame containing the generated1400-byte ping
payload. No decryption or payload identity inference was performed. Therefore
this test does not demonstrate capture of the generated ping packets, despite
successful host ping replies. The RX rate field (w3 bits0..6), bandwidth field
(w4 bits4..5), HT base12 and VHT base44 match bundled rtw88 definitions; this
limited comparison found no classification mismatch, not proof of RF setup.
Keep controlled PHY/stream compatibility and monitor configuration as unresolved
causes. Repeating this same uncontrolled-rate test will not resolve them.

User ruled out keeping the laptop connected to the phone hotspot. Run78694
used the existing own-interface capture helper on en0, channel149/80, with
40 ordinary1400-byte gateway pings at0.5-second intervals (39 replies).
The30-second capture saved35498 frames,35496 with valid FCS, including24 valid
non-null data payloads. All qualifying payloads were legacy20MHz; separate
HT and VHT payload verifiers failed with no qualifying frames. This verifies
basic passive own-Mac data capture but does not qualify high-speed reception
or identify why HT/VHT payloads are missing. No driver fix is inferred from
this sample. Capture:
/var/folders/cj/yhw200_x3y97zfdx55pjvzdh0000gn/T/t2u-own-traffic.idl2q_7i/capture/cycle-01-channel-149.pcap
Radio shutdown completed; default en0 gateway10.103.10.129 and DNS hash stayed
unchanged. No hotspot switch, portal interaction or raw injection occurred.

## Mac-to-iPhone traffic-test attempt, 2026-09-19

User explicitly authorized temporarily moving the Mac from ZOLO to the owned
iPhone hotspot for capture, then restoring ZOLO. The saved-credential
networksetup join reported network not found; immediate restoration reported
failure and briefly had no default route. The Mac subsequently rejoined ZOLO,
confirmed by System Settings and its10.103.10.129 gateway on en0.
A native Settings Connect action briefly showed the iPhone connected but then
fell back to ZOLO; no hotspot DHCP address/default route was established.
No traffic generator or USB capture was started. Do not count the transient
UI label as a successful hotspot join or claim HT/VHT traffic qualification.
Final DNS hash f6634f4c3e8ae897fb56ea08431da71426d39231f559b52737ee6907599bdb1d
matches this turn's pretest baseline. The remaining test dependency is a stable
Mac or other client connection to the owned hotspot, not further offline checks.

## Owned iPhone hotspot discovery and capture, 2026-09-18

After the user enabled their hotspot and requested a retry, exact-SSID passive
scan99418 decoded Nihar's iPhone (SSID uses UTF-8 right apostrophe), channel149,
HT/VHT advertisements and RSN. Earlier scans had missed it; no receive-code fix
was made and the reason for intermittent visibility is not established.
Run47311 then captured184 management frames with the radio configured149/80,
center155, restricted by the observed hotspot BSSID. No data/control frames or
HT/VHT payloads were captured. This proves owned-peer visibility and filtered
capture, not80MHz data reception. Capture is at
/tmp/t2u-iphone-live.yyhPXN/hotspot-80.pcap. Radio powered down normally afterward.
The current raw-injection command accepts only channels1/36; no injection was
attempted on149. The Mac stayed on its existing en0 route with unchanged DNS.

## Foreground local AP mode, 2026-09-18

Live persistence run70631 subsequently stayed alive past125seconds from the
AP-start message (past the former120-second deadline), then was intentionally
stopped at135seconds. LED-off and radio shutdown completed; no forced kill.
An independent CoreWLAN scan earlier in the run found the SSID on channel1.
No station authorization was observed, so this verifies deadline removal and
startup visibility, not sustained client traffic or late-run beacon reception.
The default route remained en0 and the DNS hash was unchanged. Full make check
run57986 passed after the local-mode change, including sanitizer and analyzer
checks. No driver or test process was left running after these checks.

Design: preserve bounded ap-test for reproducible hardware qualification, and
reuse its existing WPA/DHCP/local-data loop for ap-local. A separate service or
new networking dependency is unnecessary. Only the test deadline and one-reply
exit are disabled in local mode; transport, crypto, lease, disconnect, failure
and cleanup checks remain shared. No OS routes/DNS or forwarding are changed.
The command remains single-client and stops on session failure; automatic
rejoin/rekey, power-save buffering and internet sharing are unfinished.

The real-loop fake-USB test authenticates, obtains DHCP and decrypts two local
replies before cancellation in local mode. Existing bounded-mode same-batch
and failure scenarios remain intact; CLI validation covers both commands.
Normal and sanitizer checks exercise this software path. This is not evidence
of sustained real-client operation. The user's temporary test password is used
only by test orchestration, never hardcoded into the executable.

Verification: normal/sanitized AP-loop scenarios and11 CLI tests passed
(run77093). Live run43159 started ap-local on channel1, remained running for
the8-second startup check, then intentionally received SIGINT and completed
LED-off/radio power-down without forced kill. Driver exit1/INTERRUPTED was
expected for that stop. No client joined during this startup-only check;
it does not qualify long-duration operation or repeated real-client traffic.

## iPhone AP join verified, 2026-09-18

Follow-up channel36 run31555 started normally but reached the120-second limit
without station authorization (exit1, LIBUSB_ERROR_TIMEOUT). No iPhone retry
result was received during this attempt, so this does not establish the cause
or disprove5GHz association support. LED-off/power-down completed normally;
en0 remained the default route and the DNS hash stayed unchanged. Channel36
client association remains unverified; do not repeat attempts without a peer.

The user supplied the iPhone and confirmed joining T2U-iPhone-Test after a
targeted authentication-parser fix. The failing live request was Open System
algorithm0/transaction1/status0, length55, flags0, fragment0: the old exact
30-byte requirement rejected its 25 optional bytes before WPA. The parser now
accepts well-formed optional IEs using the existing IE parser, retaining all
authentication/header checks and rejecting truncated IEs. A synthetic 55-byte
regression failed before the fix and passed afterward; no private IE payload
was retained. The real AP-loop simulation also sends optional authentication IEs.

Live run31824 completed WPA M1-M4, authorized the iPhone, transmitted DHCP ACK,
received an authenticated local request and transmitted its reply, then exited0
and powered down normally. The user independently reported Joined. Receipt of
the final reply is not independently proven. This is a bounded single-client
local AP test, not a persistent or internet-sharing hotspot. Temporary join
diagnostics were removed. Use the user's chosen test password only for this
isolated test network; the executable still prompts rather than hardcoding it.

## Priority hardware-validation dependency, 2026-09-18

After dual-band AP discovery, the next end-to-end AP gate is an independent
client authenticating, obtaining its lease and receiving local traffic. The
user had identified an iPhone but had not yet answered the readiness request
at this earlier checkpoint (superseded by the successful live join above).
The Mac's built-in interface must retain its current connection/default route;
it was used for discovery only and is not a substitute association test peer.
Injection likewise still lacks the user's identified owned test-peer SSID;
the shared ZOLO network is not an injection target. Passive HT/VHT qualification
needs known transmitted frames, not merely a missing-frame assertion on a
traffic sample of unknown rate/spatial-stream composition.

Current verification: full suite83706 exit0, all22 capture-script tests rerun
successfully, live own-Mac capture and own-interface convenience path verified,
AP discovery on channels1/36 verified. These do not establish full-driver or
hotspot completion. No review/check process is left running from these steps.
Do not substitute additional software-only passes for the controlled-peer gate,
and do not change routes, portal state or permissions to bypass that dependency.

## Physical AP discovery on both bands, 2026-09-18

The Mac's independent built-in Wi-Fi performed directed CoreWLAN scans for
uniquely named temporary USB test APs, without joining them. Native cached scan
results exposed some SSIDs but no BSSIDs; this test did not request permissions
or bypass redaction. Random temporary PSKs existed only in process memory and
were supplied to the driver's private PTY prompt after confirming ECHO was off.
No credentials were logged, stored or passed in argv.

Channel1 run74259: one exact SSID match, channel1, RSSI-14dBm. TX IQ=(504,0)
readback passed; RX samples did not converge, so prior RX correction remained.
Channel36 run37135: one exact SSID match, channel36, RSSI-6dBm. TX IQ=(509,-15)
and RX=(493,7), packed000300f6, read back successfully.
Both scans returned0. Each AP process was intentionally interrupted immediately
after the scan, reported LED-off readback and power-down, and exited1 with
LIBUSB_ERROR_INTERRUPTED. Neither needed emergency kill; subsequent USB probe
showed the baseline powered-down registers.

This establishes over-the-air AP discovery on2.4/5GHz, not specifically beacon
versus probe-response reception (the scan may use either), BSSID confirmation,
association, WPA, DHCP, data delivery or internet sharing. No iPhone was involved.
After each run en0 remained/returned to channel149/80MHz, default gateway
10.103.10.129 on en0, and DNS SHA256 stayed
be9474bc07fe8935dd0f63d352aa915d007b56bac2c1b65001f5f803063109f6.

## Own-interface capture convenience, 2026-09-18

Design choice: extend the existing capture-sweep.py, rather than add another
capture engine or a driver-level macOS discovery dependency. New --own-interface
en0 reads channel/width from installed Swift/CoreWLAN and the current MAC/active
state from ifconfig. It forms only an addr1/addr2/addr3 filter for that MAC and
reuses existing supported-channel, private-directory, bounded-process and PCAP
verification behavior. No credentials/SSID are queried, no tools installed,
and no network settings changed. Explicit channels/filter/width/list arguments
conflict with automatic selection; unknown/160MHz settings fail without fallback.
The snapshot is not roaming tracking. Manual capture remains available unchanged.

Implementation/check plan: native metadata query and validation; CLI routing;
offline mocked metadata/conflict tests; one bounded live end-to-end capture.
Twenty-two offline tests passed, including invalid/missing metadata, inactive,
zero/multicast/duplicate MACs and conflicting CLI options. Native read-only query
returned channel149/80MHz and the same current en0 MAC as the manual capture.
Live helper run1270 passed (exit0) at /tmp/t2u-own-monitor.W4crW9/automatic-check:
636 valid-FCS frames, no malformed/bad-FCS records, normal LED-off/power-down.
This five-second sample had no non-null payload and is only convenience-path
qualification, not additional HT/VHT evidence. Directory/file modes were0700/
0600; en0 default route and DNS hash remained unchanged afterward.

The AP review-fix full suite83706 completed exit0. A later read-only CoreWLAN
snapshot reported351Mbps, PHYenum5, RSSI-62dBm. This does not prove any known
HT/VHT stream was present in the earlier capture; no speculative RX register
change was made without a controlled transmitted-frame test.

## Own-station upper-band monitor validation, 2026-09-18

Read-only CoreWLAN reported channel149/80MHz (SDK width enum3); system_profiler
had omitted this information. The USB probe passed. A25second passive capture
used the current en0 MAC as an explicit addr1/addr2/addr3 filter, with all adapter
TX queues paused. Twenty ordinary ICMP pings over existing en0 to its gateway
all returned; no raw injection, association, portal sign-in or route change.

Run94244 exited0: received8,287, saved3,057, management144, control2,858, data55,
badFCS0, malformed0. Independent verify-monitor.py --channel149 --require-data
passed with3,057 valid FCS and16 non-null data payloads. Descriptor reports for
payloads were16 legacy20MHz, zeroHT/VHT. Both stricter HT/VHT qualification
checks failed for missing payloads, so those capabilities remain unverified.
Do not infer lack of chipset capability or usable higher-speed capture from
this single traffic sample.

Artifact: /tmp/t2u-own-monitor.W4crW9/ch149-80-own.pcap, mode0600,300423bytes.
Adapter LED-off register readback and power-down succeeded. Default route
remained en0 via10.103.10.129; pre/post DNS SHA256 matched
be9474bc07fe8935dd0f63d352aa915d007b56bac2c1b65001f5f803063109f6.
The AP review-fix full suite83706 is still running separately (fake USB only).

## Live-loop independent review fixes, 2026-09-18

Review3222 completed with two validated findings in
.agent-artifacts/review/ap-live-data-loop-review.md: additional local replies
could be sent from the same RX batch after the first reply, and usage help
incorrectly said no DHCP. A two-request batch regression reproduced the first
issue (run14885 exit134). After the first successful local reply the loop now
continues decoding disconnects but skips all further transmit-capable processing.
Usage help and its CLI test describe local DHCP, one reply and no gateway/DNS/
internet. Normal/sanitizer AP cases and eleven CLI tests33234 passed (exit0).
Added a further case for deauth after the reply in the same batch; a fresh full
suite is running at /tmp/t2u-ap-reviewed-check.log.

The prior native-key-removal full suite19687 passed (exit0). A read-only attempt
to obtain the Mac's active channel via ipconfig/system_profiler returned no
channel; no new monitor capture was started and no connection setting changed.

## AP native key-removal correction, 2026-09-18

Main-agent callback tracing found that apSessionKey acknowledged WPA_ALG_NONE
without erasing the PTK or revoking authorization. A regression invoking the
bundled authenticator's real wpa_remove_ptk function failed on that behavior
(run68733, exit134). The callback now validates a pairwise removal, erases the
PTK, revokes authorization, and, if a PTK was installed, clears queued EAPOL and
terminates this bounded session. Initial pre-handshake cleanup remains benign.
Packet numbers are not reset, and failed sessions cannot install replacement
keys or be revived through the authorization callback.

Normal/ASan/UBSan handshake and all ten actual AP-loop simulations2927 passed
(exit0). Added explicit counter-preservation/reinstall-rejection assertions;
the full suite is running at /tmp/t2u-ap-key-removal-check.log. This was found
independently of the still-running live-loop review3222. No live RF behavior
or persistent AP capability is established by this correction.

## AP data-loop failure qualification, 2026-09-18

Expanded the actual-loop fake transport to ten scenarios. New cases verify
that encrypted DHCPDECLINE stops/cleans up, DHCPRELEASE followed by an ARP in
the same RX batch receives no local reply, and a short local-reply write returns
failure rather than success. Existing cases cover M1-M4/data exchange, early ARP
before DHCP, cancellation, removal, management/ACK short writes and deauth.
Normal targeted run72151 and ASan/UBSan run65033 passed (exit0).
The executable now accepts --ap-only
for these cases; its default still runs every existing transport regression.
The prior full suite62217 passed (exit0), and independent live-loop review3222
is running at .agent-artifacts/review/ap-live-data-loop-review.md. No physical
peer test or live injection was performed in this change.

## AP local-data loop integration, 2026-09-18

ap-test now continues past authorization. It serves the single reserved address
192.168.77.2/24 with a local endpoint at192.168.77.1, without gateway/DNS options,
host interface configuration, routing or forwarding. Only CCMP-authenticated
frames addressed to the AP or broadcast enter DHCP/local processing. Local
ARP/ICMP replies require a committed, unexpired lease. DECLINE terminates the
test; RELEASE revokes access. DHCP ACK commits only after successful USB TX.
Per-packet time is refreshed because an earlier TX in the same RX batch may
have advanced lease time. Cleanup erases the plaintext buffers and lease state.

This is still a bounded diagnostic: it stops after one local reply is sent,
or on cancellation/failure/120second timeout, then powers down. USB TX completion
does not prove peer receipt and this is not a persistent or internet hotspot.

The actual-loop fake USB tests now exchange WPA M1-M4, encrypted DHCP
DISCOVER/OFFER/REQUEST/ACK and ARP request/reply through the production loop,
decoding responses with the real station keys. Added DHCP-ACK short-write
failure and an early ARP in the M4 batch that must not receive a reply before
DHCP. Tests31220 passed the whole normal/sanitizer executable (exit0).
A fresh full suite is now running at /tmp/t2u-ap-data-full-check.log, including
the new early-ARP case and the per-packet clock fix.
No new physical/phone test has been performed.

The prior lease full suite45254 passed (exit0). Independent review48238 finished
with no substantiated in-scope issues; report is
.agent-artifacts/review/ap-dhcp-data-review.md. That review does not qualify this
later live-loop integration or establish any over-the-air behavior.

## AP lease lifecycle, 2026-09-18

The DHCP builder now owns one ApLease state tied to the admitted station's
session. It records the first valid client identifier and rejects subsequent
identity changes. OFFER does not grant a lease; a pending ACK must be committed
with apDhcpSent only after successful transmission. Duplicate commit is rejected.
apLeaseTick revokes expired leases and fails closed on clock rollback/errors;
deadline overflow cannot create an infinite lease. Valid RELEASE revokes the
lease, and DECLINE quarantines the single reserved address until session teardown.
The live loop integration must reset this state on station/session replacement,
call the clock check, gate local data on validity, and stop on clock/TX failure.

Normal and ASan/UBSan tests8450 passed encrypted DHCP round trips plus ACK-only
commit, exact expiry boundary, renewal, release, decline quarantine, client ID
change rejection, duplicate commit, clock rollback and overflow. This remains
software evidence; live ap-test still ends after WPA authorization.
The prior DHCP/group-encryption full suite12998 passed (exit0). Independent
review48238 is still running; it was launched before this lifecycle change.

## AP DHCP replies and encrypted group TX, 2026-09-18

Added apDhcpReply for the authenticated, single-station reserved-address test
service. It builds OFFER/ACK/NAK replies for DISCOVER/REQUEST, including renewal
and rebinding; requests selecting another server are ignored. Address/mask,
packet lengths, checksums, source/chaddr, relay fields and option bounds are
checked. Client identifiers are echoed, including the maximum 255-byte option.
No router or DNS option is advertised because there is no internet forwarding.
IP options, relays and overloaded/duplicate DHCP options remain unsupported.
The owner still needs lease commit/expiry and RELEASE/DECLINE handling before
live integration. This pure builder does not allocate host interfaces or routes.

apEncrypt now takes an explicit destination, selecting PTK for the admitted
station or GTK for multicast/broadcast. The GTK uses an independent 48-bit TX
packet number, the negotiated key index, and the descriptor BMC bit; checksum
is recomputed. Both key domains refuse packet-number wrap. Live rekey remains
unsupported. This group TX change supersedes the earlier pairwise-only note.

Normal and sanitizer tests24991 passed DHCP construction and encrypted reply
round trips through the existing station decoder with actual handshake keys,
broadcast/unicast selection, independent counters, replay rejection and
exhaustion. Expanded normal/sanitizer tests53021 also passed maximum-option
bounds, corrupt group MIC without replay-state advancement, descriptor checksum,
bad UDP checksum and pre-address unicast delivery. Full checks12998 and
independent source review48238 are running. No new over-the-air test was made;
the current ap-test still stops at WPA authorization.

Protocol references: RFC2131 sections4.1/4.3 (reply destination and request
states), RFC2132 (options), and RFC6842 (client identifier echo).
https://www.rfc-editor.org/rfc/rfc2131
https://www.rfc-editor.org/rfc/rfc2132
https://www.rfc-editor.org/rfc/rfc6842
Descriptor BMC bit: pinned references/rtw88/tx.h, RTW_TX_DESC_W0_BMC.

## AP local endpoint primitives, 2026-09-18

Added a bounded local ARP/ICMP reply helper using existing ARP and checksum
code. It requires an authorized pairwise session and caller-supplied local and
leased peer addresses; its input must already have passed CCMP authentication.
It rejects unrelated addresses, invalid checksums, fragments, IP options and
truncations. No forwarding, DHCP, host address assignment or route change occurs.
This helper is not yet connected to the live AP loop.

Normal and ASan/UBSan AP tests (session38121) passed, including encrypted
station-to-AP requests and AP-to-station echo responses using the real handshake
keys, odd-length checksums, source identity, truncation and fragment rejection.
These are simulated packet tests, not iPhone or over-the-air qualification.
The full regression suite39287 also passed (exit0), logged at
/tmp/t2u-ap-local-check.log.

## AP pairwise encrypted-data primitives, 2026-09-18

Added apEncrypt/apDecrypt using the existing ccmpHeader/AES-CCM implementation.
AP TX builds FromDS frames to the admitted station with explicit Ethernet source;
RX requires ToDS, the AP receiver and admitted transmitter, valid pairwise IV,
and a strictly newer per-TID packet number. MIC verification precedes replay
state advancement. TX consumes PN before encryption and refuses48bit exhaustion.
Both require successful authorization, active PTK and no session failure.
Existing station crypto was not changed. AP group TX, live rekey and A-MSDU are
not implemented by these primitives; initial AP TX is non-QoS legacy framing.

Targeted normal/sanitizer tests15733 passed bidirectional encrypted round trips
with the actual AP/supplicant handshake keys, replay rejection, tampered MIC
without PN advancement, non-QoS and8QoS RX replay domains, and TX exhaustion.
Added failed-session TX/RX gating tests. Full suite62352 passed (exit0), logged at
/tmp/t2u-ap-ccmp-check.log. These helpers are not wired into a live IP service;
the existing ap-test still exits on authorization and provides no DHCP/forwarding.
No additional live RF test was performed during this change.

## First physical AP startup/shutdown, 2026-09-18

Live run31725 used channel1, a separate T2U-Private-Startup-Test SSID and a
random temporary PSK delivered only after confirming PTY echo was disabled.
No credential was logged, saved or placed in argv. Firmware loading, TX IQ
calibration/readbacks (504,0), reserved beacon upload and scheduler/setup
readbacks passed; the actual AP event loop started. RX IQ did not converge
and retained prior correction, as before; do not count this as RX qualification.
After3seconds the harness sent SIGINT. The driver reported LED-off register
readback and adapter powered down. Exit1/LIBUSB_ERROR_INTERRUPTED was expected;
no emergency kill occurred. No station connection was attempted.

Post-test USB probe returned MCUFWDL0x00070600 and baseline system registers.
Default route stayed10.103.10.129/en0; DNS SHA256 was unchanged before/after:
be9474bc07fe8935dd0f63d352aa915d007b56bac2c1b65001f5f803063109f6.
This proves hardware startup/cleanup only, not beacon visibility or RF/peer
interoperability. Requested iPhone readiness asynchronously for that next check.

Independent source review8938 completed without a substantiated finding. A
separate new dynamic test27904 caught an ignored station deauth arriving in the
same USB batch as M4 (incorrect success). apRadioTest now terminates on valid
deauth/disassoc from the admitted station before reporting success. Normal and
sanitizer AP-loop assertions pass; combined regression run70736 completed exit0.
Earlier full AP-loop regression19499 completed exit0.

## Actual AP loop simulated end-to-end, 2026-09-18

Extended the existing fake USB harness to call apRadioTest itself, including
real setChannel/calibrateRadio register logic, setup, reserved beacon upload,
scheduler start, management replies and EAPOL loop. The simulated USB peer uses
the production station supplicant; it receives AP frames and returns actual
authentication, association and M2/M4 frames in USB RX descriptors. The success
case requires both client completion and AP authorization. Separate cases remove
USB, cancel, and short-write the management response, then verify paused queues
and disabled BCN_FUNC/BCNQ_DL on exit. Test client state is torn down before the
AP destroys the shared native event loop.

Initial normal loop assertions passed in19499; the combined normal/sanitized
fake-USB run remains live at /tmp/t2u-ap-loop-{test,san}.log. Earlier full command
suite15530 completed exit0. Review8938 remains pending. These are simulated
transport/calibration results, not on-air or physical calibration qualification.

## Bounded live AP command wired, 2026-09-18

Added ap-test FILE NEW_SSID 1|36 with private TTY passphrase/PMK derivation,
core dumps disabled and factory MAC identity (no --bssid override). radioTest
branches after common initialization to apRadioTest rather than scanning or
joining another network. It calibrates channel/TX power, configures and reads
back AP addresses, filters, legacy timing/power, starts the native AP session,
uploads its beacon and enables scheduling before allowing MGMT/EAPOL queues.

The bounded120s loop runs due native timers using the shared runDueTimers,
decodes USB RX records, rejects hardware RX errors, answers matching/wildcard
probes without a TIM IE, admits one Open System-authenticated station, validates
association RSN, sends responses, and delivers EAPOL over USB. Matching duplicate
association requests do not restart the authenticator. It exits on native WPA
authorization, timeout, cancellation or error, stops beaconing, destroys the
native session/eloop and erases buffers; outer firmwareTest still powers down.
This is control-plane qualification, not DHCP, IP forwarding or internet service.

Targeted run83320 passed driver selftest, normal/ASan/UBSan AP frame/handshake
tests and11 CLI tests. Probe tests cover wildcard/exact SSID, no TIM, malformed
prefixes, wrong SSID and multicast source. CLI tests prove invalid profiles are
rejected and valid profiles require a TTY before USB access. Full suite15530 is
running at /tmp/t2u-ap-command-check.log; source review8938 at
.agent-artifacts/review/ap-command-review.md is pending. This command has not
been exercised on live hardware; do not claim a working hotspot from these tests.
Prior EAPOL full suite82368 completed exit0.

## AP EAPOL radio-frame integration, 2026-09-18

Added apEapolFrame (FromDS, AP/peer addresses, LLC/SNAP, existing TX descriptor)
and receiveApEapol (ToDS, bound station, explicit address/direction/fragment
checks). Station and AP share directionalEapol, retaining the existing station
wrapper and tests. Input includes FCS as in USB RX; caller must filter hardware
CRC/ICV errors. The native authenticator takes mutable EAPOL input, so AP receive
copies at most2048bytes to private storage and erases it after processing.
TX frame preparation leaves the EAPOL queue intact until its caller completes
the USB write. These paths cover initial plaintext WPA handshake only, not AP
encrypted data or rekey transport.

The AP/supplicant handshake test now uses actual 802.11 EAPOL frames through
receiveWpa/receiveApEapol instead of direct bare-EAPOL delivery. Targeted normal
and ASan/UBSan tests6760 passed. Added wrong-address/direction/fragment and
truncated-header checks; full suite82368 is running at
/tmp/t2u-ap-eapol-check.log. Earlier full session suite3074 and both explicit
beacon-stop failure sweeps31497 completed exit0. No live USB TX performed.

Next integration is the bounded live AP event loop/command around initialized
and calibrated radio, management admission, EAPOL queue delivery and teardown.
This frame work is not an operational hotspot or IP service.

## Native AP session moved into driver, 2026-09-18

Added ApSession and native authenticator callbacks in src/t2u.c, replacing the
test-only handshake callback copies. Normal/sanitized driver and fake-USB
targets now link the existing bundled AP objects; no new dependency installed.
startApSession builds its RSN IE from the authenticator, checks the beacon
profile, initializes GTK and retains callbacks with static lifetime (upstream
stores their pointer). associateApSession binds one peer, validates its RSN IE
and starts M1-M4. stopApSession tears down native state and erases the whole
session, including key/queued bytes. Caller must initialize eloop and provide
a zero-initialized session. Open authentication/station admission is still the
outer management loop's responsibility.

The initial GTK can change during upstream's first-station group initialization;
allow this before pairwise installation/authorization, not arbitrary live group
rekey. PTK is staged then activated, and callbacks validate peer/key parameters.
The bounded EAPOL queue rejects overwrite, wrong destination and unsupported
encrypted output. Callback failures revoke authorization and cannot be revived
by later authorization callbacks. Live rekey, additional clients, encrypted
EAPOL/data transport and timers around the radio loop remain integration work.

Targeted normal/ASan/UBSan session handshake tests20802 passed. They now exercise
production AP callbacks, retained driver-supplicant handshake, equal PTK/GTK,
and fully zeroed shutdown. Added fail-closed authorization regression also
passed the AP tests in ongoing full check3074 (/tmp/t2u-ap-session-check.log).
Earlier management full suite98964 completed exit0 before this migration.
Source review86924 still covers the earlier scheduler/management primitives,
not this new session implementation. It completed with one verified P2 test
gap: startup fault injection did not cover explicit beaconStop failures. Added
a separate eight-step stop failure sweep checking non-retryable cleanup failure,
continued cleanup after each failure and exact remaining register state. Normal
and sanitizer runs are pending at /tmp/t2u-beacon-stop-sweep*.log.
No hardware transmission performed.

## AP management frames before WPA, 2026-09-18

Added apManagementRequest and apManagementReply. Request parsing consumes raw
MPDUs without FCS; validates addresses, unicast station identity, flags and
fragment bounds; handles Open System auth transaction1 and association IEs via
the already-linked native ieee802_11_parse_elems. Requires the configured SSID,
supported/basic rates and an RSN IE. RSN acceptance and authenticated station
state remain the WPA/lifecycle caller's responsibility, not parser success.
Reply generation supports auth transaction2 and association success/rejection,
bounded AIDs1..2007 and legacy rate IEs using the existing TX descriptor.
Reassociation, probe responses and live station-table handling are not added.

test-ap-auth now passes actual auth/association request and response bytes
through these production helpers before feeding the received RSN IE to the
bundled authenticator and completing M1-M4 with the production supplicant.
Normal and ASan/UBSan targeted runs94986 and45272 passed, including every
truncated prefix, bad auth fields/flags/source, wrong SSID/rate/destination,
AID bounds and an association rejection status. PTK/GTK equality and AP
authorization still pass. No live radio frames were sent.

Prior final beacon suite76258 completed exit0. Full current check98964 runs at
/tmp/t2u-ap-management-check.log; source-only independent review86924 covers
these helpers and beaconStart/beaconStop, excluding unrelated driver paths.
These are pending, not completion evidence for a usable hotspot.

## Staged port0 beacon scheduler, 2026-09-18

Implemented beaconStart/beaconStop, not yet connected to a live AP command.
Start requires a valid legacy AP profile, AP net type, matching programmed MAC,
uploaded-beacon valid status, disabled beacon function and all queues paused.
It rejects monitorOnly and cancellation. Uses the vendor port0 AP timing profile
(100TU matching apBeacon, ATIM10ms, BCNTCFG0, TBTT0xff04, sync offset0x7fff),
port0 selection and TSF reset; adds pinned rtw88 TIM/HIQ updates with DTIM1.
Timing and control readbacks must pass before releasing only HIGH queue bit5.
This is a staged register sequence, not evidence of actual beacon transmission.

Any failure after programming attempts the complete stop sequence: pause all
queues, clear BCN_FUNC and BCNQ_DL, verify all three. The caller must still
power down if cleanup fails. Successful stop does not restore every timing
register or reset the surrounding radio; the eventual AP lifecycle owns that.
Calibration, BSSID/RX configuration, station management, WPA and forwarding are
not supplied by this primitive.

Fake USB exercises successful enable/stop, invalid starting states, monitor and
cancellation guards, and failure at every control-transfer step. Initial normal
scheduler assertions passed in73788; full updated make check is running16881
at /tmp/t2u-beacon-scheduler-check.log. Upload review40518 completed with no
blocking defect and three verified P3 findings: removed unreachable ZLP branch,
asserted all otherwise-zero descriptor fields, and tightened register restore
checks to exempt only each actual failed restore write. Final full-suite rerun
76258 completed exit0 at /tmp/t2u-beacon-review-final-check.log. That upload review is not a
completed scheduler review; live scheduling validation is also still missing.

## AP scheduling integration trace, 2026-09-18

Do not equate a successful reserved-page upload with an active AP. Pinned
rtw88/rtw88xxa.c initializes TBTT prohibit0x540 low20bits to0x6404,
early interrupt0x558 to5, DMA time0x559 to2 and BCNTCFG0x510 to0x4413.
main.c uses TCR UPDATE_TIMIE and DTIM_COUNTER_ROOT for DTIM and releases the
HIGH queue at TXPAUSE bit5 when enabling beacons. mac80211.c separately sets
AP net type, BCN_FUNC/DIS_TSF_UDT, BCNQ_DL and TCR UPDATE_HGQMD.

The current pinned rtw88 tree does not contain a direct beacon-interval write.
The older vendor-derived reference supplies an additional integration trace:
[SetBeaconRelatedRegisters8812A and AP opmode](https://github.com/gnab/rtl8812au/blob/master/hal/rtl8812a/rtl8812a_hal_init.c)
writes interval0x554, ATIM, resets TSF, and resumes the beacon queue. Its AP
opmode also selects beacon port0 for8821. These differ from rtw88 initialization
and must not be blindly mixed. Resolve the full chosen sequence before wiring
the live AP path; keep RF calibration, factory identity, receive filtering,
station management, WPA key installation and power-down in that lifecycle.

Added fake accepted-but-corrupt restores for CR+1 and BCN_CTRL. Both must return
non-retryable cleanup failure even when the USB write itself succeeded. The
first test run80320 incorrectly expected raw IO instead of the existing
SESSION_CLEANUP_FAILED contract; corrected the test expectation. Rerun2333
completed with exit0 for both normal and ASan/UBSan fake-USB suites;
this is not hardware or broadcast validation.

## Reserved beacon upload implementation, 2026-09-18

Added staged beaconUpload: validated legacy beacon, QSEL16 descriptor, HIGH
endpoint0x05, stale BCN_VALID clearing, bounded completion polling, and saved
CR+1/BCN_CTRL restoration with readback. Entry rejects monitorOnly, unpaused
queues and enabled beacon scheduling. It does not enable AP mode or scheduling;
there is no user-facing hotspot command yet. The caller must still power down
after any error, including a failed restore. No live hardware upload performed.

Fake USB checks descriptor fields/checksum and prerequisites at the write,
models W1C completion status, and covers short transfer, disconnect,
cancellation, missing completion and each control-transfer failure. Normal and
sanitized fake-USB runs49054 passed; full make check in68059 completed with
exit0, including AP authentication tests, Python tests and static analysis.
Independent upload review completed (see scheduler entry). The earlier integrated suite in58808 also
completed with exit0 before this helper was added.

## Beacon hardware path trace, 2026-09-18

Pinned rtw88 source confirms beacon upload is not the injection MGMT path:
usb.c:rtw_usb_write_data_rsvd_page uses a zero-initialized descriptor with
size,40byte offset, LS and QSEL_BEACON16; all other upload fields remain zero.
The four-endpoint RTL8821A mapping sends beacon/high traffic through HIGH,
where management uses EXTRA. Do not reuse the station management descriptor's
rate/sequence flags for a reserved-memory upload. Chip page_size is256bytes,
not128 (rtw8821a.c hardware specification).

fw.c:rtw_fw_write_data_rsvd_page saves CR+1 and BCN_CTRL, clears beacon-valid
through DWBCN0_CTRL0x208 bit16, enables ENSWBCN, disables beacon function while
disabling TSF updates, uploads, polls beacon-valid, then restores controls on
success/failure. USB skips the PCIe beacon-download queue toggle. AP activation
and continuous beacon scheduling are separate: mac80211.c selects AP net type
and BCN_FUNC|DIS_TSF_UDT; main.c:rtw_core_enable_beacon controls BCN_FUNC and
HIGH_QUEUE pause. These are source contracts, not implemented/verified AP
hardware behavior. Preserve the existing monitor software TX guard.

Started full integrated make check in58808, log/tmp/t2u-ap-integrated-check.log,
including the newly registered normal/sanitized authenticator tests. No live
beacon transmission or AP-mode register change was performed during this trace.

## Staged AP beacon construction, 2026-09-18

Added apBeacon using existing Beacon validation and the authenticator-generated
RSN IE. Bounded512byte output contains broadcast receiver, factory-configured
BSSID/transmitter,100TU interval, ESS/privacy, explicit SSID, up to8 legacy
rates, channel, empty DTIM1 TIM and channel1 ERP. No HT/VHT/WMM claims, FCS,
descriptor, scheduling or TSF update is supplied by this helper. Empty TIM is
only valid while no buffered traffic needs advertising; it is not power-save
support. Supported initial channels remain1/36.

Native selftest and normal/sanitized AP handshake tests passed in52364,
including parsing the generated beacon, matching RSN information, fixed
interval/capability and invalid-profile rejection. No beacon was transmitted.
Next radio integration still needs scheduling/TSF/queue control and station
management; no usable hotspot claim follows from this frame-builder result.

## Injection review fixes, 2026-09-18

Verified all three findings in injection-cli-review.md against the current
callers. injectionFrame now validates the semantic source in Address3/Address4
for FromDS/WDS data after complete-header bounds validation, in addition to
the transmitter address. Management Order/+HTC headers require28bytes. Added
positive/negative source-layout and truncated-header tests; the old code failed
the new regression (51713), and normal/sanitized selftests pass after fixes.

injectionExchange now processes returned bytes from its final bounded read
before applying expiry; no further read begins after the deadline. Added a
fake USB case returning a matching ACK with LIBUSB_ERROR_TIMEOUT after2.1s.
Normal targeted exchange assertions passed in16907. The rest of the combined
normal/sanitized fake-USB run remains live at /tmp/t2u-injection-review-green.log;
do not claim its completion yet. No live raw transmission occurred. The review
found no actionable unnecessary complexity; no extra subsystem was introduced.

## Authenticator/supplicant handshake, 2026-09-18

Extended test-ap-auth to reuse the production startWpa supplicant and its EAPOL
queue, with in-memory delivery to/from the real bundled authenticator. Normal
and ASan/UBSan runs10104 passed M1-M4, AP authorization, client COMPLETED, and
matching PTK/GTK bytes. Explicitly verify upstream's KEY_FLAG_PAIRWISE_NEXT
before M3 and KEY_FLAG_PAIRWISE_RX_TX after M4 with identical TK. Callback
fixtures now handle key removal and optional PSK length/VLAN output pointers.
No credentials, keys or packets were logged; all input keys are synthetic.
This tests the two actual cryptographic state machines, not radio/AP service.

Injection review32957 produced three actionable candidates at
.agent-artifacts/review/injection-cli-review.md: DS-dependent semantic source
validation, management Order/+HTC header bounds, and final-read deadline/report
ordering. They remain unresolved pending regressions and fixes; no live
injection qualification should precede resolving them.

## Runnable AP authenticator initialization, 2026-09-18

tests/test-ap-auth.c now links the bundled authenticator with existing crypto
and event-loop objects. Initial linking exposed radius_free_class; applied
upstream's CONFIG_NO_RADIUS to AP objects instead of adding RADIUS. Both normal
and ASan/UBSan targets passed (96053): initialize WPA2-PSK/CCMP, independently
parse the generated RSN IE, install exactly one16byte GTK, propagate a failing
key-install callback, and tear down. Keys are ephemeral and never printed.
Both targets are included in make check; the default build remains all. No
new runtime dependency, upstream-source edit, radio access or host setup.
This is authenticator lifecycle evidence only. Client handshake, management
state, beacons, power saving and live AP data transport are still unimplemented.

## Authenticator reuse feasibility, 2026-09-18

Injection multi-frame normal12788 and sanitizer69493 suites completed exit0.
Review32957 remains live; do not infer a review verdict from its elapsed time.

For the AP phase, verified the bundled wpa_supplicant2.12 source includes
src/ap/wpa_auth.c,wpa_auth_ie.c,pmksa_cache_auth.c and hostapd station/beacon
code. The three authenticator units compile unmodified through the existing
Makefile object rule on this Mac (exit0, /tmp/t2u-ap-auth-compile.log). Upstream
wpa_supplicant/Makefile NEED_RSN_AUTHENTICATOR names those same three units.
This is compile-only evidence, not a successful link or running authenticator.

Use the bundled authenticator via its wpa_auth_callbacks contract rather than
writing a new WPA handshake: PSK lookup, EAPOL send, key installation, station
state/iteration, disconnect and key-sequence callbacks. Driver-owned work still
includes beacon scheduling, management RX/TX and station admission, per-station
keys/replay state, power-save queues, and local data transport. Next bounded
step is authenticator initialization/link validation and an in-memory handshake
against the existing supplicant before connecting AP traffic to the radio.
No AP broadcast, service installation or host-route change occurred.

## Multi-frame injection correlation, 2026-09-18

Normal setup lifecycle suite51707 and sanitized23522 completed exit0. Extended
the real injection branch's fake-USB checks to three sends: tokens4/8/12 must
be distinct and each ignores a stale token before its matching ACK. A no-ACK
on the second send stops the batch before the third, with queues paused. These
targeted assertions passed in12788 (/tmp/t2u-injection-batch.log); remaining
general tests are still running. Review32957 is pending, not a passed review.
Requested the user's iPhone hotspot SSID for a controlled live peer, without
requesting its password. No live raw frame has been sent to the shared network.

## Injection setup lifecycle fault checks, 2026-09-18

Extended the existing fake USB transport, not a new harness, to call the real
joinTest injection branch. Successful ACK and failed-report paths re-pause
queues. A sweep fails each register transaction in turn: setup errors send no
raw frame and leave initially paused queues paused; a failed final pause is
returned as an error. Outer firmwareTest power-down remains the cleanup path;
this check does not claim to simulate the full firmware loader/teardown.
The targeted lifecycle assertions passed in51707; its remaining general
fake-USB tests are running. Sanitized equivalent23522 is running at
/tmp/t2u-injection-lifecycle-san.log. Review32957 remains live and pending.
No live packets or host-network changes. Evidence for this step is simulated
register/USB behavior, not over-the-air delivery or measured RF behavior.

## Experimental injection CLI integration, 2026-09-18

inject-test now parses an explicit SSID/channel/raw-file/rate/count/BSSID and
reuses radioTest scanning/calibration, joinTest TX register setup and the outer
firmwareTest power-down path. The injection branch precedes authentication and
association, enables firmware reports, uses tokens4..252 once each, spaces
successful writes by100ms and pauses queues on completion/failure. At most63
raw copies are sent; firmware retries remain configured as in management TX.
All failures before the branch still reach firmwareTest cleanup. Source MAC
must match efuse identity; raw headers and receiver are checked before USB and
again against the discovered peer before unpausing. File reads are bounded,
regular-file-only and reject symlinks; core dumps are disabled.

Native/sanitized selftests and command-argument checks completed exit0 in94279.
Prior normal fake-USB exchange suite1427 and sanitizer37833 completed exit0.
New read-only correctness/complexity review32957 is running; intended report
.agent-artifacts/review/injection-cli-review.md. No live raw transmission has
been attempted, and no end-to-end CLI radio test is claimed. Remaining gates:
review findings, CLI lifecycle fault tests, then controlled peer reception.

## Bounded raw exchange, 2026-09-18

injectionExchange now uses the existing frame preparer and USB transmitter,
then waits at most two seconds after the write for a matching firmware report.
RX reads are capped at100ms; cancellation, clock failures, oversized receive
counts, malformed descriptors/reports and no-ACK reports fail the exchange.
Unrelated tokens are ignored. USB completion alone is never success. The
caller must supply a fresh token and own calibrated setup/power-down; this
function does not initialize or shut down the radio, or provide a CLI yet.

Fake-USB regression cases passed within session1427: ACK after a stale token,
no-ACK, malformed report, absent report timeout, short write, device removal,
cancellation and invalid receive length. Native selftest passed. Remaining
fake-USB suite is still running; normal/sanitizer combined verification is in
session37833 (/tmp/t2u-injection-exchange-san.log), not yet claimed complete.
No hardware transmission occurred. Next: bounded CLI input/count/rate and
existing calibration/cleanup integration, then a controlled peer test.

## Raw injection preparation, 2026-09-18

Added staged injectionFrame using existing txDescriptor/requestTxReport. Input
is an MPDU without FCS,24..4056bytes; management/data headers are bounded,
including four-address QoS/HT-control lengths. Require explicit own-source and
unicast peer addresses, channel1/36 (existing TX calibration scope), legacy
rate0..11 (OFDM-only on36), and nonzero aligned report token. Disable hardware
sequence replacement; retain frame bytes and fill SW_SEQ from supplied header.
No fallback, aggregation or hardware encryption is requested. Reference fields
are pinned references/rtw88/tx.h and existing software-sequenced QoS TX path.

Normal and ASan/UBSan selftests passed (session40706): explicit rate matrix,
all lengths0..4057, frame/sequence preservation, descriptor checksum, report
request, identity/token/channel rejection and extended-header bounds. This is
selftest-only preparation, not a CLI or over-the-air injection capability.
Next implementation must add bounded input/count/rate scheduling, calibrated
radio setup, report correlation/timeouts and unconditional cleanup, followed
by independent reception at a controlled peer. Passive monitor TX guard is
unchanged. No packets were transmitted in this step.

## Upper-band passive planning, 2026-09-18

Extended capturePlan to the149/153/157/161 block using the same four primary
positions as36/40/44/48: 40MHz centers151/159 and80MHz center155. Channel165
remains20MHz-only. Reused existing setChannel upper-band RF/clock setup, traced
against pinned rtw88xxa_switch_channel; no TX power or managed-mode expansion.
Native and sanitized selftests passed all explicit plans and exhaustive invalid
channel/width checks;19 capture-sweep tests passed. CLI width80 now lists both
blocks. No new dependency or parallel radio configuration implementation.

Hardware session54088 exited0: primary149/center155/80MHz,20 seconds, BSSID
02:aa:bb:cc:dd:ee. All capture register checks passed, received9619 and saved397
frames, all397 valid FCS (326 management and71 data-type records). No qualifying
non-null payload was present; --require-vht-data fails. This proves upper-band
configuration and basic reception, NOT wide-band payload decoding. Cleanup
verified LED-off register state and powered down. Capture and log:
/tmp/t2u-upperband.r6dU76/. Other upper-band primary/width combinations remain
hardware-unqualified. Next qualification needs actual compatible payload traffic;
null data and beacons cannot establish HT/VHT receive support.

## Priority restart, 2026-09-18

USB probe succeeded. A bounded channel36/80MHz capture filtered to the previously
recorded ZOLO BSSID received879 frames but saved0; it supplies no qualification.
Two fresh passive SSID scans found ZOLO on1/6/11 and149/153/161, not36. Exposed
the already-decoded BSSID in scan output so users can construct current precise
monitor filters. Native selftest and the updated hardware scan both exited0.

Follow-up channel1/20MHz capture for observed BSSID02:aa:bb:cc:dd:ee saved126
management frames,79 valid FCS and47 bad FCS. Independent default verification
passed; --require-ht-data failed (no data payloads). Both captures exited0 and
powered down. Evidence: /tmp/t2u-monitor-priority.9xDknC/. No association,
packet injection, portal sign-in or host-network configuration was performed.

This is basic reception evidence, not advanced monitor completion. Current
experimental wide-channel planning supports36..48, while the observed ZOLO
5GHz primaries are149/153/161. Next work: trace and extend passive channel
planning/RF setup for the observed upper band, with register readback and
actual valid HT/VHT payload validation. A controlled compatible transmitter
is still needed if ambient traffic cannot supply qualifying payloads. IPv6
feature expansion is deferred behind the user's monitor/injection/AP priorities.

## VHT Radiotap metadata (2026-09-17)

Extend the existing writer, without radio changes. Descriptor rates44..83 map
to VHT MCS0..9 / NSS1..4; report what the descriptor says, not a claim this
one-chain adapter can receive four streams. Vendor RX word4 bits0/1/2 give
short GI, LDPC and STBC. Use the 12-byte, two-byte-aligned Radiotap VHT field,
known STBC/GI plus bandwidth for descriptor BW0/1/2 (20/40/80MHz). BW3 remains
unknown for this adapter. Populate user0 MCS/NSS and coding; other users stay
absent. Group ID, partial AID, beamforming, TXOP, GI disambiguation and LDPC
extra symbol stay unknown. HT metadata is unchanged in this extension.

Source contracts consulted (not vendored or newly pinned):
- https://raw.githubusercontent.com/aircrack-ng/rtl8812au/v5.6.4.2/include/rtl8812a_recv.h
- https://raw.githubusercontent.com/aircrack-ng/rtl8812au/v5.6.4.2/hal/rtl8812a/rtl8812a_rxdesc.c
- https://raw.githubusercontent.com/radiotap/radiotap.github.io/master/fields/VHT.md

With signal, a zero alignment byte precedes VHT; header26/28, maximum capture
16411bytes. Validate all40 rates x4 descriptor widths x8 coding combinations
x2 signal layouts, frame preservation, zero unknown fields, BPF acceptance,
maximum packet and reserved-rate fallback. Extend independent Python parser
and synthetic fixtures with VHT positive/negative layouts, separate valid VHT
payload count. Do not infer over-the-air VHT reception from synthetic results.

Validation completed: full make check passed (normal/sanitized driver/helper,
15 Python tests, static analysis). Embedded VHT cases use the real descriptor
decoder, writer and native BPF; independent Python cases cover240 valid
rate/width/signal combinations plus invalid flags/fields. Native tcpdump
decoded the explicitly synthetic `build/vht-metadata.vERHHv/synthetic.pcap`
as MCS9, LDPC,80MHz,shortGI,-50dBm. This is format evidence only.
Sanitized live regression session56481 exit0: channel36 five-second beacon
capture saved307,validFCS222,badFCS85,signal222; independent verification passed.
No HT/VHT payload was captured. LED-off readback/powerdown passed; no driver
process remained. Default10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
unchanged. Main-agent correctness/Ponytail review only; no independent review
of this extension yet. No new dependency, installation or radio configuration.

Follow-up independent static review completed, session86152 exit0:
`.agent-artifacts/review/rx-metadata-review.md` found no actionable correctness,
bounds, encoding, test or Ponytail complexity issues. Scope included signal
and VHT descriptor/writer paths, authenticated RX histogram and both callers,
and their embedded/Python tests. It ran no tests or hardware, so it adds source
review evidence only, not live VHT or full-driver qualification.

## HT payload qualification (2026-09-17)

Add optional --require-ht-data to the existing independent PCAP verifier.
Require at least one valid-FCS, unmarked-bad, non-null data frame with HT MCS
metadata and bytes after its complete 802.11 header and before FCS. Preserve
--require-data behavior (which also requires control frames) and all default
callers. Count qualifying HT payloads separately from all HT-tagged records;
the latter can contain corrupt frames or beacons and are not RX qualification.
Test positive data/QoS/HT-Control layouts and reject beacon/null/header-only,
legacy and corrupt cases. No dependency or driver radio change is needed.

Latest sanitized 15-second primary36/80MHz own-en0-only capture:
`build/monitor-ht-repro.7zVrQj/baseline.pcap`, session8936, exit0. Received12792,
saved184, validFCS181, badFCS3, valid payload60, all legacy20MHz. No HT/VHT
payload. Concurrent 24x1200-byte gateway pings using existing en0 address
10.103.10.161 completed24/24; not USB networking evidence. Cleanup powered down.
Profiler reported en0 VHT80 MCS4 at390Mbps: this combination corresponds to
two spatial streams, whereas RTL8821AU is1T1R. Reference rate table:
https://www.cisco.com/c/dam/global/en_au/assets/pdf/datasheet-c78-730593.pdf
This is a source/test mismatch, not proof of the cause of every missing frame.
The precise per-packet mode was not observed. Do not keep repeating the same
two-stream-source test as if it must qualify this one-stream receiver. A
controlled one-stream transmitter or the adapter's own negotiated one-stream
managed RX path is the next useful source; no en0/router reconfiguration.

The new verifier check fails the real baseline with "no valid HT non-null data
payload frames". Fourteen Python tests pass, covering the positive and negative
qualification fixtures and preserving existing sweep behavior. This closes a
validation gap, not the remaining radio qualification gap. No driver radio
setting was changed on the basis of the inconclusive live test.

## Signal metadata extension (2026-09-17)

Reuse decodeRx and the existing Radiotap writer; no new dependency, radio
settings or separate signal pipeline. Decode the 28-byte Jaguar PHY report
only when PHYST is set, driver-info contains at least 32 bytes, the descriptor
is not CRC/ICV-bad or C2H, and the rate is recognized. The report begins at
descriptor end plus SHIFT, before driver-info padding. For this one-path chip,
OFDM/HT/VHT signal is gain A minus 110, matching pinned rtw88xxa.c. CCK uses
the RTL8821A LNA/VGA table; reserved LNA codes omit metadata rather than reporting
the reference function's ambiguous default zero. Missing metadata stays absent.

Emit signed antenna signal as Radiotap bit5, before optional MCS metadata;
maximum header grows from17 to18 bytes and maximum packet from16400 to16401.
This is a chipset estimate, not an independently calibrated RF measurement.
No new claims for GI/FEC/STBC, VHT rate metadata, TSF or high-rate reception.
The native writer/BPF and independent Python verifier must both handle optional
signal. Tests enumerate all shifts/rates/gain bytes, reserved CCK indices,
missing/short/bad/C2H reports, frame preservation, maximum packet and both
legacy/HT signal layouts. Follow with sanitized beacon-only hardware capture
and independent PCAP decoding. Existing no-association, private output and
host-network preservation constraints remain unchanged.

The previous adaptive-rate static review completed without actionable findings
in `.agent-artifacts/review/ht-adaptive-review.md`; it did not independently
verify live recovery or full-driver completeness.

Validation: sanitized eight-second beacon captures under private directory
`build/monitor-signal.YdQcWt` both exited0 and powered down. Channel36 saved494
beacons:320 valid-FCS/signal samples,174 bad-FCS. Channel1 saved457:274 valid-FCS/
signal samples,183 bad-FCS. The independent verifier passed both and native
tcpdump decoded OFDM -38/-72dBm and CCK -56dBm samples. Five channel1 records
reported HT MCS metadata, including corrupt records; this is not qualified HT
payload reception. No control/data payload was captured by the beacon filter.
Both LED register transitions verified, not physical illumination. Default
gateway10.103.10.129/en0 and DNS SHA256
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
were unchanged; no driver process remained. Thirteen Python checks passed,
plus normal/sanitized embedded tests and static analysis. Main-agent bounds,
field-order and Ponytail review found no extra abstraction/dependency needed;
signed CCK arithmetic was made explicit during that review. No independent
review of this signal extension has yet been performed.

The user requested monitor mode and explicitly prioritized it over macOS
network-interface integration. The proposed separate passive mode was accepted;
that milestone is verified and temporary interface work has resumed. No kernel
extension or SIP change.

## Design

Reuse the existing USB, firmware and radio initialization. Add a separate
`monitor` command with an explicit channel, finite duration, output path and
libpcap capture filter. It does not associate, accept a password, install keys,
decrypt frames, or send USB data/management packets. Keep TX queues paused and
use no-link mode, checking register readback. A shared transmit entry point
rejects every software packet transmission in monitor mode. Failure to maintain
the configured monitor state aborts capture.

Hardware correction to the initial design: clearing MACTXEN also stopped RX
(zero frames in eight seconds); restoring only that bit produced 7,147 frames
in eight seconds. It must remain enabled for this shared MAC engine. Do not
equate a paused queue/software TX guard with externally verified RF silence.

Accept raw management, control and data frames from the radio. Preserve
the over-the-air bytes including FCS, wrap them in Radiotap (only metadata
actually available), and use the macOS-provided libpcap to write PCAP files.
Use exclusive file creation with owner-only permissions: never overwrite an
existing capture. Apply the explicit BPF filter before writing. No packet
payload is printed to the chat or command log.

Initial reception uses the existing 20 MHz channel implementation. Fixed
channel selection is supported; hopping, 40/80 MHz operation, calibrated RSSI,
precise radio timestamps and lossless high-rate capture are separate milestones.
No simultaneous managed connection and monitor mode in this milestone.

## Validation

- Offline fixtures cover descriptor bounds, exact frame preservation, Radiotap
  fields, management/control/data frames, BPF filtering and PCAP readback.
- Malformed/truncated descriptors and output/write failures fail safely.
- Live testing writes only traffic involving this Mac's built-in Wi-Fi MAC,
  plus public beacon frames where needed, not other stations' private payloads.
- Prove non-beacon reception with a bounded test and independent tcpdump/PCAP
  decoding. Verify 2.4/5 GHz reception separately where the available traffic
  permits; mark missing traffic or hardware limits explicitly.
- Verify no-link/paused-queue/software-TX-guard state, cancellation, output closure and adapter
  power-down. Software state alone cannot certify RF silence; external sniffer
  or instrument verification is a separate evidence level.

## Implementation checklist

- [x] Inspect current driver, local SDK, reference filters and Radiotap format.
- [x] Propose separate capture versus concurrent networking/capture.
- [x] User selects monitor-first priority.
- [x] Record scope and self-review for ambiguity; no unrequested commit.
- [x] User approved continuation and asked not to repeat approval questions.
- [x] Add minimal capture path and offline checks using native libpcap.
- [x] Run instrumented capture and independent file decoding.
- [x] Record exact tested capabilities and outstanding limitations.

The writing-plans skill referenced by brainstorming is not installed. After
scope approval this local checklist is the implementation-plan fallback.

## Capability inventory (not a claim of complete support)

| Capability | Current evidence / next check |
| --- | --- |
| USB, firmware, 2.4/5 GHz beacon reception | Tested on this adapter |
| WPA2-PSK/CCMP and DHCP | Passed bounded tests on channels 1 and 36; one association timeout remains unexplained |
| WPA timers and group-key renewal | Timers integrated in all connected receive phases; encrypted GTK/MIC/replay/PN checks pass offline; live AP rekey not verified; pairwise rekey still rejected |
| Adapter-only IPv4/UDP | Gateway ARP and matched DNS passed on channels 1 and 36; real utun-bound application DNS also passed on both |
| DHCP lease maintenance | Early renewal ACK plus post-renewal DNS passed on channels 1 and 36; T1/T2, NAK, expiry and delayed-ACK cases checked offline; live rebinding/expiry unverified |
| Raw passive monitor / management, control and data capture | Implemented; valid control and non-null data on channel 36, valid beacons on channel 1 |
| Radiotap/PCAP, capture filters, fixed channel | Implemented; legacy/HT/VHT metadata, native tcpdump and independent parser fixture readback pass; live HT/VHT non-null monitor payload reception remains unverified |
| Monitor channel sweep | Stdlib wrapper reuses fresh fixed-channel sessions with separate verified files; discontinuous, not fast in-place hopping |
| 40/80 MHz passive configuration | Experimental monitor-only configuration/readbacks implemented for primaries 36/40/44/48; channel 36 received beacons and legacy data at both widths, but no valid HT/VHT payload observed |
| HT/VHT managed rates and aggregation | HT20 MCS0..7 fixed/adaptive/firmware selection implemented; authenticated HT RX observed on both bands. VHT managed rates, TX aggregation and measured throughput remain unsupported/unqualified; RX A-MSDU parsing has offline coverage only |
| Bad-FCS reporting | Implemented; descriptor error plus independent CRC calculation; corrupt frames retained and flagged |
| RSSI, TSF and capture-loss accounting | Chipset-estimated dBm implemented where PHY reports are valid; legacy beacon signal checked on both bands, not independently calibrated. No TSF or complete capture-loss accounting; timestamps are host receive times |
| Packet injection | Separate implementation and controlled-test scope; no disruption tests on the shared network |
| AP/hotspot, ad-hoc and P2P | Reference Linux driver advertises these roles; this macOS port does not implement or verify them |
| Simultaneous managed + monitor | Not implemented; one radio cannot follow unrelated channels simultaneously |
| macOS interface and application internet access | Temporary one-destination utun verified; selectable 1–3,600s duration (default 30s); channel-36 TCP/HTTP reached a captive portal; HTTPS/unrestricted internet not verified, user declined sign-in |
| Reconnect, sleep/wake, unplug and sustained load | Not yet qualified |
| AP deauthentication/disassociation reception | Shared dispatcher and terminal key/queue cleanup checked offline; management-filter readback enforced; no live AP-loss/reconnect proof; PMF not implemented |
| Cold retry/rejoin | Two fresh WPA/DHCP/DNS sessions in one process passed on both bands; channel 1 automatically recovered from a DHCP timeout; bounded four-attempt diagnostic, not persistent utun or hotplug recovery |
| Reusable temporary tunnel helper | Authorized protocol-2 90-second DNS tunnel and two fresh 30-second tunnel windows passed on channel 36 with one helper for the reconnect run; owned route/interface cleanup verified; HTTPS failed, no portal sign-in |
| Silent AP receive-loss detection | 15-second deadline, strict beacon/CCMP refresh and terminal cleanup tested offline; not proof of TX delivery or association retention, and forged/replayed beacons remain a limitation; real AP disappearance/tunnel cleanup not yet observed |

Hardware marketing is not a performance result: TP-Link advertises up to
200 Mbps at 2.4 GHz and 433 Mbps at 5 GHz. Neither is implemented or measured
as throughput by this prototype. Sources: [TP-Link specifications](https://www.tp-link.com/in/home-networking/adapter/archer-t2u-plus/),
the pinned reference `references/rtw88/main.c` interface-mode declarations,
and the current local driver/tests. A generic Linux capability declaration
does not establish working firmware or macOS support for this device.

## Hardware results, 2026-09-16

Artifacts are in `build/monitor-check.lWXjRt/` (local, owner-only capture files).
The independent check is `python3 tests/verify-monitor.py FILE [--require-data]`;
it checks framing and CRC without printing packet contents.

After association-loss handling changes, a separate five-second channel-36
beacon-only regression received 4,111 frames and saved 329; independent parsing
confirmed 227 valid-FCS beacons and 102 marked corrupt records. File:
`build/disconnect-check.DgSk7F/beacons.pcap` (0600). State readback and power-down
passed, default routing/DNS stayed unchanged. This was a beacon regression only;
the control/data counts below remain the earlier evidence.

| Capture | Result |
| --- | --- |
| `channel36.pcap` | Initial MACTXEN-off experiment: zero frames; failed reception check |
| `channel36-shared-mac.pcap` | Only MACTXEN restored: 7,147 received / 2,857 saved; data was null-data, not payload proof |
| `channel36-own-traffic.pcap` | 9,437 received / 2,401 saved; 1,998 valid FCS, 1,289 valid control, 9 valid non-null payload-bearing data frames |
| `channel1.pcap` | 474 received / 362 saved beacons, 235 valid FCS; own-station control/data not tested on this band |
| `cancellation.pcap` | Ctrl-C retained 1,263 readable beacon records, 871 valid FCS; power-down completed |
| `write-limit.pcap` | Forced file-size limit caused a reported I/O error and power-down; intentionally truncated, not a valid capture |

The channel-36 payload test ran a bounded mDNS query from this Mac's built-in
interface. The filter admitted public beacons and addresses belonging to that
interface (addr1/addr2/addr3), not arbitrary other stations' payloads. Per-frame
correlation with that query was not asserted. No decryption or injection test.

No-overwrite testing checked SHA-256 before/after refusal; invalid-filter testing
confirmed no output file was created. Normal and instrumented self-checks plus
Clang static analysis passed. Monitor state readback passed throughout normal
and interrupted captures; built-in routing remained en0. Unplug, sleep/wake,
external RF-silence measurement and sustained-load qualification remain undone.

Native libpcap showed an order-dependent result with compound raw Radiotap-byte
and WLAN filters; disabling its optimizer did not resolve it. Basic WLAN
type/address filters passed. This is a known filter limitation, not evidence of
missing packets; use the independent verifier for the recorded FCS/data counts.

## Channel-sweep usability step

The user explicitly moved monitor usability and higher-speed/AP/injection work
ahead of daily-use networking. These are separate milestones. The first is a
bounded passive sweep, not a new transmit role. Existing approval to continue
without repeated permission questions applies; no visual design is needed.

Options: (1) reuse the tested fixed-channel process for each channel, with a
separate PCAP and full power-down between runs; (2) change channels inside the
running receiver, requiring new stale-buffer/channel attribution validation;
(3) integrate a live Wireshark extcap interface, requiring a new streaming and
process lifecycle contract. Select option 1 now. It is slower and deliberately
has capture gaps, but needs no speculative radio-register changes or installer.

Add a stdlib-only CLI wrapper taking an ordered unique channel list, seconds
per channel, bounded cycles, required capture filter and a new output directory.
Read the supported channels from a hardware-free driver command so the driver
remains the single source of truth. Validate the entire plan before creating
files or claiming hardware. Use an exclusive owner-only directory and the
existing exclusive 0600 PCAP creation. Stop on the first capture or verification
failure; preserve partial files. Cancellation forwards SIGINT to the owned
child and waits for cleanup with a bound; forced termination must explicitly
report that hardware cleanup is unconfirmed and must not advance the sweep.

Reuse the independent verifier with an optional expected-channel check of the
recorded Radiotap frequency. This validates labeling consistency, not RF tuning
or absence of old buffered frames by itself. Preserve CRC and frame checks and
do not print packet payloads. No simultaneous managed mode, fast hopping,
password, portal sign-in, admin prompt or network settings change.

- [x] Explore existing code, clarify priorities from the user's selections.
- [x] Compare approaches and present the bounded design in the conversation.
- [x] Record design and review scope/ambiguity; no unrequested commit.
- [x] Add channel listing, wrapper and independent verification checks.
- [x] Run deterministic failure/cancellation tests and driver checks/review.
- [x] Run beacon-only channel 1/36 sweep and independently verify artifacts.
- [x] Record advanced-feature prerequisites and exact remaining evidence gaps.

The brainstorming skill selected reuse over in-place radio switching.
Writing-plans is unavailable; this checklist is the plan fallback.

Runtime: two cycles of channel 1 then 36, five seconds each, completed four
fresh sessions. Capture records/valid FCS were 316/218, 242/118, 291/140 and
260/150. All records were beacons with the expected Radiotap channel. The
directory `build/monitor-sweep.Ne7VZ9/captures` is 0700 and all PCAPs are 0600.
Each session read back the passive state and powered down. Ctrl-C during a
separate 36,1 sweep exited 130 after channel-36 cleanup, retained 560 readable
records (311 valid FCS), and did not start channel 1. Existing-directory and
optimized-Python runs were refused. Default en0 route/DNS were unchanged.

The independent Sol high-effort review found an unbounded Popen context-manager
exit after a second post-kill timeout, and a duplicated driver-channel whitelist
in the independent verifier. The former was corrected while review was running:
explicit bounded waits now handle both cleanup and post-kill failure, with an
unconfirmed-hardware warning. The verifier now checks frequency mapping/range
without duplicating driver support policy. Regression checks cover both cases.
Ten offline Python checks, normal/sanitized driver/helper checks and Clang
analysis passed. The final cleanup implementation also passed a second live
Ctrl-C test: 1,512 retained channel-36 beacons, 768 valid FCS, no second channel,
exit 130, adapter powered down. No post-fix independent second review is claimed.
Ponytail's duplicated-policy finding was removed; no new dependency or radio
register behavior was needed. Full baseline interfaces/default route/DNS stayed
unchanged and no capture driver/helper process remained.

## Advanced capability work order and evidence gates

The user has an iPhone available as a future test client. Do not infer that it
is already configured or that its hotspot is an authorized named test target.
No existing ZOLO portal, AP configuration or other stations may be disturbed.

1. Wider passive reception: port the 8821A-specific bandwidth/primary-channel
   register configuration from the pinned `rtw88xxa_set_channel` path, with
   explicit center/primary validation, readbacks and per-packet metadata. A
   40/80 MHz register setting or received legacy beacon does not prove wider
   HT/VHT data reception. Use known owned-station traffic and independent
   capture decoding to establish that evidence. Keep managed TX settings out
   of this first passive experiment.
2. Bounded injection: separate mode with explicit frame/rate/channel selection,
   validated input, finite rate/count, observed TX status and a controlled peer.
   `transmitFrame` currently proves only a complete USB transfer; it does not
   provide the reference driver's correlated TX-report lifecycle. Preserve the
   passive mode's transmit guard. Do not test disruption on the shared network.
   A successful write is not evidence that the intended frame was received.
3. AP/hotspot: needs beacon/probe response scheduling, station authentication
   and association state, WPA authenticator/key handling, power-save buffering,
   and client data transport. The current station-side supplicant plus utun
   helper does not supply these. First qualify a local isolated AP/client data
   path with the iPhone; sharing the Mac's internet is a separate routing step.
4. Higher managed throughput: HT/VHT negotiation, supported rates, aggregation,
   acknowledgments/retries, calibration and measured end-to-end throughput.
   Do not equate passive wide-channel reception with faster station networking.

Pinned reference evidence: `rtw88xxa.c:1392` through `:1531` implements MAC/BB/RF
bandwidth and primary-position changes; `rx.c:299` through `:346` extracts rate,
bandwidth and PHY status; `tx.c` has a TX-report sequence/queue/status lifecycle;
`main.c:2403` advertises AP/ad-hoc/P2P roles in the Linux/mac80211 driver.
Those roles rely on the surrounding Linux stack and are not present merely
because equivalent capability flags could be printed by this macOS program.

## Bounded wider passive reception experiment

Reuse the existing 20 MHz setup and apply the pinned 8821A bandwidth changes
only inside monitor setup. Keep ordinary association/scanning unchanged. Accept
an optional trailing monitor width (20 default, 40 or 80). Wider operation is
initially restricted to primaries 36/40/44/48: 40 MHz centers are 38/46 and the
80 MHz center is 42. Validate center/primary position before any output or USB
operation. Unsupported combinations fail before capture starts.

Compared with changing the shared station channel implementation or immediately
adding higher-rate TX, this passive-only step isolates the radio experiment.
Read back MAC bandwidth, primary/subchannel, BB sampling/CCA and RF channel/width
at setup and throughout capture, in addition to the existing passive guards.
On mismatch, abort and power down. Preserve all existing capture privacy rules.

Radiotap channel remains the configured primary channel. Keep unknown HT/VHT
rate details omitted rather than inventing guard interval/coding information.
Extract the RX descriptor's bandwidth alongside its existing rate, and count
only captured, valid-FCS, non-null payload-bearing data by reported bandwidth
and rate family. These are descriptor-based observations, not independently
certified PHY measurements or throughput results. Beacon-only reception cannot
qualify wider data support. No TX/injection/AP, calibration relaxation or changes
to default routes/DNS. Finite beacon-only tests first, then only this Mac's own
traffic if available; no other stations' payloads.

- [x] Add pure primary/center planning with exhaustive invalid-combination checks.
- [x] Add monitor-only bandwidth configuration/readbacks and RX data counters.
- [x] Run normal/sanitized/static tests and independent source review.
- [x] Test 20/40/80 MHz reception and cleanup without claiming missing evidence.

This is the second bounded brainstorming milestone within the user's approved
monitor/advanced-feature priority. The checklist replaces unavailable
writing-plans; no new approval loop or commit is requested.

Hardware results (local date 2026-09-17), sanitized driver, primary 36:

| Test | Saved / valid FCS | Valid payload data | RX descriptor classification |
| --- | --- | --- | --- |
| 20 MHz, 5-second beacons | 198 / 105 | 0 | Beacon-only filter |
| 40 MHz, 5-second beacons | 190 / 166 | 0 | Beacon-only filter |
| 80 MHz, 5-second beacons | 523 / 476 | 0 | Beacon-only filter |
| 80 MHz, 20 seconds, own station + beacons | 10,144 / 9,953 | 11 | All legacy / 20 MHz; 8,237 valid control frames |
| 40 MHz, 15 seconds, own station + beacons | 3,814 / 3,717 | 3 | All legacy / 20 MHz; 3,172 valid control frames |

Artifacts: `build/monitor-wide.TXsRtZ/`. Independent PCAP/CRC verification
passed, including `--require-data` for the two own-station captures. The filter
used this Mac's then-current en0 MAC and public beacons, never arbitrary other
stations' payloads. Small HTTPS requests on en0 generated owned traffic; their
HTTP success is not USB internet evidence. System Profiler reported en0 on
channel 36 / 802.11ac / 80 MHz with transmit rate 468 Mbps and MCS index 4.
This was not a controlled single-stream source, and no exact packet/request
correlation was established. Missing HT/VHT reception remains inconclusive,
not proof that wider data reception works or that the receiver is defective.
All five runs passed periodic setting/passive-state checks and powered down.
Unsupported channel-1/80 MHz and 36/160 MHz commands exited 2 before output or
USB access. Both wider primaries/center planning and all 128 rate codes across
four descriptor bandwidth values have offline checks; the other seven wide
primary/width combinations have not been qualified on air.

Normal/sanitized driver/helper checks and Clang analysis passed. The scoped
independent Sol high-effort source review of the wider monitor implementation
found no actionable correctness/security/metadata/lifecycle or Ponytail issues:
`.agent-artifacts/review/monitor-wide-review.md`. This is not RF certification.
A subsequent small CLI integration lets `monitor-channels [WIDTH]` reuse the
same pure plan and lets the sweep accept `--width`; its channel-plan regression
raised the Python suite to eleven tests. Full checks passed again. Width-80
listing returns only 36/40/44/48, and a 1,36 width-80 sweep is refused before
creating a directory or touching the adapter. A separate 20 MHz channel-1
regression captured 269 beacons with 180 valid FCS and powered down cleanly.

Final wrapper integration checks: the default 1,36 sweep passed with 153/82
and 170/103 saved/valid-FCS beacons. An 80 MHz 36,40 sweep was canceled during
channel 36: it retained 1,655 beacons (1,392 valid FCS), powered down, exited
130 and never started channel 40. All artifacts remained private. No capture
driver/helper remained; default en0 gateway/DNS and the baseline interface set
were preserved (en9/en13 enumeration order changed). No portal login, AP role,
injection, driver installation, commit or push was performed.

### HT guard interval and coding metadata

Use the already-decoded RX descriptor SGI/LDPC bits in the existing Radiotap
MCS field. This avoids a new capture format or guessing values from AP
advertisements. Mark index/GI/FEC known (0x16), plus bandwidth when valid;
keep HT format, STBC stream count and extension streams unknown. The vendor
STBC bit is boolean, not the stream count required by the HT field.
Keep old 2/3-known captures valid in the verifier. Test every HT MCS,
descriptor bandwidth/coding combination and signal offset in C, plus all
256 flag values under each richer known-mask in the Python verifier.
These tests establish metadata encoding, not live HT payload reception.

References: https://raw.githubusercontent.com/radiotap/radiotap.github.io/master/fields/MCS.md
and the vendor rtl8812a_recv.h/rtl8812a_rxdesc.c RX bit definitions already
used for VHT coding metadata. No TX settings or radio capabilities change.

Implemented and passed full `make -s -j4 check` (session36940), including
2,048 HT descriptor/coding/signal-layout cases and 512 Python flag fixtures.
Native tcpdump decoded synthetic MCS7 fixtures as long/short GI, BCC/LDPC,
and 20/40 MHz with the expected flags. Its displayed 65/72.2/150 Mb/s values
are interpretations of synthetic metadata, not measured adapter throughput.
No new live HT/VHT payload capture was established by this change.

### Live PCAP pipe

Accept `-` as monitor's output destination only when stdout is a pipe and
stderr is separate. Duplicate the output descriptor before sending all
diagnostics to stderr; preserve the existing mandatory BPF and PCAP writer.
Use nonblocking pipe writes and per-record flushes. Reader closure or
backpressure fails the session and follows existing powerdown cleanup, rather
than blocking indefinitely or continuing a corrupted stream. Named capture
files retain exclusive creation. A stalled reader may receive a truncated
last packet before failure; no sustained-throughput claim is made.

Choose this standard analyzer pipe interface instead of introducing a new
socket protocol or an installed capture plugin. Plan: exercise actual PCAP
stream parsing, diagnostic separation, early reader closure and a full pipe
in child-process fixtures, then run a bounded live passive capture into
tcpdump. This does not add managed/monitor concurrency or new RF modes.

Implemented pipe output and stdin verification. Native/sanitized child-process
fixtures cover exact PCAP bytes, log separation, full/closed pipes, merged
stderr rejection and idle reader closure. Final full check passed session58813.
Initial live tcpdump failed independently of driver output: Apple158 tries
pcap_ng_open_offline before pcap_open_offline, consuming a non-seekable input.
A minimal standalone valid PCAP header reproduces it; saved files still parse.
Primary source: https://github.com/apple-oss-distributions/tcpdump/blob/main/tcpdump/tcpdump.c
No system binaries were changed and no analyzer installed.

Independent live stdin verifier session26080 passed 281 beacon records,
161 valid FCS/signal samples and 120 flagged bad FCS. Reader closure after a
packet (session94351) stopped with IO error and completed LED-off/powerdown.
The quiet-reader case exposed Darwin poll's events=0 behavior: a closed
writer pipe reports nothing unless an event such as POLLOUT is requested.
captureHealth now requests POLLOUT and checks ERR/HUP/NVAL, with an idle-pipe
regression. The original timed-out harness left firmware running; a new
power-off command reuses existing verified shutdown after unique-device,
transport and factory checks. Sanitized recovery session67537 passed.
The corrected zero-packet live test session57979 detected reader closure and
powered down in 1.17s, exiting1 as expected; subsequent MCUFWDL=0x00070600
confirmed firmware stopped and no driver process remained. Wireshark UI,
high-rate stream performance and live HT/VHT payload qualification remain open.

Fresh regression on 2026-09-17: full `make -s -j4 check` passed (session98929).
Sanitized channel-36 five-second stdout capture into the independent stdin
verifier passed (session39750): 256 beacons, 132 valid FCS/signal samples,
124 flagged bad FCS, zero malformed USB records. LED-off and powerdown ran;
a subsequent probe read MCUFWDL=0x00070600 and no driver process remained.
This is beacon-stream/lifecycle evidence, not HT/VHT payload or throughput
qualification, nor visual verification of the physical LED.

The scoped independent streaming review found that an established pipe that
becomes non-writable is treated as healthy until another matching frame
forces a write. Correct this in the existing health poll: require POLLOUT
unless poll was interrupted, and retain ERR/HUP/NVAL rejection. Add a child
fixture that opens successfully, then fills the pipe while keeping its reader
open and verifies failure without another captureRecord call. No new queue
or retry protocol; existing backpressure-ends-session policy is unchanged.

Confirmed review finding (`.agent-artifacts/review/monitor-stream-review.md`):
new established-full-pipe fixture failed before correction (session26041).
After the shared health-check fix, full normal/sanitized/helper/USB/static
checks passed (session25305). Healthy live sanitized streaming passed with
308 beacons, 233 valid FCS and 75 flagged bad FCS (session92714). A live reader
kept open without draining caused the planned 30-second capture to exit1 with
IO error and complete powerdown in 1.99s, buffering 15,902 bytes (session72726).
The offline fixture specifically isolates health detection without a further
packet write; the live test establishes end-to-end stalled-reader cleanup.
The reviewer found no actionable Ponytail complexity issue. No second
independent review was run after this small correction.

### Explicit VHT payload qualification

Add `--require-vht-data` to the existing independent verifier, using its
already-validated Radiotap, FCS and non-null payload counters. Do not introduce
another parser or infer reception from AP advertisements. Generalize the HT
qualification fixtures to both PHY families: reject beacons, null/QoS-null,
header-only, corrupt and wrong-PHY packets; accept actual payload after the
correct three/four-address QoS/HT-control header. Existing VHT metadata fixtures
must pass the strict flag. This enables an explicit gate for the controlled
peer capture; it does not establish live VHT reception or change radio behavior.

Implemented with the existing fixture generator. Full `make -s -j4 check`
passed session96152. Synthetic file and stdin CLI tests accepted VHT payloads
and rejected them as HT evidence. Generalized payload tests exercise legacy,
HT and VHT headers against both strict requirements; 240 existing VHT metadata
variants now also use the strict VHT gate. No hardware settings were changed.
Applying the new CLI gate to the earlier own-80.pcap correctly exited1 with
"no valid VHT non-null data payload frames". That archived wide-channel capture
still does not qualify VHT reception. Controlled peer discovery is awaiting
the user's iPhone hotspot name; no new live reception claim is made.

### Current-binary live check and strict sweep qualification

After enabling normal-session pairwise rekey, a bounded 30-second passive
channel36/80MHz capture ran successfully (session60925, exit0). The BPF filter
saved beacons and frames involving the Mac's current Wi-Fi address only.
The capture is `/tmp/t2u-monitor-qualification.ASKAIz/channel36-width80.pcap`
(temporary evidence, not a packaged artifact). It received3910 frames and
saved2529 management frames, with1479 valid FCS and1050 marked bad; no matching
payload data was saved. The independent parser passed basic format/channel/FCS
verification and failed both strict HT and VHT qualification with exit1.
This cannot distinguish absent qualifying traffic from a receiver limitation.
No association or TX was requested. RX-only configuration readbacks and final
power-down passed; the LED on/off register values were verified, not physical
illumination. Default route remained10.103.10.129 on en0 and the DNS snapshot
hash remained334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5.
No driver/helper process remained afterward.

For usability, expose the existing verifier's `--require-ht-data` and
`--require-vht-data` through capture-sweep. Both requirements are per capture,
not aggregate across channels/cycles; failure stops progression and retains
evidence. Reuse the existing parser and stop-on-verification-error path rather
than adding another analyzer. Before implementation, two new regression tests
failed (missing CLI arguments and sweep keywords). After implementation, all
19 monitor tests passed, including wrong-PHY/legacy rejection, matching-PHY
success on each channel, retained first failed capture, and CLI flag forwarding.
This usability change does not change the radio or resolve live qualification.
