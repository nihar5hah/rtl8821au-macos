# Approved connection direction

The user approved the native USB-driver plus macOS tunnel approach and selected
`TEST_WIFI` for the original live tests. Station commands and benchmarks
accept any compatible SSID the user specifies (1–32 bytes). Only access points
with an exact SSID match qualify for association.

Reuse the existing USB register/firmware/radio transport. Add bounded station
authentication and association for the selected AP, with calibration and
channel-appropriate transmit power. Use upstream wpa_supplicant for WPA key
negotiation; do not invent a replacement handshake or cryptographic primitive.
Secrets are entered privately on the local machine, not passed in arguments or
printed. Reject unsupported security instead of downgrading it.

After protected data is verified, expose IP packets through macOS utun using
the smallest privileged setup necessary. Keep the built-in Wi-Fi, default
route and DNS unchanged until an explicit adapter-routed test is ready.
Disconnect/error paths must release USB, stop the radio and remove only the
interface/routes created by this process. No SIP changes or kernel extension.

Completion means an actual internet connection through this USB adapter,
including address configuration, protected traffic, both bands, reconnect and
cleanup. A successful scan, firmware boot, USB write or created tunnel alone
does not meet that goal. Ordinary macOS Wi-Fi menu integration is not promised.

## Implementation/checklist

### Host integration decision rechecked 2026-09-17

The approved architecture above remains the target; native Wi-Fi-menu
integration was explicitly not promised. Recent status messages incorrectly
listed it as a required remaining deliverable. Correcting that bookkeeping does
not relax the actual internet, both-band, recovery or advanced-radio requirements.

Three possible host paths were compared:

- Retain userspace USB plus utun: already approved and hardware-exercised;
  still requires broader useful networking and live recovery qualification.
- NetworkingDriverKit: Apple's current documentation supports Ethernet, not
  a native Wi-Fi interface. An Ethernet presentation would still need the
  radio/WPA implementation and separate wireless controls; it is not a shortcut
  to macOS Wi-Fi controls. It also adds extension packaging, signing,
  entitlements and installation, outside the approved no-installer workflow.
- Private/kernel Wi-Fi integration: not selected; no supported implementation
  path was established in this check, and kernel/security changes are excluded.

Evidence: the installed Xcode DriverKit SDK exposes IOUserNetworkEthernet and
RegisterEthernetInterface. Apple's live framework documentation explicitly
limits supported networking interfaces to Ethernet. Its entitlement guide
requires a valid entitlement/signing configuration and a containing app for
extension activation. No developer account, signing identity or provisioning
profile was inspected or changed; no entitlement request was submitted.
Context7 had no matching library, so primary Apple documentation was read
directly. This is an architecture/feasibility check, not a new driver feature.

Sources checked:
- https://developer.apple.com/documentation/networkingdriverkit
- https://developer.apple.com/documentation/driverkit/requesting-entitlements-for-driverkit-development

### Approved implementation checklist

- [x] Explore current prototype and compare host networking options.
- [x] Discuss alternatives; user approves tunnel direction.
- [x] Identify test SSID; no visual design questions are needed.
- [x] Record and self-review this scope; no unrequested commit/publication.
- [x] Inspect target AP security/rates using beacon data and upstream parsers.
  Live scan: 13 target BSSIDs across both bands, WPA2-PSK/CCMP; PMF not required.
- [x] Port bounded legacy-rate TX, TX IQ calibration, descriptors and station
  management exchange. Both channel 1 and 36 APs accepted association; RX IQ
  variability remains, so non-convergent RX coefficients are not applied.
- [x] Integrate upstream WPA state machine; test initial replay/MIC/error behavior.
  Real initial handshakes pass on channels 1/36 under ASan/UBSan. Timers and
  group rekey were added later (below); pairwise rekey/reconnect remain.
- [x] Implement software CCMP with published-vector/MIC/replay/PN/RSC tests.
  Channels 1/36 hardware: authenticated DHCP OFFER and ACK, then queued RELEASE.
  One channel-1 association timeout preceded the successful repeat; cause unknown.
- [x] Implement bounded data framing, DHCP, gateway ARP and IPv4/UDP proof.
- [x] Implement a bounded utun application packet path.
- [ ] Implement a maintained connection.
- [ ] Verify adapter-only internet, both bands, cancellation and reconnect.

## Current implementation step

Monitor-first capture is now independently verified. Resume the approved
connection direction with an `ip-test` mode that retains the DHCP lease only
for a bounded gateway-ARP and UDP/DNS exchange through the USB radio. Validate
the subnet/router/lease before use; accept ARP only inside authenticated
CCMP, validate the sender against the 802.11 source, and answer requests only
for this adapter's leased address. Match DNS replies by source/destination,
checksums, random port/identifier, question and a parsed A answer. Then release the lease
and power down even when the reachability test fails. No OS route or DNS edits.

This is a dependency of utun forwarding, not a replacement completion goal.
The host kernel will supply TCP/IP for applications; do not build another TCP
stack. Current non-interactive sudo authorization is unavailable, so privileged
tunnel setup will require local authentication when the data path is ready.
Existing initial-handshake-only WPA and short lease-lifetime limits remain;
this step must not advertise a persistent connection.

- [x] Add reusable ARP/IPv4 framing and rejection self-checks.
- [x] Retain the DHCP lease for a bounded adapter-only reachability test.
- [x] Test on the approved network, then verify release and unchanged host routes.
- [x] Expose the same authenticated IP path through utun and test real applications.

Wire formats are checked against [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)
and [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html); tunnel ABI reference:
[Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/if_utun.h).
Context7 did not find a relevant XNU library, so primary sources and the local
SDK are the documentation fallback.

Initial ICMP attempts reached the gateway but produced no echo replies. A
header-only diagnostic run received three type-3/code-9 errors through CCMP;
the built-in Wi-Fi also failed ICMP while UDP/DNS succeeded. Code 9 denotes an
administrative network prohibition ([IANA](https://www.iana.org/assignments/icmp-parameters)).
The hardware test therefore uses DNS, not ICMP, as its live success criterion.
The temporary ICMP implementation and diagnostic logs were removed. This is
not a bypass of the restriction; the test uses the normally available DNS service.

## Verified IP results, 2026-09-16

- Instrumented `ip-test` on channel 36 passed WPA, DHCP, gateway ARP and a
  matching parsed DNS A answer for example.com from 1.1.1.1 through the USB
  adapter. The test then queued DHCP RELEASE/disconnect and powered down.
- The same instrumented test passed on channel 1, requiring a second DHCP
  REQUEST. RX IQ calibration remained non-convergent; previous coefficients
  were retained. Neither success proves stable reception or solved calibration.
- A repeat using the ordinary (non-sanitizer) build on channel 36 also passed
  through the DNS answer and cleanup, after a second DHCP DISCOVER.
- No macOS network interface, routes or DNS settings were changed. Default
  route remained en0, gateway 10.103.10.129. Driver queries used only the USB
  data path; the separate built-in comparison was not counted as adapter proof.
- Offline fixtures and Clang static analysis passed; no ASan/UBSan report in
  the successful hardware runs. The native DNS parser is linked from macOS,
  not installed or reimplemented. Temporary header-only debug logs are removed.
- At this IP-only milestone, application/TCP/HTTPS and OS integration were not
  tested; see the subsequent tunnel results below. Long-lived WPA/lease handling
  and reconnect remain incomplete. DNS can be intercepted by
  networks; this test is not a TLS identity or unrestricted-internet claim.

## Tunnel implementation step

Use a standalone helper linked only against macOS libraries, authorized through
the local macOS administrator dialog. It connects to the driver's owner-only
Unix socket; both ends verify peer credentials. No Wi-Fi secret goes to the
helper. After the existing lease/ARP checks, it accepts only the leased IPv4
address and one explicit test IPv4 destination, creates a new utun, configures
a /32 and an interface-scoped host route for that destination, then transfers
the utun descriptor to the unprivileged driver. The destination defaults to
1.1.1.1; it may be selected explicitly for an HTTPS endpoint known to be reachable.
It cannot edit default routes, DNS or existing interfaces. Reject an address
already assigned to another local interface. No helper installation/service.

The first `tunnel-test` session lasts 30 seconds and requires a 60-second or
longer lease. Reuse the current ARP and protected-data path. Forward only valid
IPv4 between that leased address and the selected destination; support normal host TCP/UDP bytes
without rebuilding TCP. Packet-family headers, lengths, source/destination and
MTU are checked at the tunnel boundary. No payload logging. The initial version
aborted on EAPOL; the maintenance step below adds group-key handling without
claiming complete rekey support. Count USB-to-host/host-to-USB
packets, then verify a real interface-bound application externally.

Helper disconnect/watchdog triggers scoped-route deletion and interface-down;
closing the final utun descriptor removes the new interface. Parent cleanup
closes its descriptor before asking the helper to finish, then checks the
cleanup acknowledgment. Cancellation and failures use the same path. Existing
default route, DNS and other utun interfaces must remain unchanged.

- [x] Implement privilege-isolated setup and descriptor transfer with offline checks.
- [x] Integrate bounded tunnel packet forwarding and rejection fixtures.
- [x] Verify local authorization, real bound application traffic and cleanup.

## Verified tunnel results, 2026-09-16

- Local administrator authorization launched the temporary helper, linked only
  to libSystem. The USB/WPA driver ran unprivileged. No installation or service.
- Channel 36: interface-bound application UDP/DNS passed through utun9. Separate
  tests to example.com's selected IPv4 endpoint established TCP and returned
  HTTP 302 pointing to the network's login portal. HTTPS through the USB adapter
  failed; native curl through en0 to the same endpoint returned HTTP 200.
- The user explicitly said not to sign in. No portal authentication, MAC spoofing,
  or bypass is permitted or performed. Network reachability is limited, not a
  claim that a maintained driver or unrestricted internet is complete.
- Three normal runs completed cleanup. After the review fixes, channel 1 passed
  application DNS with one packet in each direction, then Ctrl-C produced the
  expected interruption status, helper cleanup acknowledgment and radio power-down.
  utun9 and its scoped route were gone afterward. Default routing remained en0;
  the before/after DNS snapshot SHA-256 matched in all these runs.
- Normal/sanitizer self-checks and Clang analysis passed. Independent review
  identified unbounded child waits, curl configuration inheritance and missing
  helper-only build-directory creation. Fixed all three. Added child timeout,
  cancellation and reaping fixtures; built both helpers in a fresh temporary
  directory. The final edits have not had a second independent review.
- Setup/teardown child commands have two-second deadlines and a bounded kill/reap
  interval. Cleanup commands still run after cancellation. Failures are reported,
  not represented as a guarantee that the OS completed a route operation. Closing
  the final utun descriptor removes its interface. A hung parent retaining its
  descriptor can delay interface destruction even after helper watchdog cleanup.
- No configured-tunnel USB unplug, SIGKILL/watchdog or sleep/wake hardware test
  has been performed. Persistent WPA timers/rekey, lease renewal, reconnect,
  broad routing, calibration reliability and sustained throughput remain.

## Connection-maintenance step

Continue the approved maintained-connection direction without reopening approval
questions. Reuse the linked upstream event loop in a nonblocking pump inside the
existing USB loops; a second timer implementation or background thread is not
needed. Run due timers during the initial handshake, DHCP and application phases.
Add a bounded handshake timeout and cancel it on completion/destruction.

Route both plaintext initial EAPOL and authenticated CCMP EAPOL through the same
upstream state machine in every receive phase. Build each outbound EAPOL radio
frame when it is queued, using the then-current key and consuming its packet
number exactly once. Keep normal application traffic gated on WPA completion.
Verify real encrypted GTK changes, retransmission/replay/MIC rejection and
unchanged pairwise counters using local fixtures before hardware regression.

This step enables group-key rekeying; retain the explicit PTK0-rekey rejection
until old/new pairwise-key overlap and lost-message recovery are implemented
and tested. A group fixture is not evidence of a live AP rekey or a fully
maintained connection. Lease renewal, reconnect and extended sessions follow.
No network-wide rekey, deauthentication or portal sign-in will be triggered.

- [x] Pump upstream timers in all connected receive loops and test timer lifecycle.
- [x] Prepare EAPOL frames at queue time and test key/PN ownership.
- [x] Process authenticated group rekeys in DHCP and IP paths with regression fixtures.
- [x] Repeat adapter-only live networking and record exactly what was observed.

Documentation lookup used Context7's hostap index, then the pinned upstream
`src/rsn_supp/wpa.c` and `src/utils/eloop.c` for exact callback ordering and
run/terminate semantics. Public API reference:
[hostap event loop](https://w1.fi/wpa_supplicant/devel/eloop_8h.html).
No upstream AP-control examples were executed on the shared network.

### Maintenance validation, 2026-09-16

- Normal and fully instrumented self-checks plus Clang static analysis passed.
  Synthetic frames exercise outer CCMP tag rejection, inner EAPOL MIC rejection,
  actual GTK unwrap/install and encrypted group reply with a checked EAPOL MIC.
  Both outer-PN and inner-counter replay fail without key/counter reset. A repeated
  same-key install preserves group receive PN; traffic using the new GTK decrypts.
- The queue fixture decrypts a prepared reply using its original PTK after a
  replacement-key callback, and rejects it under the replacement key. Initial
  M4 remains plaintext because it was queued before first key installation.
  Application data stays blocked while the state is negotiating keys.
- Timer fixtures run already-due callbacks, preserve/cancel future callbacks,
  repeat the event-loop pump, expire a handshake and cancel a pending timer on
  session destruction. No separate scheduler or new dependency was added.
- Instrumented channel-36 IP regression passed WPA, DHCP, gateway ARP, DNS and
  power-down. Channel 1 first timed out after DHCP OFFER and three REQUESTs;
  the next run passed after a second DISCOVER. RX IQ did not converge in these
  runs. This does not resolve the pre-existing calibration/DHCP reliability issue.
- An ordinary channel-36 tunnel run carried a real interface-bound DNS request
  and reply after these changes, then removed its interface/scoped route and
  powered down. WPA summary was two EAPOL messages received/sent and two key
  installs: no subsequent key rotation was observed in that run. The default
  route remained en0 and the before/after DNS snapshot hash matched.
  No portal sign-in or shared-network rekey was
  attempted. Live AP group-key rotation is not proven by these short tests.
- Independent read-only review identified the existing broadcast-only GTK
  classification. Added authenticated IPv4/IPv6 multicast and foreign-unicast
  fixtures; `make test` failed at the first multicast case, then passed after
  replacing the broadcast equality check with upstream's multicast predicate.
  This fixes software group-key decoding, not managed hardware filters or host
  multicast delivery. No over-engineering finding survived the scoped Ponytail
  review. Final multicast changes were not independently re-reviewed.
- The review sandbox could not execute the file-writing monitor fixture or
  debugger; its review evidence was source-level. Main-workspace normal and
  sanitized suites did run successfully. Twenty repeated sanitized suites
  also passed with the final multicast fixture/fix.

## Lease-maintenance step

Continue the approved native connection design using the existing DHCP/ARP/CCMP
path, not another DHCP dependency or a second networking service. Track the
lease from its DHCPREQUEST send time. Parse/default/validate renewal and
rebinding intervals, send unicast renewal to the current server, then broadcast
rebinding if needed. Correlate ACK/NAK with the outstanding transaction. Expiry
or NAK stops forwarding and tears down the owned interface; reconnect remains
a subsequent step. Never release an expired or rejected lease.

Use a clock that includes elapsed sleep time. Preserve the interface address,
mask and gateway across an accepted renewal; changed topology fails closed
until interface reconfiguration is implemented. Resolve an on-link DHCP server
separately when it is not the gateway. A new lease must still be live at receipt.
Expose a bounded early `renew-test` through this same path to verify a genuine
server ACK without waiting for a long server-assigned T1.

Allow a selected longer tunnel-test duration, still with one scoped destination
and no default-route/DNS changes. Refresh only the temporary helper's liveness
watchdog; this never substitutes for a server-granted lease extension.
Keep the existing short test as default. No portal sign-in or shared AP changes.

- [x] Add lease wire/timer/ACK/NAK/expiry fixtures and integrate renewal into IP forwarding.
- [x] Add bounded helper heartbeat handling and selectable tunnel duration.
- [x] Verify early renewal and post-renewal traffic on authorized hardware.
- [x] Review changed lease/lifecycle logic and record limits.

Wire and timing references: [RFC 2131 section 4.4.5](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5),
[RFC 2132 options 58/59](https://www.rfc-editor.org/rfc/rfc2132.html#section-9.11).

Verified early renewal on channels 36 and 1 under ASan/UBSan: each run completed
WPA2, initial DHCP, gateway ARP, a correlated renewal ACK, then a matched DNS
answer through the USB adapter. Each ACK granted 86,400 seconds, T1=43,200 and
T2=75,600. Both queued RELEASE and station disconnect and powered down without
changing macOS interfaces, routes or DNS. RX IQ did not converge in either run;
existing RX correction was retained. These are early renewals, not live T1/T2
or expiry tests, and no subsequent WPA key rotation occurred.

Offline checks cover renewal/rebinding wire fields and checksums, timer defaults
and invalid ordering, exact T1/T2/expiry boundaries, NAK, wrong-server and
duplicate replies, topology changes, delayed ACKs, early/infinite leases and
clock failure/backward time. Fresh transaction IDs per renewal attempt prevent
a delayed older ACK from being accepted against a newer request timestamp.
The lease clock includes sleep, but real sleep/wake is not qualified. The
gateway MAC remains a single cached entry; gateway changes and reconnect are
not implemented. Helper heartbeat checks cover silence, malformed control and
EOF; only the driver's server-validated lease state authorizes leased traffic.

The selected 90-second tunnel test stopped at the local administrator-authentication
wait with `LIBUSB_ERROR_ACCESS`, before USB initialization or interface creation.
It did not exercise the longer forwarding window. No repeat authorization prompt
was opened. No helper/launcher remained and the interface inventory was unchanged.
Thus live heartbeat survival beyond the old 45-second watchdog remains unverified.
The full normal/sanitized/helper/static-analysis check passed, followed by twenty
successful repeated sanitized driver suites. No captive-portal sign-in was attempted.

Independent GPT-5.6 Sol high-effort, read-only review reported no substantiated
correctness, security, lifecycle or actionable Ponytail findings in the scoped
lease/parser/timer/integration and helper-heartbeat code. Report:
`.agent-artifacts/review/lease-review.md`. It did not run hardware or runtime
tests; those results above are from the main workspace, not the reviewer.

## Association-loss handling step

Continue the approved maintained-connection work at the shared receive boundary.
Accept unprotected deauthentication/disassociation only with complete header,
reason and appended FCS, no fragmentation/DS/protected/order flags, selected
AP transmitter/BSSID, and this station or broadcast destination. The current
non-PMF profile cannot authenticate those management frames; address matching
is not proof of sender identity. No real-network disconnect injection test.

Reuse upstream's disassociation notification and the existing disconnected
state/cleanup paths rather than add another event loop or per-phase handlers.
Clear queued radio frames and local keys on terminal state transitions; ignore
later EAPOL/data until a new session is explicitly initialized. Enable the
missing disassociation subtype in the station's radio management filter and
check readback. All existing receive callers then stop via flushEapol and their
existing cleanup. Reconnect, silent AP loss and sleep/wake remain subsequent
requirements, not implied by this step.

- [x] Reproduce ignored disconnect with a shared-receive fixture.
- [x] Implement and test address/flags/bounds, terminal state and key cleanup.
- [x] Check normal hardware connection and firmware filter readback.
- [x] Record regression/review evidence and remaining limitations.

The new `make test` fixture first failed with "addressed AP disconnect ignored
by shared receive path". After the fix, all 12 combinations of deauth/disassoc,
unicast/broadcast and associated/handshaking/completed state pass. Truncated
headers/reason/FCS, wrong recipient/transmitter/BSSID, protocol version,
fragment and DS/protected/order flags do not disconnect. Retry frames are
accepted. Checks verify erased local keys, packet counters and queued frame,
canceled handshake timeout, and no later old-key traffic, M1, queue or key/state
callback can revive the terminal session. Upstream disassociation notification
clears its own security association. No new dependency or alternate event loop.

Normal/sanitized driver and helper tests and Clang static analysis passed.
These synthesized RX fixtures test the dispatcher; they are not over-the-air
disconnect, utun cleanup during AP loss, or full reconnect proof.

The channel-36 sanitized hardware regression passed filter readback, WPA2,
initial DHCP, early lease renewal, post-renewal DNS, RELEASE/disconnect and
power-down. The first channel-1 run passed filter readback but timed out at
authentication after three attempts, before the changed WPA receive path ran.
RX IQ remained non-convergent in both runs. This does not establish the cause
of the intermittent connection failure or qualify reliability. Twenty repeated
sanitized selftests passed.

The channel-1 repeat passed through renewal and post-renewal DNS, with two
DISCOVER and two initial REQUEST attempts. Both successful runs queued RELEASE
and their own station disconnect and powered down. Neither observed an AP-origin
disconnect or subsequent key rotation. Default route remained en0, DNS snapshot
hash matched, and no macOS interface was added. No local authorization prompt or
portal sign-in occurred during this step.

The independent GPT-5.6 Sol high-effort correctness/security/lifecycle and
Ponytail review reported no findings in the scoped association-loss code:
`.agent-artifacts/review/disconnect-review.md`. This was static review, separate
from main-workspace runtime evidence. The existing shared dispatcher and
upstream [disassociation API](https://w1.fi/wpa_supplicant/devel/wpa_8h.html)
were reused; no parallel connection-state mechanism was added.

A subsequent channel-36, five-second passive beacon-only monitor regression
received 4,111 frames and saved 329; the independent PCAP verifier confirmed
227 valid-FCS beacons and 102 marked corrupt frames. Owner-only artifact:
`build/disconnect-check.DgSk7F/beacons.pcap`. Monitor state checks and power-down
passed. This rechecks beacon capture, not new control/data-capture qualification.

## Cold reconnect step

Reuse the complete firmware/radio/session path after verified power-down, keeping
the same claimed USB device and volatile PMK in one process. Do not reuse PTK,
GTK, packet counters, DHCP lease, AP scan results or pending USB transmit frames.
Add `reconnect-test FILE SSID 1|36`: require two successful adapter-only IP/DNS
sessions within at most four total attempts. Prompt once; each attempt performs
fresh scan, calibration, association, WPA and DHCP. Back off 2/4/8 seconds
between attempts; Ctrl-C stops the wait. The two-success test deliberately
disconnects only its own station using the existing cleanup, not other clients.

Retry only cleanly powered-down timeout/no-beacon or explicit association-loss
outcomes. Security/lease rejection, unsupported profiles, I/O or cleanup errors
remain terminal. Distinguish association loss from generic USB ACCESS errors;
do not turn all errors into retries. No macOS helper/interface changes, portal
sign-in or extra password prompts. This verifies cold rejoin/retry groundwork;
persistent utun reconnect, silent link loss, hot-unplug recovery and continuous
networking remain requirements, not claimed by this diagnostic.

- [x] Add bounded retry policy fixtures and fresh-session integration.
- [x] Verify two sessions in one process with one hidden password prompt.
- [x] Check cancellation/terminal failures, normal regressions and review.

The brainstorming skill is applied within the existing approved connection
direction. The referenced writing-plans skill is unavailable; this checklist
is the local implementation plan. No unrequested commit or publication.

Channel 36 under ASan/UBSan completed two successful fresh WPA/DHCP/gateway-ARP/
DNS sessions in one process with one hidden password prompt. The first needed
three DHCP DISCOVER attempts; the second completed on first DISCOVER/REQUEST.
Power-down succeeded between sessions; firmware, scan and association ran
again after the two-second backoff. RX IQ did not converge on the first session
but converged on the second; this is not proof of consistent calibration.
Both sessions queued RELEASE and their own disconnect and the process exited
successfully after the second power-down. This proves planned cold rejoin,
not recovery from a real AP-origin loss or persistent application sockets.

Channel 1 completed two successful sessions in three attempts. Attempt 1 needed
two DHCP REQUESTs; attempt 2 timed out after three DISCOVERs, powered down and
automatically retried after four seconds. Attempt 3 completed authentication
on its third management attempt, DHCP on its third REQUEST, then gateway ARP
and matched DNS. This is live recovery from a DHCP timeout, not an AP disconnect.
RX IQ did not converge in any of those three attempts. Connection reliability
is still unresolved despite successful bounded recovery.

A timeout-classification check subsequently failed because the WPA handshake
timer discarded its cause and became a generic ACCESS failure. The session now
retains its failure cause (timeout or explicit association loss); generic
security/access failures stay terminal. The fixture went from red to green.
After that correction, full checks passed, and Ctrl-C during reconnect-test's
initial channel-36 scan powered down and exited INTERRUPTED after one attempt
without retrying. Backoff cancellation is covered by the policy fixture/source
flow; it was not the phase interrupted in that live run.

With the final timeout-cause correction, another twenty sanitized selftest
runs passed. The ordinary channel-36 ip-test also passed WPA/DHCP/gateway ARP/
DNS and power-down (two DISCOVERs, one REQUEST). Built-in default route stayed
en0, the DNS snapshot hash matched, and the interface inventory was unchanged.
No root helper, portal sign-in or new macOS interface was used in these tests.

Independent read-only GPT-5.6 Sol high-effort review found two issues, both
verified against current code and fixed. Its report is
`.agent-artifacts/review/reconnect-review.md`:

- Upstream's reconnect callback can mean rejected PTK0 rekey, not received
  deauthentication. A callback fixture reproduced the incorrect retryable
  classification; the callback again remains terminal. Only received matching
  AP disconnect marks explicit association loss. The fixture now passes.
- A signal arriving during successful final cleanup could still count that
  attempt as success. Main now checks cancellation immediately after the
  attempt returns, before success accounting. This placement was source-checked;
  the exact cleanup-time signal race was not live-injected.

The Ponytail pass found no actionable over-engineering. Full normal/sanitized/
helper/static-analysis checks passed after these fixes. No independent second
review is claimed. Earlier hardware rejoin results preceded these two final
policy/cancellation corrections; those changed branches have offline/source
evidence, not a new hardware rekey or cleanup-race test.
Twenty additional sanitized selftests passed with both review fixes applied.

## Reusable tunnel-helper step

Reuse one explicitly authorized temporary helper/control connection across
bounded reconnect attempts. Do not overlap interfaces or keep an old DHCP
address routed during a new association. The driver closes its utun descriptor,
requests cleanup, waits for acknowledgment, then may configure a fresh lease.
The helper keeps its authenticated peer and first destination pinned; it checks
duplicate local addresses again on every configuration. Fixed ifconfig/route
commands, one scoped destination, no default-route/DNS changes and no installed
service remain unchanged. Any cleanup/protocol failure is terminal.

Version the greeting (`2`) to reject mismatched old binaries before configuration.
Idle accepts heartbeat `H`, configure `C` plus eight IPv4 bytes, or EOF. Active
accepts heartbeat `H`, drop `D`, or EOF. Drop removes owned route/interface and
closes helper FD before acknowledging `C`; EOF cleans up and exits. Invalid
state/command, short payload, helper signal or idle/active watchdog expiry
fails closed. Keep five-second control I/O bounds, 120-second idle watchdog,
45-second active watchdog and parent eight-second cleanup acknowledgment bound.

Add `tunnel-reconnect-test` using the existing two-success/four-attempt runner
and selected tunnel duration. It authorizes once when explicitly run, resets
the interface between attempts, and requires bound application traffic in each
successful window. It is not a persistent/default internet connection. Do not
run it now or reopen authorization. Validate protocol/FD lifecycle without root;
real repeated utun creation/removal remains unverified until local authorization
is completed in a future live test. No portal sign-in or network disruption.

- [x] Implement versioned helper idle/active/drop states and single-session cleanup.
- [x] Add parent reset and bounded tunnel-reconnect command using the existing runner.
- [x] Test two control cycles, state/EOF/error/partial-input handling and FD closure.
- [x] Run checks and independent review; record exact unverified hardware boundaries.

This follows the approved connection direction and brainstorming checklist;
writing-plans is unavailable, so this local checklist remains the plan. No commit.

Local validation: `make -s -j4 check` passed (normal and ASan/UBSan driver/helper
selftests plus Clang static analysis), followed by twenty paired sanitized
selftests. The intentional failed-ack fixture prints a cleanup warning before
its PASS; no actual interface is involved. Six invalid CLI duration/address/
channel cases exited with status 2 before any prompt. The helper still links
only libSystem. Default route remained en0 via 10.103.10.129; DNS hash and full
interface list matched the baseline. No driver/helper process remained after
checks. These tests used local sockets and /dev/null, not real utun recreation,
route deletion, application rebinding or a new hardware association.

The scoped independent GPT-5.6 Sol high-effort source review found no
substantiated correctness, security, lifecycle or Ponytail complexity findings
in the reusable-helper implementation. Report:
`.agent-artifacts/review/helper-reuse-review.md`. This is source review and
offline evidence, not certification of privileged runtime cleanup. No portal
sign-in, administrator prompt, installer, commit or push was performed.

## RX calibration investigation, 2026-09-16

Current hardware reproduced non-convergent RX with stable TX. This remains a
real reliability gap, not evidence that the hardware itself is defective or
that RX calibration alone causes all DHCP/authentication retries. The pinned
`rtw8821a_iqk`/`rtw8821a_iqk_rx` and register definitions were compared with the
port; the online [reference implementation](https://github.com/lwfinger/rtw88/blob/master/rtw8821a.c)
was also checked. No source update or dependency change was made.

The strict, agent-runnable reproduction (run from this workspace) is:

```sh
set -o pipefail
./build/t2u calibrate references/rtw88/firmware/rtw8821a_fw.bin TEST_WIFI 36 |
  awk '/calibration sample=|RX calibration|TX IQ calibration|powered down/ {print}
       /RX=measured/ {rx=1} /powered down/ {down=1}
       END {if (!rx || !down) {print "FAIL: stable RX calibration required"; exit 1}}'
```

This exited 1 with TX=(510,-15), RX samples (494,-9), (518,29), (517,-3),
RX unchanged, and completed power-down. It asserts the unresolved RX condition;
the existing `calibrate` exit code by itself only requires TX convergence.

Ranked hypotheses: a reference-sequence mismatch, insufficient phase settling,
then genuine measurement variability from other initialization/RF/environment
factors. One variable was changed at a time, without loosening thresholds or
applying non-convergent RX coefficients:

| Check | Live result |
| --- | --- |
| Original sequence, channel 36 | 0/5 converged, including three repeats after reverting the timing experiment |
| Extra 50 ms before each RX shot, channel 36 | 0/3 converged; delay removed |
| Arm once before retries, matching the reference loop, channel 36 | 0/3 converged; experimental change removed |
| Immediate versus 10 ms delayed result reads, channels 36 and 1 | All 12 X/Y readings matched their delayed readings; neither run converged; instrumentation removed |

These are small bounded experiments, not statistical proof that all timing or
sequencing causes are excluded. The delayed reads did not reveal a result-latch
race. All 13 runs converged TX and powered down; they performed no association,
portal login or host interface setup. Existing correction was retained on RX
failure. The original calibration code is restored, with no DEBUG tags. Do not
repeat these same changes without new distinguishing evidence; investigate
other RF/initialization factors or obtain a same-device reference-driver
comparison. Calibration remains unresolved, and this does not complete the
maintained-connection objective.

After reverting every experiment, `make -s -j4 check` passed, including normal
and sanitized driver/helper tests and Clang analysis. A fresh ordinary
channel-36 `ip-test` then passed authentication/association, WPA2, DHCP on the
first DISCOVER and REQUEST, gateway ARP and the matched adapter-only DNS answer.
It queued RELEASE/station disconnect and powered down. RX still did not
converge during this successful connection, further limiting any causal claim
about calibration and packet loss. No new helper authorization or portal login
was attempted; default route/DNS/interface list remained unchanged afterward.

## Silent AP receive-loss step

Continue the approved maintained-connection design without another approval
question, as requested. Options considered: receive-liveness watchdog (selected,
reuses existing RX path), explicit active probes/TX-ACK tracking (more radio
protocol work), or only waiting for data/application timeouts (leaves an idle
tunnel unaware of AP disappearance). No portal login or new administrator prompt.

Use a fixed 15-second monotonic receive-liveness deadline from association.
Refresh only for a fully parsed beacon matching AP transmitter/BSSID, broadcast
destination, advertised channel when present and expected or hidden SSID, with valid FCS and management
framing (hidden SSID means zero-length or all-zero bytes); or a successfully
decrypted, fresh-PN CCMP packet. Unprotected EAPOL,
bad MIC/replay, unrelated/malformed beacon and bad CRC do not refresh. Beacons
remain unauthenticated in this profile: this is availability detection, not
proof of peer identity, TX delivery, internet access or association retention.
An AP that still beacons but forgot this station is not detected by this step.

Check the deadline before RX acceptance, upstream timer-loop completion and
protected/queued sends. Expiry notifies the upstream supplicant, marks the
existing retryable association-loss cause, clears keys/counters/queued traffic,
and lets existing tunnel cleanup and bounded cold-retry policy run. A clock
failure/backward jump is terminal I/O failure, not an endlessly retryable loss.
Never refresh or revive an expired/disconnected session with a late packet.
Reuse the existing monotonic clock helper; no new event loop, service or probe.

- [x] Inspect current shared RX, timer, send and cleanup callers; select scope.
- [x] Record design and limitations; no visual or unanswered choice is needed.
- [x] Add deadline and strict refresh policy plus deterministic regression checks.
- [x] Run normal/sanitized/static checks and scoped independent/Ponytail review.
- [x] Verify accepted live beacons and ordinary connectivity on both bands.

The brainstorming design uses this existing document and checklist. The
writing-plans skill is unavailable, so this is the implementation-plan fallback.
No commit. Hardware AP disappearance and privileged tunnel teardown after it
remain unverified unless explicitly observed; do not disrupt the shared AP.

The initial `make -s test` regression failed with "silent AP receive timeout
not enforced by the shared tick" while the old code kept WPA_ASSOCIATED. The
deadline implementation made it pass. Added tests cover the 14,999/15,000 ms
boundary, backward/failed clocks, key/PN/queue erasure, terminal state, beacon
length/flags/address/SSID/channel/CRC rejection, hidden/absent-channel beacons,
plaintext EAPOL not refreshing, valid CCMP refreshing and bad MIC/replay not
refreshing. Late beacons/data cannot reopen an expired session. The shared
beacon parser now rejects malformed or contradictory channel declarations.

`make -s -j4 check` and twenty further sanitized selftests passed with the final
plaintext-EAPOL/flag fixtures. Sanitized `ip-test` passed WPA2, first-attempt
DHCP DISCOVER/REQUEST, gateway ARP and matched adapter-only DNS on channel 36
(35 accepted beacon refreshes) and channel 1 (31). Both queued RELEASE/station
disconnect and powered down. RX IQ happened to converge on channel 36 but not
channel 1; no calibration change or calibration fix is claimed.

A separate five-second sanitized passive monitor regression on channel 36
saved 262 beacon records: 177 valid FCS, 85 bad FCS, independently checked by
`tests/verify-monitor.py`. The file is owner-only 0600 at
`build/linkwatch-monitor.r7ixUD/beacons.pcap`. Default route remained en0 via
10.103.10.129; DNS hash and complete interface list matched the baseline.
No portal login, new admin prompt, installed service, commit or push. These
short hardware tests prove live refresh and ordinary traffic, not a >15-second
idle tunnel, actual AP disappearance or privileged teardown on that event.

Independent source review (`.agent-artifacts/review/link-liveness-review.md`)
found three issues. Zero-filled hidden SSIDs had already been addressed while
the review was running; the final code accepts zero-length/all-zero forms and
tests both. The HT Operation IE must have a 22-byte body, as defined by upstream
`struct ieee80211_ht_operation`; a new fixture tries every length 0..255 with a
valid outer FCS. It first reproduced "malformed HT Operation refreshed AP
liveness", then passed after correcting the shared parser. Initial clock failure
now records I/O failure and the production caller propagates it. Supplying the
initial monotonic timestamp to `startWpa` makes that failure injectable without
a global fake clock; the fixture checks failure before supplicant allocation.
Generic startup errors retain their prior classification. All callers were
updated, full normal/sanitized/helper/static checks and twenty further
sanitized driver tests passed. No independent second review is claimed. The
Ponytail pass found no removable abstraction or unnecessary regression fixture.

Post-review-fix hardware checks: sanitized channel-36 `reconnect-test` passed
two fresh WPA/DHCP/ARP/DNS sessions in two attempts, with 35 and 75 accepted
beacons. The second session required a second DHCP DISCOVER; both powered down
cleanly. A final sanitized channel-1 `ip-test` passed with first-attempt DHCP
and 32 accepted beacons, then powered down. RX IQ remained non-convergent in
all three sessions, with old correction retained. Default route and DNS hash
still matched the baseline; no driver/helper remained. The final interface
snapshot additionally listed en9/en13, so the final full inventory did not
match the earlier baseline. No helper/interface-creation command was run in
this step; the additional interfaces were left untouched.
The runtime checks validate the final stricter beacon parser and normal/cold
rejoin paths, not a physical AP-loss event or long-lived application networking.

## Authorized protocol-2 tunnel validation — 2026-09-16

After the user confirmed readiness for native administrator authentication,
the sanitized channel-36 `tunnel-test` completed its 90-second ready window.
WPA2 succeeded; DHCP used two DISCOVER and two REQUEST attempts. This run's RX
IQ measurement converged, which does not resolve the previously observed
variability. The helper created utun9 with lease 10.103.10.177 and only the
interface-scoped route to 1.1.1.1.

The existing application verifier passed interface-bound UDP/DNS, then failed
HTTPS with curl status 35 (TLS setup failure). Four additional independently
correlated DNS probes bound through the verifier's existing socket helper
passed at elapsed 0.0, 20.1, 40.2 and 60.2 seconds. These validate application
traffic beyond the active helper's 45-second watchdog and sustained RX
liveness, not unrestricted internet, AP disappearance or lease expiry.

The driver reported host_to_USB=14, USB_to_host=11, dropped=0 and 948 accepted
link beacons, acknowledged tunnel cleanup, queued DHCP RELEASE/station
disconnect and powered down; process exit was zero. The owned utun9 and scoped
route disappeared and no driver/helper remained. Default en0 via 10.103.10.129,
DNS SHA-256 334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5,
and the full pre-run interface inventory (including unrelated en9/en13) were
unchanged. No portal authentication or system-wide networking change occurred.

A subsequent authorized sanitized `tunnel-reconnect-test` on channel 36
completed two 30-second windows in two attempts, exiting zero. One helper PID
(4506) was observed in both windows, with a single authorization for the run.
Each fresh WPA/DHCP session required two DISCOVERs and one REQUEST; RX IQ did
not converge in either, and the existing correction was retained. Separately
started application verifiers passed bound DNS in both windows and failed
TLS setup with curl status 35. Each driver window reported host_to_USB=10,
USB_to_host=7 and dropped=0; accepted beacon counts were 310 and 320.

The helper's final output reported two successful scoped-route add/delete
cycles. Both windows printed utun9: the OS reused the name, not a demonstrated
preservation of application sockets. Cleanup acknowledgments preceded fresh
configuration; the transient absence between windows was not independently
sampled. Final process/interface/route inspection confirmed no driver/helper,
utun9 or its destination route remained, with the full baseline interface
list, default route and DNS hash unchanged. This validates bounded planned
reassociation and helper reuse, not actual outage/hotplug recovery, persistent
networking, unrestricted internet or every advertised radio capability.

## Full-driver continuation: session LED and transmit evidence

The active goal remains full usable adapter support, including the user's
monitor, injection, hotspot and higher-speed priorities. The previous turn
established live USB detection and the missing LED implementation; it did not
fix or physically validate the LED. This continuation implements the missing
session lifecycle before working on correlated transmit reports. Neither step
is a substitute for the remaining full-driver requirements.

Choose a steady firmware-active LED rather than throughput blinking (requires
a new activity timer) or association-only indication (misleading for passive
monitor use). Use the pinned `rtw8821a_led_set` GPIO8/LED configuration sequence,
preserving unrelated bits. On after firmware readiness, off on every attempted
power-down, including errors/cancellation. Read back the owned bits; any USB or
readback failure is reported. Always attempt the remaining power-down sequence
even if LED cleanup fails. No network or factory calibration changes.

The logical register-state predicate gets exhaustive small offline checks.
Run normal/sanitized/static checks and a finite passive capture; ask only for
an optional observation of the physical light. Readback is not proof that this
board's LED illuminates. Default network settings and unrelated devices remain
untouched. No new approval loop: the user requested continued full-driver work.

- [x] Inspect live/current source and pinned reference; identify missing LED lifecycle.
- [x] Compare steady-active, blinking and association-only indication; choose steady-active.
- [x] Implement shared LED lifecycle and readback tests; run full checks.
- [x] Test passive capture/cleanup and record physical observation separately.
- [x] Implement correlated TX-report evidence for the later bounded injection path.

Brainstorming uses this existing design/checklist; writing-plans is unavailable.
No commit or narrowed success definition. Broader readiness still requires the
capability inventory, sustained networking, radio qualification, AP/client and
injection tests, and recovery/cleanup evidence.

TX-report design: choose a new bounded `tx-report-test FILE SSID 1|36` using
the existing management exchange, rather than changing every normal packet or
adding an unbounded report queue. Each authentication/association attempt gets
a distinct nonzero 6-bit firmware token in descriptor SW_DEFINE plus SPE_RPT;
recompute the existing descriptor checksum. Never wrap/reuse a token within
the process. At most six management attempts occur in this command.

Parse only the pinned firmware's C2H CCX v0 report with checked length/type and
token. Require both the matching addressed AP response and firmware ACK,
regardless of arrival order, within the existing bounded attempt window.
Explicit report failure/malformed matching reports stop the test; timeout does
not count as success. Normal join/WPA/data commands retain their behavior and
do not request reports. Disconnect stays a bounded station-only cleanup.
No raw arbitrary injection, deauthentication of other stations or portal login.
Firmware ACK is link-layer evidence, not application delivery or cryptographic
proof of receiver identity. Reference: `tx.h`, `fw.h` CCX v0 definitions and
`tx.c` report enable/handle. Test malformed, unmatched, duplicate/late tokens,
descriptor checksum/bit preservation before live use. Both response orders and
the exchange deadline also require review; decoder checks alone do not test
the USB exchange's event ordering.

LED evidence: sanitized channel-36 45-second passive beacon capture in
`build/session-led.DM2wWB/active.pcap` completed, with on/off register readback
and power-down reported. Independent `verify-monitor.py --channel 36` passed:
2667 records, 1608 valid FCS, 1059 bad FCS. Physical illumination remains
unconfirmed. Default en0 gateway and DNS hash are unchanged. Current interface
inventory no longer includes en9/en13; no code here creates/removes these.

TX-report implementation and exhaustive token/status, short-input, unrelated
event and checksum checks now pass `make -s -j4 check` (normal, sanitized,
helper, Python and static checks). Independent review completed below.
Truncated CCX reports fail closed even when too short to identify their token.

Hardware reproduction and fix (2026-09-17 local): the initial sanitized
`tx-report-test ... TEST_WIFI 36` received three authentication responses but
no CCX report, and exited TIMEOUT after power-down. Pinned
`rtw88xxa.c:1217,1233` enables report generation in FWHW_TXQ_CTRL+1 and separately
sets management ACK reporting (bit 12 of the dword). Added the missing byte
0x421 low-five-bit enable/readback only when txReportTest is selected.
The identical test then exited 0 with ACK tokens 4/8 and authentication/
association responses. Channel 1 also exited 0: tokens 4/8 ACKed but AP responses
were absent; token 12 plus response completed authentication, and token 16 plus
response completed association. No ACK-only attempt was treated as success.
Both observed successful exchanges had ACK before response; reverse order is
source-reviewed, not live-observed. Standard sanitized channel-36 join-test
also passed without requesting reports. Each run powered down; no test process
remained. Default gateway 10.103.10.129/en0, DNS SHA256
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5 and the pre-test
interface set were unchanged. RX IQ remained nonconvergent: no calibration fix
or general injection/throughput/AP capability is claimed from these tests.

Independent source review: `.agent-artifacts/review/led-tx-report-review.md`
reported one validated deadline issue and no over-engineering findings.
Fixed it by capping each USB IN timeout to min(100 ms, remaining attempt time),
never passing zero (libusb's infinite wait), and processing partial returned
records even when the read completes at its deadline. Added exhaustive 0..2100
ms budget checks plus backward/invalid-clock checks; full checks passed again.
The deadline bounds submitted reads, not exact over-air reception timestamps
(which this transport does not expose). No second independent review is claimed.
The final sanitized channel-36 tx-report-test passed again with ACK tokens 4/8,
both AP responses, station disconnect and LED-off/power-down. This run's RX IQ
did converge (519,-3 and 519,-4 matched); earlier runs did not, so the existing
intermittent calibration limitation remains. No further source edits followed
that live regression. Default route, DNS and interface set remained unchanged.

Next full-goal work: extend this verified report mechanism into controlled
transmit/injection capability with independent receiver evidence, then AP mode
with the user's iPhone and HT/VHT data qualification. The management diagnostic
does not satisfy those requirements. Maintained networking/recovery and
ordinary macOS integration also remain open; the full-driver goal stays active.

## Monitor HT metadata continuation

The prior turn made verified progress on firmware ACK reports. This turn
addresses the user's monitor priority while keeping injection/AP/networking
requirements open. Compared with a private sidecar or guessed Mbps values,
standard Radiotap MCS metadata is directly usable by capture tools and can
mark unknown fields honestly. Add field 19 for descriptor rates 12..43:
MCS index 0..31, and bandwidth only when the descriptor reports 20/40 MHz.
Do not infer guard interval, coding, STBC, RSSI or TSF. VHT remains unreported
until its full field semantics can be supported. Legacy headers stay identical.
Reference: pinned rtw88 rx.h/rx.c/main.h and radiotap.org/fields/MCS.html.

- [x] Explore current capture path and compare standard metadata vs sidecar/guessed rate.
- [x] Select minimal standard metadata; no new user choice or visual needed.
- [x] Implement variable header length with unchanged raw frame/FCS bytes.
- [x] Add exhaustive C encoding/BPF and independent Python parsing/rejection checks.
- [x] Run full checks and bounded passive regression; distinguish synthetic HT
      fixtures from observed HT payload capture.

Brainstorming design/checklist follows the user's instruction to continue
without repeated approvals. Use existing docs, no commits; writing-plans is
not available. No new dependency or general Radiotap framework is needed.

Evidence (2026-09-17): full normal/sanitized/helper/static checks passed and
Python suite now has 12 passing tests. C checks exercise all 128 rate values
times four bandwidth codes through the real descriptor decoder, header encoder,
and BPF path, plus the maximum 16383-byte frame/16400-byte output and oversize
rejection. Python checks independently cover all 32 MCS indices, known 20/40
and unknown bandwidth, plus invalid known/flags/index rejection. The extension
uses a 17-byte header; legacy/unknown-rate headers remain 14 bytes.
The upstream radiotap-library `radiotap.h` definitions confirm presence bit 19,
known bits 1/2 and bandwidth codes 0/1. Its web source is
https://github.com/radiotap/radiotap-library/blob/master/radiotap.h .

Artifacts in `build/monitor-ht.NdZyWQ`: channel36.pcap (10 seconds, beacon plus
this Mac's current en0-address filter) independently passed with 2240 packets,
2046 valid FCS, 1758 valid control and 17 valid non-null payload data frames.
All payloads were legacy/20 MHz; no live HT reception claim. channel1.pcap
(5 seconds, beacon only) had 296 packets, 224 valid FCS. Both sanitized commands
exited 0 after LED-off/power-down. Default en0 route, DNS hash and interface set
were unchanged, and no driver process remained.

Synthetic-ht.pcap (filename `synthetic-ht.pcap`) is explicitly generated test
data, not air capture. Native tcpdump accepted and decoded MCS 7/40 MHz; any
Mbps it displays is decoder-derived, not a measured rate or known guard interval.
No independent second-agent review of this header change has been performed.
Live HT/VHT qualification, VHT metadata, injection, AP and maintained networking
remain required; this is monitor metadata progress, not full-driver completion.

## Controlled high-speed qualification prerequisite

Current investigation rechecked live USB enumeration: 2357:0120 is present,
480 Mbit/s USB link, no driver test process running. Lack of HT/VHT payload in
the existing captures remains an observation, not a reproducible decoder bug:
there was no independently established single-stream HT/VHT source.
One superficially relevant reference setting, RX_MCS_LIMIT at 0x8bc, belongs
to `rtw8812a_config_1t`, not the RTL8821A initialization path. The pinned 8821A
table already writes 0x0ca52090 there. Do not transplant the other chip's
configuration based only on an absent-packet observation.

The diagnosing-bugs skill stops speculative radio changes until a controlled
reproducer is available. Request the user's iPhone hotspot SSID (no credentials
yet) to inventory its advertised capabilities passively, then design a
single-stream associated traffic test. Hotspot beacons alone cannot qualify HT
payload reception. Do not change en0/default routes, join a new SSID, or treat
the phone's capabilities as known without observation. Existing ZOLO association
scope and declined portal sign-in remain unchanged. Full goal remains active;
this is the first recorded prerequisite request for this investigation, not a
three-turn blocked finding or a claim that all development is blocked.

## Passive advertised-capability inventory

While the controlled peer is pending, extend the existing beacon parser to
retain HT capabilities/MCS set and VHT capabilities/RX and TX MCS maps.
This directly prepares the higher-speed negotiation/test selection; it does
not qualify RF reception. Prefer the shared parser over a second scanner or
guessed capability based on band. Reject duplicate and incorrectly sized
capability IEs. Print only for the explicitly selected SSID, labeled advertised
only. Keep association frames, power, routes and radio settings unchanged.
Use pinned wpa_supplicant ieee802_11_defs.h field layouts (HT body 26 bytes,
VHT body 12 bytes). Test valid, absent, truncated and duplicate elements before
a bounded passive ZOLO scan. No peer approval needed for this source work;
brainstorming uses this checklist under the user's continue-without-asking
instruction, and writing-plans is unavailable. No commits.

- [x] Inspect shared parser/reference layouts and select existing-parser approach.
- [x] Add strict capability parsing and labeled selected-SSID output.
- [x] Run boundary/duplicate fixtures and full normal/sanitized/static checks.
- [x] Validate a passive scan without treating advertisements as RF qualification.

Validation: full `make -s -j4 check` passed, including actual shared-parser
fixtures for HT/VHT values, every invalid 8-bit IE length, truncation and
duplicates, existing WPA/liveness tests, sanitizers, 12 Python checks and static
analysis. Early test failures were incorrect fixture end boundaries (the IE
header was omitted from the synthetic length); corrected fixtures account for
the two-byte header and four-byte FCS and retain valid absent/HT-only boundaries.

Sanitized `scan ... TEST_WIFI` exited 0: 15 distinct matching BSSIDs,
216 received frames, one rejected frame, LED-off/power-down. Observed 2.4 GHz
HT capability 0x01ac and 5 GHz HT capability 0x09ef; both advertised MCS bytes
ffffff00000000000000000001000000. The 5 GHz beacons also advertised VHT
capability 0x338a69b2 and RX/TX maps 0xffea. No association or packet-file write
occurred. Default route 10.103.10.129/en0 and DNS hash stayed unchanged; no test
process remained.

Next decision: these approved-network advertisements support preparing an
explicit single-stream HT negotiation path without waiting for the iPhone.
That implementation must handle HT capability/operation validation, appropriate
radio and power setup, aggregation compatibility, and actual qualified payload
reception; do not merely append an HT IE and claim support. The iPhone remains
useful for isolated peer/AP qualification, not a global development blocker.
Full driver goal remains active; this turn is implementation/live evidence
progress, not a repeated no-progress wait.

## QoS HT Control receive layout

Prepare the broader receive path before HT negotiation: support the optional
four-byte HT Control field on three-address QoS data. Prefer one shared header
length validator over independent encrypted/EAPOL offsets. Preserve rejection
of fragments, four-address and A-MSDU frames. CCMP authenticated-header masking
clears Order for QoS, and excludes HT Control; do not claim those four bytes are
authenticated or act on their contents. Reference: Linux mac80211 wpa.c
ccmp_gcmp_aad and IEEE QoS/HT Control header layout. Existing TX remains unchanged.

- [x] Inspect every shared framing caller and compare duplicated offsets vs shared validator.
- [x] Add 24/26/30-byte layout and CCMP masking with explicit fixture tests.
- [x] Verify truncation, MIC, replay, TID and EAPOL offsets; run full checks.

Brainstorming uses the existing document and the user's no-repeat-approval
instruction; writing-plans unavailable, no commits. This is a receive layout
increment, not aggregation support or higher-speed qualification.

Full normal/sanitized/helper/static checks and 12 Python checks passed.
The HT Control fixture uses literal expected AAD and nonce rather than the
header helper to encrypt its test packet. Tests cover the changed IV offset,
correct per-TID replay slot, corrupt MIC, every truncation of the encrypted
fixture, wrong TID, non-QoS Order rejection, plaintext EAPOL offsets and retained
A-MSDU rejection. Mutation of the excluded HT Control bytes intentionally does
not fail CCMP: the driver ignores them. Linux mac80211 `ccmp_gcmp_aad` reference:
https://github.com/torvalds/linux/blob/master/net/mac80211/wpa.c .
Independent source review `.agent-artifacts/review/ht-control-review.md` finished
with no actionable correctness/security/regression findings and no unnecessary
complexity found. It did not run tests or hardware. No live HT Control claim
or HT capability advertisement.

Final sanitized `ip-test ... TEST_WIFI 36` exited 0: authentication and
association, WPA2 four-way exchange, DHCP OFFER/ACK, gateway ARP and correlated
USB-only DNS response all passed, followed by DHCP RELEASE, station disconnect,
LED-off/power-down. RX IQ did not converge; existing coefficients were retained
and that separate limitation remains. Default route 10.103.10.129/en0 and DNS
hash 334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5 remained unchanged.
This is ordinary-networking regression evidence, not observation of HT Control
on air. Aggregation-safe delivery, HT negotiation and qualified higher-speed
payload traffic remain open, alongside injection/AP/persistent integration.

## Authenticated A-MSDU receive delivery

Choose bounded zero-copy subframe views over a retained packet queue or separate
network stack. Authenticate the outer three-address QoS CCMP frame once; then
validate the complete aggregate before any subframe side effect. Up to 4096
decrypted bytes remain the existing limit. The minimum supported LLC payload is
eight bytes, so at most 4096/22 subframes fit. Each subframe supplies its own
source address to DHCP/ARP rather than the aggregate's outer address 3.
Reject truncated lengths, invalid unicast sources, unrelated unicast targets,
RFC1042-header-as-destination aggregation injection, aggregated EAPOL, and
ambiguous final padding. Accept ordinary inter-subframe four-byte alignment.
Plaintext aggregates stay rejected. Keep existing legacy unaggregated flow.
CCMP alone does not authenticate the A-MSDU-present bit without SPP negotiation;
the inner-format/address checks are mandatory, not optional parser niceties.
Reference: Linux net/wireless/util.c ieee80211_amsdu_to_8023s, non-mesh case.

- [x] Trace every receiveWpa consumer and choose bounded zero-copy views.
- [x] Implement whole-aggregate validation and both DHCP/IP delivery loops.
- [x] Add crypto-to-subframe fixtures, address/injection/truncation and legacy checks.
- [x] Run normal/sanitized/static checks and independent security review.
- [x] Run ordinary networking regression; do not claim live A-MSDU qualification.

Brainstorming follows the user's continue-without-reapproval instruction.
Writing-plans unavailable; use existing docs, no commits. HT negotiation and
aggregation negotiation/reordering remain distinct unfinished work.

Current offline evidence: full normal/sanitized/helper/static checks and 12
Python checks pass. Fixtures exercise valid-MIC aggregate -> receiveWpa -> split,
bad MIC, replay, two packet views/different source addresses, malformed later
subframe rejecting the entire aggregate, truncation and final padding, 170
minimal subframes, aggregated EAPOL, and RFC1042 DA rejection independently of
the own-address check. Real ARP validation accepts each subframe's source and
rejects substitution of the outer address. The ordinary packet path retains
its original payload/source view. DHCP ACK handling now requires a REQUEST
already sent, preventing an OFFER/ACK pair in one receive batch from advancing
the lease prematurely. Association uses the existing fixed RSN capability
word zero; SPP A-MSDU is not advertised. Authentication may consume a packet
number and refresh liveness before format rejection; no contained application
packet is delivered on rejection. Independent static security review in
`.agent-artifacts/review/amsdu-review.md` found no actionable correctness or
security defects; the separate Ponytail pass found no unnecessary complexity.
The reviewer did not run tests or hardware.

2026-09-17 live regression: `make -s -j4 check` passed again, including normal,
sanitized, helper, static-analysis and 12 Python checks. Sanitized `ip-test`
against TEST_WIFI passed on channels 36 and 1: WPA2 four-way exchange,
DHCP OFFER/ACK, gateway ARP and correlated adapter-only DNS, followed by queued
DHCP RELEASE/disconnect and verified LED-off/power-down. These are ordinary
legacy-networking regressions, not live A-MSDU or HT negotiation qualification.

The first channel-36 attempt stopped before association with LIBUSB_ERROR_IO
after ten RX IQ retries (status 0x0000ef17 then 0x0000ee17). The unchanged
second attempt completed successfully. Both successful band tests retained
existing RX correction because measured RX samples did not converge; TX IQ
converged. No thresholds or retry logic were weakened. This establishes an
intermittent calibration failure, not its cause or a fix. Default route stayed
10.103.10.129/en0, DNS SHA-256 stayed
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5,
and the interface list was unchanged with no test process left running.
No portal sign-in, default-route modification or system-driver installation.
Next implementation work remains HT negotiation with appropriate radio/TX
configuration and aggregation/reordering, while retaining the full monitor,
injection, AP, maintained-networking and calibration qualification scope.

## AP WMM parameters for HT preparation

Use the existing bounded beacon IE walker, not another frame parser. Store
the four AC records by their advertised ACI, independent of record order,
including admission-control, ECW exponents and TXOP in its wire units. Accept
only version-1, exact-length WMM Parameter elements with all four distinct
ACIs, station AIFSN >= 2 and 0 < ECWmin <= ECWmax. Unknown vendor elements and WMM
Information elements remain ignored. Reject duplicate Parameter elements.
Expose selected-network values in passive scan output. Do not yet advertise
WMM/HT or apply these settings to hardware: association-response validation,
QoS TX and aggregation handling remain required before enabling HT.

- [x] Add bounded WMM decoding and selected-network diagnostics.
- [x] Test ordering, duplicates, malformed length/version and AC constraints.
- [x] Run full checks and passive selected-network scan.

Brainstorming: this reuses the existing parser rather than duplicating it or
prematurely enabling HT. User waived repeat approval; writing-plans is not
available. No new dependency, commit or installation. References: bundled
wpa_supplicant ieee802_11_defs.h WMM layouts and Linux mac80211 mlme.c.

Full checks passed including normal/sanitized driver and helper tests, 12
Python tests and static analysis. Fixtures cover every ECW byte independently
of AIFSN, each AC slot, zero ECWmin rejection, 256 version values, all supported
parameter length mutations, truncation, reordered records and duplicates.
Like the existing strict beacon parser, malformed recognized WMM parameters
reject the whole beacon (including liveness use); unknown vendor types do not.
This is stricter than Linux's AIFSN clamping/default fallback and may reject
nonconforming APs; no invalid value is silently applied to hardware.
Reference: https://github.com/torvalds/linux/blob/master/net/mac80211/mlme.c

Initial live sanitized passive scan exited 0, with 15 matching BSSIDs,
261 received frames and 5 rejected records. Both bands advertised QoS info
0x80 and AC records 03a40000, 27a40000, 42435e00, 62322f00 in ACI order.
LED-off/power-down succeeded. No association, key exchange or capture-file
write occurred. WMM/HT negotiation, live QoS TX and Block-ACK reordering remain
unimplemented; this is validated discovery needed by that work, not a speed
increase or full-driver completion.

Final-binary passive scan after adding zero-ECWmin rejection also exited 0:
15 matching BSSIDs, 289 received frames, 2 rejected records, identical WMM
records on both bands and successful LED-off/power-down. No independent
second-agent review was performed for this parser increment.

## QoS encrypted transmit framing

Extend ccmpEncrypt with an explicit tid: -1 preserves ordinary data, 0..7
encodes EDCA QoS priorities. Reject other values before consuming counters.
Keep one monotonically increasing 48-bit PN across all priorities for the key;
maintain independent 12-bit software sequence counters per QoS priority.
Use a 26-byte header and authenticate the QoS TID in AAD/nonce. Write the same
sequence to the frame and descriptor, select the TID queue, disable hardware
sequence replacement and recompute the descriptor checksum. Hardware rates
and aggregation flags stay unchanged. EAPOL remains non-QoS for now.

All current live callers explicitly pass -1 until negotiated WMM and validated
EDCA register setup are integrated. This is a necessary wire-encoder increment,
not live QoS qualification. Reusing ccmpEncrypt avoids a second crypto path;
switching live traffic now would bypass unfinished negotiation. Brainstorming
follows the user's no-repeat-approval instruction; writing-plans unavailable.
No dependencies, installation or commits.

- [x] Update encoder and every caller, preserving legacy defaults.
- [x] Validate literal QoS AAD/nonce, decryption, descriptor fields/checksum,
      per-TID sequencing/wrap, PN exhaustion and invalid-priority boundaries.
- [x] Run full normal/sanitized/static checks and normal-network regression.

Full normal/sanitized/helper/static checks and 12 Python checks passed.
QoS fixtures decrypt the generated ciphertext using literal expected uplink
AAD/nonce, test each priority across sequence wrap 4095->0->1, verify other
priorities are unchanged, reject wrong nonce priority and check descriptor
sequence/QSEL/hardware-sequence-disable/checksum. Invalid priorities, empty or
oversized payload, maximum 4000-byte payload, QoS EAPOL rejection and PN
exhaustion are exercised. The encoder uses the pinned rtw88 tx.c/tx.h sequence
descriptor layout; actual hardware QoS acceptance is not yet qualified.

Sanitized channel-36 ordinary `ip-test` exited 0: WPA2, DHCP OFFER/ACK,
gateway ARP and correlated adapter-only DNS; release/disconnect queued and
LED-off/power-down passed. RX IQ did not converge and existing coefficients
were retained; that limitation remains. Default route 10.103.10.129/en0,
DNS hash 334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
and interface list were unchanged. No portal sign-in. Independent scoped
review `.agent-artifacts/review/qos-tx-review.md` completed with no substantiated
correctness, security, regression or unnecessary-complexity findings. The
reviewer did not run tests or hardware; the checks above were run separately.
No driver process remained. This is not a live QoS or higher-speed completion
claim. The next integration must negotiate WMM, validate response parameters,
apply/read back EDCA registers and select QoS framing only after success.

## Bounded WMM networking integration

Add opt-in qos-test using the existing IP test, not a separate network stack.
Advertise WMM Information v1 with no U-APSD, require validated WMM Parameters
in the addressed successful association response, and set/read back all four
EDCA registers. Reject best-effort admission control, AIFS overflow and TXOP
outside the hardware's 11-bit field. Send data only with TID0; EAPOL remains
non-QoS. Preserve legacy commands. Stop on a matching CRC-valid beacon that
changes/removes the negotiated queue parameters instead of using stale values.
No HT advertisement, aggregation or faster rates yet. Existing cleanup applies.
Brainstorming reuses parser/encoder/state-machine rather than duplicate paths;
user waived repeated approval, writing-plans unavailable, no commits/install.

- [x] Shared WMM parser, association response gate and EDCA conversion tests.
- [x] Opt-in integration and data-path selection; full checks.
- [x] Bounded live QoS test, independent review and regression evidence.

Normal/sanitized/helper/static checks and 12 Python checks passed. New fixtures
verify the outgoing WMM Information IE, response truncation/duplicate rejection
without modifying the AP profile, 2.4/5 GHz short/long-slot AIFS, 8-bit AIFS and
11-bit TXOP limits, BE admission-control rejection and the actual receiveWpa
terminal path when a matching beacon removes WMM.

Sanitized qos-test on TEST_WIFI channels 36 and 1 both exited 0: addressed
WMM association accepted, EDCA register readback passed, WPA2 exchange,
DHCP OFFER/ACK, gateway ARP and correlated adapter-only DNS passed, then queued
release/disconnect and LED-off/power-down. QoS TX counts were 8 and 9; these
count successful USB sends, while the matched protocol responses establish
end-to-end data-path evidence. No independent over-air sniffer was used.
TX calibration converged; RX did not, so existing RX correction was retained.
No threshold changes, portal sign-in, new networks or builtin-interface changes.
Review and legacy-command regression are being completed separately.

Legacy channel-36 ip-test first exited 1 during RX IQ retries before
association, then an unchanged retry exited 0 with WPA2/DHCP/ARP/DNS and
qos_tx=0. The successful retry measured convergent RX correction; both runs
powered down. This does not fix the intermittent calibration issue.
Default route remained 10.103.10.129/en0; DNS SHA-256 remained
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5;
interface list unchanged, no driver process remained. Independent review
was the remaining checkpoint for this increment, not for the full driver.

Independent review `.agent-artifacts/review/wmm-integration-review.md` found
two valid P2 issues: scan-time short-slot capability could become stale at
association or during the session. Both are addressed: associationWmm rejects
a 2.4 GHz slot-bit mismatch before modifying the profile, receiveWpa ends a
session on a matching CRC-valid slot-bit change, and QoS setup writes/reads
back REG_SLOT as well as EDCA. Fixtures cover both directions of the timing
change, unchanged WMM liveness and AC-record change. The initial fixture was
invalid after switching bands (ESS/rate requirements); correcting its fields
made the full normal/sanitized/helper/static and 12 Python checks pass.
The reviewer found no unnecessary complexity. No second review was run after
the fixes; verification was by direct source checks and regression tests.

Final sanitized channel-1 qos-test after the timing fixes exited 0 with WMM,
slot/EDCA readback, WPA2, DHCP, gateway ARP and correlated USB-only DNS; qos_tx=8.
Release/disconnect queued and LED-off/power-down passed. Default route/DNS
remained unchanged and no driver process remained. No live AP slot-change
fault injection was performed; that path is fixture-tested. Full driver goal
stays active: HT/aggregation/rate qualification, injection, AP, maintained
macOS networking, recovery and calibration reliability remain open.

## HT20 factory power calculation

Extend the existing bounded power-index calculation with an explicit rate
section rather than copy it. CCK/OFDM behavior stays unchanged. Single-stream
HT20 uses the high signed nibble at 0x1b/0x30, BW40 factory base at 0x16/0x22,
and MCS7 PG reference 26/24 for channels 1/36. The pinned chip txgi_factor is 1;
the PG table is BCD. Keep the same nominal 20 half-dBm target, reject missing
base/index overflow, and never interpret 0xf as missing (-1 is valid).
Expose calculated indices in factory diagnostics only; do not write HT power
registers or advertise HT until negotiation/protection/aggregation are ready.

Brainstorming: reuse one typed helper instead of a duplicate or reusing the
wrong OFDM nibble. User waived repeated approval; writing-plans unavailable.
No commits, dependencies or installation.

- [x] Extend shared helper, update all callers and factory diagnostics.
- [x] Exhaust signed-nibble/base/range combinations and preserve legacy results.
- [x] Run full checks and read actual factory-derived values without HT TX.

Full normal/sanitized/helper/static checks and 12 Python checks passed. The
power test covers 256 base bytes x 256 adjustment bytes x 2 bands x 3 rate
sections, plus unsupported channels/sections and explicit differing-nibble
fixtures. HT1S reference limits for channel 1 are 26/26/32 and channel 36
32/30/30 half-dBm units; nominal target 20 remains below these table limits.
The board's actual sanitized efuse read exited 0 with HT20 indices 43 on
channel 1 and 20 on channel 36; access state was restored. These are calculated
indices, not measured RF output or programmed HT settings. No firmware load,
association or network traffic occurred. No independent second-agent review
for this arithmetic increment; pinned-source cross-check and exhaustive tests
were used. Next: HT operation/protection negotiation and guarded HT TX setup.

## HT operation requirements

Preserve the complete 22-byte HT Operation element in the existing beacon
parser; it previously retained only primary channel. Reject duplicates and
retain exact-length, nonzero-primary and DS/HT channel-consistency checks.
Expose advertised secondary offset, station-width flag, protection bits,
raw operation flags and 16-byte basic-MCS set for the selected network.
Unknown/reserved bits remain raw data, not hardware commands. Do not infer
negotiation success or apply a transmit rate from these advertisements.
This reuses the bounded parser rather than a second decoder or guessing
protection from capability advertisements. Brainstorming follows the user's
no-repeat-approval instruction; writing-plans unavailable, no commits.

- [x] Retain/print HT Operation fields and test all lengths/duplicates/conflicts.
- [x] Run full checks and inspect live approved-network operating requirements.

Normal/sanitized/helper/static checks and 12 Python checks passed. Fixtures
preserve all 22 bytes, cover every length byte, truncation, absent/duplicate
elements, zero primary and DS/HT conflicts in either IE order. This adds no
new rejection of reserved operation bits: they are retained but not acted on.
The shared liveness decoder now also rejects duplicate HT Operation elements.

Sanitized passive scan exited 0: 15 matching BSSIDs, 262 frames, 8 rejected
records, LED-off/power-down passed. Channel 1 advertised no secondary channel,
width40_allowed=0, protection=0 (raw flags 0 or 4 across two BSSIDs). Channel 36
advertised secondary above, width40_allowed=1, protection=0, raw flags 4.
All observed basic-MCS sets were zero. Some channel-6/11 APs had protection=1;
do not generalize one AP's operating state across the SSID. This is transient
advertisement evidence only. HT setup must revalidate at association and react
to changed requirements, including protection and channel changes.
No association, packet-file write or new transmit mode. Default route remained
10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5;
no driver process remained. No independent second-agent review for this
bounded field-retention change. Full-driver scope remains unchanged.

## First HT20 data path

Opt-in ht-test reuses qos-test with one-stream HT20/MCS7 (65 Mbps PHY, long
GI), no LDPC/STBC/40 MHz, 3839-byte maximum A-MSDU, and no accepted Block ACK
agreement. It is a qualification step, not a replacement for aggregation or
rate adaptation. Require HT capability plus operation in beacons and the
successful association response, MCS0..7 receive support, a supported basic
MCS set and HT protection mode 0 or 2 for mixed-format HT20 (no non-HT
overlap requirement). Stop on operation changes. Program
only the MCS7 power byte at 0xc33 using the verified HT20 index and read back.
Keep management/EAPOL legacy; only completed-session QoS data selects MCS7.
Reject unsupported profiles, do not silently fall back and report HT success.
Brainstorming: fixed-rate bounded test before adaptation avoids conflating
negotiation, power and rate selection. User waived repeat approval; no commits,
new dependencies or installation. Full wider-rate/aggregation goal remains.

- [x] Shared HT IE validation, association/request guards, fixed-rate descriptor.
- [x] Offline edge/legacy tests and full checks.
- [x] Live bounded HT traffic test and report actual success/failure.

2026-09-17 offline qualification: `make -s -j4 check` exited 0 after adding
association truncation/atomicity, protection/basic-MCS/channel/duplicate tests,
literal outgoing HT Capability IE, both-band and all-TID fixed-rate descriptor
checks, legacy EAPOL and pre-completion rejection checks. Actual receiveWpa
fixtures confirm unchanged HT operation remains live and MCS7 removal,
protection requirements or an operation change stop the session. Normal and
ASan/UBSan builds, helper checks, Python monitor tests and both static analyzers
passed. This is not live PHY or throughput evidence. Independent review is
running; no live HT traffic was attempted in this qualification stage.

2026-09-17 review and live follow-up:
- Independent read-only review in `.agent-artifacts/review/ht20-integration-review.md`
  found generic-first BSSID selection and malformed selected-BSSID HT beacons
  bypassing the stop check. Added HT/EDCA preselection and fail-closed checks
  before trusting parsed beacon fields. Tests cover duplicate/wrong-length HT
  Operation, conflicting DS and HT primary, and a valid channel move. Full
  checks passed. A changed/unsupported association response still terminates
  the bounded run; retrying another BSSID after that response is not implemented.
  No second independent review of these fixes yet.
- Sanitized channel-36 sessions 24605, 8377 and 36065 exited 1 after authentication
  and response-profile rejection, with cleanup successful. Final response
  diagnostic established HT Cap RX MCS0..7=ff, HT Operation primary=36,
  param=05, mode=0006, param2=0000, basic MCS all zero. Beacon mode was 0004.
  The rejected protection value is therefore 2, not a missing HT/WMM element.
  Do not just remove the guard: determine mode-2 requirements for HT20 versus
  HT40 and implement/qualify protection as needed. No HT data or MCS7 power
  programming occurred in these rejected runs.
- Sanitized channel-1 session 3984 exited 0: HT/WMM association succeeded,
  MCS7 power index 43 read back, WPA2 completed, authenticated DHCP OFFER/ACK,
  gateway ARP and correlated example.com DNS answer from 1.1.1.1 succeeded.
  Summary: received=2, sent=2, key_installs=2, link_beacons=59, qos_tx=9.
  No independent PHY sniffer or throughput measurement. RX IQ did not converge;
  existing RX correction retained. DHCP release/station disconnect queued,
  LED-off register readback and powerdown succeeded. Physical LED remains
  unconfirmed. No t2u process remained.
- Default route remained 10.103.10.129/en0 and DNS SHA256 remained
  334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5.
  No portal login, host route/DNS mutation, installation or commit. Unrelated
  virtual interface inventory changed externally during this turn; do not
  claim that every interface was unchanged.

Next: mode-2 protection interoperability on channel 36, then actual HT PHY
capture/throughput evidence and rate adaptation/aggregation. This does not
complete monitor usability, arbitrary injection, AP/hotspot, persistent network
integration, calibration/recovery or the broader full-driver goal.

## HT20 mode-2 interoperability correction

IEEE's official 802.11n-2009 interpretation #1 (March 2012),
https://standards.ieee.org/wp-content/uploads/import/documents/interpretations/802.11n-2009_interp.pdf,
clarifies mode 2 in a 20/40 BSS with an HT20 station. HT mixed format avoids
the greenfield protection issue; initiating with a 40 MHz PPDU is restricted.
The fixed HT20 descriptor uses neither 40 MHz nor greenfield. Pinned rtw88
main.c HT capability setup does not advertise greenfield; bundled hostapd
ieee802_11_ht.c sets mode 2 when an HT20 station joins a secondary-channel BSS.
Therefore accept mode 2 for this HT20 path, still reject modes 1/3 and OBSS
non-HT bit, retaining all other profile and live-change checks. No new RTS
path or wider-channel transmit is implied. This corrects the blanket guard,
not a claim that all protection modes are implemented. The independent
enumerated-mode test failed on the old guard before changing the mask.

2026-09-17 validation: updated the test oracle to explicit protection enums
(0 or 2, no OBSS non-HT), observed `make -s test` exit 2 on the old guard,
then corrected 0x13 to 0x11 and ran `make -s -j4 check` to exit 0. No new
dependency, descriptor rate/bandwidth change, power increase or weakened
malformed-beacon check. No independent second-agent review for this small
standards-backed correction.

Sanitized live comparison, same firmware/SSID/channel 36:
- Session 67307: HT association/WMM/power index 20 readback and WPA2 passed;
  three DHCP DISCOVERs timed out, phase 1, four authenticated frames,
  qos_tx=3, link_beacons=188. RX IQ converged on this run. Exit 1.
- Session 41406: unchanged legacy-rate qos-test passed WPA2, DHCP, gateway
  ARP and matching DNS reply, qos_tx=8, link_beacons=37. Exit 0.
- Session 23485: HT repeat passed association/WMM/power/WPA2, then DHCP
  timed out after three DISCOVERs, zero authenticated frames, qos_tx=3,
  link_beacons=190. Authentication needed one retry; RX IQ did not converge
  and existing correction was retained. Exit 1.
All three powered down successfully with LED-off register readback. No
driver process remained. Default 10.103.10.129/en0 and DNS SHA256
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5 stayed
unchanged; no host networking mutations or portal login. These results prove
the association rejection was corrected but do not qualify channel-36 HT
data. Next: correlate firmware ACK reports on HT data, then qualify lower
HT MCS rates and adaptation with correct per-rate power mapping. Do not
attribute the failure to low signal, hardware TX failure, AP downlink behavior
or DHCP filtering until those alternatives are distinguished by evidence.

## HT data TX-report diagnosis

Reuse the validated CCX decoder and descriptor request helper. In ht-test
only, assign one unique nonzero token per protected data packet, track up to
63 outstanding/completed requests without reuse, and stop before exhaustion.
Use one 64-bit pending set and ACK/no-ACK/malformed counts; unknown/duplicate
events cannot change results. Both DHCP and IP receive loops consume C2H
reports separately from Wi-Fi data. Firmware reporting is enabled/read back
for HT runs. Final unobserved count is not a no-ACK or failed-delivery claim;
the final DHCP release can remain unobserved because the test exits promptly.
Management and EAPOL rate/descriptor paths are unchanged. This diagnostic
precedes rate adaptation, rather than inventing a signal-quality cause for
the channel-36 MCS7 DHCP failures. Brainstorming uses the existing design,
user-waived repeat approval and no new dependency or installation. Implement,
run all offline checks, then repeat bounded HT tests on the approved channels.

2026-09-17 implementation/validation: all 63 token bits, reversed order,
duplicate/unknown/zero tokens, disabled HT gate, unrelated events and lengths
0..8 exercised by the real session collector. Existing descriptor request
checks cover all token/checksum combinations. `make -s -j4 check` exited 0
(normal/sanitized, monitor Python, helper and static analyses). HT data requests
reports in sendProtected; both DHCP and IP RX loops collect them. Requested
includes a submission attempt; unobserved is not called failed. No independent
second-agent review of this collector yet.

Live sanitized sessions:
- 77057, channel 36: WPA2 completed, DHCP timed out after three DISCOVERs;
  requested=3, acked=0, no_ack=3, unobserved=0, malformed=0;
  authenticated_frames=2, link_beacons=195. RX IQ nonconvergent, existing
  correction retained. Exit 1 with successful teardown.
- 90133, channel 1: selected first observed BSSID (HT mode0); association
  needed two retries, WPA2 completed, DHCP timed out;
  requested=3, acked=0, no_ack=3, unobserved=0, malformed=0;
  authenticated_frames=7, link_beacons=149. RX IQ nonconvergent. Exit 1,
  successful teardown. This does not reproduce earlier channel-1 success.
No driver remained, default 10.103.10.129/en0 and DNS SHA256
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5 were unchanged.
Reports establish firmware no-ACK outcomes, not whether the AP failed to
receive, its ACK was lost, or our ACK receive path failed. Do not conclude
low signal, 5-GHz-only failure, or pure DHCP failure. Next controlled work:
reporting-enabled legacy QoS (existing qos-test currently has no reports),
then lower HT MCS with validated per-rate power mapping. Reporting-on versus
off and BSSID/radio variability need isolation, before rate adaptation is
declared correct. Full-driver scope stays open.

## Reporting-enabled legacy control

Add opt-in qos-report-test with the same arguments as qos-test. A separate
per-session txReports flag controls report allocation/collection, independent
of htEnabled, which alone controls HT data rates. Existing qos-test remains
unchanged. This isolates report machinery from HT negotiation/rates without
adding another packet encoder or receive loop. The collector selftest now
uses a reporting-enabled legacy AP fixture, retaining disabled/unknown/duplicate
checks. Full checks and live channel-36 control precede lower-MCS work.

Control session 16400 (sanitized, channel36) exited 0: WPA2/DHCP/ARP/DNS
passed, requested=8, acked=7, no_ack=0, unobserved=1, malformed=0,
qos_tx=8 and link_beacons=35. Final release was not waited on. RX IQ did not
converge; existing correction retained. Cleanup passed. Reporting can work
without preventing legacy delivery; this does not prove it has no HT-specific
interaction or establish why HT MCS7 lacks ACKs.

## Selectable HT20 MCS qualification

Extend ht-test with optional MCS0..7 (default 7), preserving the previous
invocation. Per-session htTxMcs selects descriptor rate 12+MCS, with fallback
disabled and long-GI/20-MHz unchanged. Program only register 0xc2c+MCS and read
back. Keep all eight RX MCS advertised; no rate adaptation yet.

Power proof: pinned rtw8821a_table.c PG rows give 2G MCS0..7 values
38,38,36,34,32,30,28,26 and 5G 36,36,34,32,30,28,26,24 (BCD decoded).
phy.c normalizes every value against the MCS7 base, then takes the minimum
of rate offset and power limit. Our fixed 20-unit cap is below every PG
value, so min(PG[MCS]-base,20-base) is 20-base for all MCS0..7. The existing
HT20 factory index thus remains correct under this cap; only the register
byte changes. Do not reuse this shortcut if raising the target above the
minimum PG value. It does not measure RF power.

Offline checks cover all 16 band/MCS combinations and every EDCA TID,
descriptor checksum, legacy EAPOL, pre-completion denial and invalid MCS
rejection before PN changes. Full checks passed before live MCS0 comparison.

2026-09-17 MCS0 results (sanitized, channel36, unchanged power index 20):
- Session 79388: association/WMM/power readback passed; AP-parameter check
  stopped before WPA, received=0, sent=0, qos_tx=0, reports requested=0.
  Exact changed fields were not logged, so a benign mode-0/2 beacon race is
  only a hypothesis. Cleanup succeeded; exit 1.
- Unchanged retry 10743: WPA2, DHCP OFFER/ACK, gateway ARP, and matching DNS
  answer passed. qos_tx=8, link_beacons=38; requested=8, acked=7, no_ack=0,
  unobserved=1, malformed=0. RX IQ did not converge; existing correction
  retained. DHCP release/station disconnect queued, powerdown passed; exit 0.
This establishes a working bounded HT MCS0 path with successful firmware ACK
reports at the same power cap, not throughput or sustained reliability. MCS7
failures remain reproducible in earlier runs; link margin versus other
rate-dependent behavior is not conclusively isolated. Next: ACK-guided rate
adaptation and exact AP-change diagnosis, keeping the full-driver requirements
open. No independent review of selectable rates/report-control changes yet.

## Benign HT20 operation transitions

The observed startup stop did not log its specific changed fields, so its
cause remains unproven. Independently, the raw operation memcmp incorrectly
rejects mode0/2 and non-greenfield-presence bit transitions even though the
IEEE interpretation already permits both for our HT20 mixed-format TX.
Ignore only operation byte2 bits1/2 after full profile validation; continue
rejecting modes1/3, OBSS non-HT, malformed/absent/duplicate IEs, and all other
operation, channel, WMM and slot changes. No mutable radio updates are needed.
Add live-stop diagnostic categories and old/new HT primary/parameter/mode.
Tests exercise all 16 transitions among modes 0000/0002/0004/0006 through
receiveWpa, followed by the existing malformed and unsupported change cases.
The new tests failed against the raw memcmp before implementation. This is
a compatibility correction, not proof of the unobserved earlier stop cause.

2026-09-17 validation: new receiveWpa transition cases failed on the old raw
comparison (`make -s test` exit2), then full `make -s -j4 check` passed after
masking only the benign bits. Existing unsupported and malformed cases still
stop and now report categories/old-new fields.
Sanitized live channel36 MCS0 session 80101 exited0: WPA2, DHCP, ARP and
correlated DNS succeeded; requested=10, acked=9, no_ack=0, unobserved=1,
malformed=0, qos_tx=10, link_beacons=117. DHCP DISCOVER and REQUEST each needed
one retry; RX IQ did not converge and existing correction was retained.
Powerdown and LED-off readback succeeded. No physical LED/throughput/stability
claim. Independent review session 86987 is still running, output target
`.agent-artifacts/review/ht-report-rates-review.md`, covering token lifecycle,
selectable rates/power mapping and benign HT transitions. Read its result
before building automatic rate adaptation; do not restart it on a timeout.

Review session86987 completed exit0: `.agent-artifacts/review/ht-report-rates-review.md`
reports no actionable correctness/security/performance/complexity findings.
Its scope was report collection/token lifetime, selectable rates/power and
benign mode transitions; it did not run tests or qualify the full driver.
Additional sanitized fixed MCS3 channel36 session6802 exited0: WPA2/DHCP/ARP/DNS,
requested=9 acked=7 no_ack=1 unobserved=1 malformed=0, link_beacons=74.
DHCP REQUEST needed one retry; RX IQ nonconvergent. Powerdown succeeded.

## ACK-guided HT rate selection

### Firmware rate adaptation integration

Tunnel integration: fw-tunnel-test FILE SSID 1|36 [TEST_IP [SECONDS]] reuses
the existing one-destination helper, owned route cleanup, lease maintenance
and interface-bound traffic path. It selects firmware HT rather than the
63-token host controller. Destination argument must not be parsed as optional
MCS; preserve all existing fixed/adaptive/test commands. No reconnect/autoload
claim, no default route/DNS change, no portal login. Validate command rejection
before hardware/helper access and run >63 application exchanges through the
reported utun if local helper authorization is available. If macOS prompts,
only the user can authenticate; do not bypass or supply credentials.

Integrated and full make check passed, including new no-controlling-TTY CLI
checks for normal/sanitized binaries (valid destination/duration reaches the
credential gate; invalid destination/duration exits2 before helper/hardware).
Main-agent correctness/Ponytail review preserved the existing helper and
corrected the optional destination/MCS parser overlap; no new dependency.

Sanitized fw-tunnel-test channel36,destination1.1.1.1,duration90s session25638
exited0. Local helper authorization completed normally. Createdutun9,address
10.103.10.177 and verified its scoped route; global route remaineden0.
Application test session73885 used verify-tunnel.py bound_socket(IP_BOUND_IF)
and64 sequential DNS queries for example.com, unique transaction IDs and
matched question/answer checks,0.2s spacing:64/64 replies in17.6seconds.
No TLS or unrestricted internet claim; no portal interaction.
Driver counters host_to_USB64,USB_to_host64,dropped0,qos_tx71,link_beacons911.
Authenticated RX rates4=104,16=4,17=5,18=5,19=52. Session remained active to
90seconds, then deleted its route/interface, released DHCP, disconnected
station/firmware and powered down. More than63 frames now demonstrated on
the firmware path, not a claim of optimized rate selection or sustained load.

Opt-in fw-rate-test FILE SSID 1|36. Use pinned rtw88 firmware H2C mailbox
transport and RA_INFO instead of recycling six-bit host report tokens.
After HT/WMM association and all MCS0..7 power readbacks, notify firmware of
MACID0 connection and send RA_INFO: band-specific rate ID3/5, HT20,long GI,
no LDPC/VHT, power training disabled, mask0x000ff000 (HT MCS0..7 only).
Write extension before command word, poll mailbox free before each write and
consumption afterward; any timeout aborts before protected data. Keep a local
box index and notify disconnection during cleanup, then existing powerdown.
Mailbox consumption is not semantic acknowledgment or measured rate evidence.

Data descriptors clear USE_RATE/DISDATAFB only in this profile, retaining
MACID0,QoS,software sequence,CCMP and bounded retry limits. EAPOL stays fixed
legacy. Disable diagnostic TX reports and host adaptation for this mode;
the existing fixed/adaptive tests keep their63-token policy. Verify literal
command bytes, descriptor masks/checksum/EAPOL, then WPA/DHCP/ARP/DNS live.
This is the firmware integration precursor to HT tunnel networking; it is
not yet sustained throughput, full firmware RA qualification or completion.

Implementation/full make check passed. Literal RA_INFO bytes and every QoS
TID plus legacy EAPOL descriptor ownership/checksum have embedded checks.
Sanitized channel36 session44303 exit0: media-connect and RA mailbox consumed,
WPA2completed, DHCP DISCOVER retry1 then OFFER/ACK, gateway ARP and correlated
DNS passed. qos_tx9/link_beacons77; authenticated RX rate4=9frames,rate16=3.
RX IQ did not converge; existing correction retained. Station disconnect,
firmware media-disconnect consumption, LED-off and powerdown passed. This is
live integration evidence, not actual TX-rate telemetry or >63-frame traffic.
The earlier independent RX metadata review does not cover firmware RA.

### Managed RX rate evidence

Add a per-session histogram of descriptor rates for CCMP-authenticated payload
MPDUs, incremented after shared splitMsdu validates the entire payload. Reuse
both existing DHCP and IP receive loops via a small splitReceivedData wrapper;
count once per MPDU, not per A-MSDU subframe. No counter for management/EAPOL,
empty/replayed/MIC-failed/malformed payload, bad descriptor or C2H. Print only
nonzero rate/count entries at teardown, no packet content. Counters reset with
startWpa. Rates are hardware metadata, not cryptographically authenticated by
CCMP and not throughput measurements. Test real encrypted fixture acceptance,
replay exclusion, descriptor bounds and both callers. Run the existing bounded
HT test to establish whether this adapter receives HT on its own negotiated
one-stream link; do not equate this with passive monitor qualification.

Full normal/sanitized/helper/Python/static-analysis check passed. Actual CCMP
fixtures exercise all256 uint8 rate inputs, valid0..127 bins, replay, MIC
failure, bad/C2H exclusion, and a two-subframe A-MSDU counting as one MPDU;
malformed aggregate leaves its count unchanged. Both DHCP and IP callers use
the shared wrapper after receiveWpa. Main-agent correctness/Ponytail review
kept this in the existing split path, without a new capture subsystem.

Sanitized ht-auto-test INITIAL_MCS0 live results,2026-09-17:
- Channel36 session37000 exit0: WPA2/DHCP/ARP/DNS passed. Authenticated received
  payload rates4(legacy6Mbps)=3 frames and16(HT MCS4)=3 frames. TX feedback:
  requested8 ACK7 noACK0 unobserved1; MCS0->1. RX IQ nonconvergent, existing
  correction retained; link_beacons39, qos_tx8.
- Channel1 session62467 exit0: WPA2/DHCP/ARP/DNS passed, one DHCP REQUEST retry.
  Received rates0(legacy1Mbps)=10,16(MCS4)=1,17(MCS5)=1,18(MCS6)=1.
  TX requested9 ACK8 noACK0 unobserved1; MCS0->1->2. RX IQ converged in this
  run, not a general calibration fix; link_beacons68, qos_tx9.
Both released the temporary lease, queued this station's disconnect and
powered down with LED-off register readback. This is authenticated managed
HT RX on both bands, not passive monitor qualification, RF-rate certification,
VHT reception, throughput or full-driver completion. Do not resume investigation
from the incorrect premise that no HT payload has ever been received.

Opt-in ht-auto-test FILE SSID 1|36 [INITIAL_MCS], default MCS0. Keep existing
fixed-rate and legacy tests unchanged. Reuse the existing report path and
bounded IP traffic. After four ACKs at the current rate, probe the next MCS;
on a firmware no-ACK return to the previous successfully qualified rate
(initial fallback0). Do not infer failure from absent reports. Preserve rate
state separately from the immutable AP profile. On each rate decision set a
token watermark to the latest issued token; older outstanding reports still
contribute to diagnostic counts but cannot change the new rate or its ACK
streak. No token reuse; 63-attempt bound remains explicitly diagnostic.

Program/read back all eight MCS power slots before adaptive TX, using the
existing cap proof. Every data descriptor uses the current software-selected
rate with hardware fallback disabled; management/EAPOL stay legacy. Feedback
must not adapt a disconnected/handshaking session. Tests must cover probe-up,
no-ACK fallback, bounds0/7, delayed/duplicate feedback and actual descriptor
selection. Run full checks and a bounded live test. This initial controller
does not optimize airtime/throughput, estimate retry probability, reuse report
tokens indefinitely, or implement aggregation. Those remain full-driver work;
the initial policy is not a redefinition of the final throughput/reliability
goal. Firmware RA or a full Minstrel port is deferred until this integration
has direct feedback evidence. No new dependency or installed service.

Implementation detail: after falling back once, reset the fallback to MCS0,
so repeated losses cannot leave the controller stuck at a failed fallback.
Absent reports are not treated as failures; bounded test exit remains the
missing-report limit, not an indefinite-session policy.
Full `make -s -j4 check` passed after implementation. Tests exercise four-ACK
probe-up, all-old-rate reports arriving late or duplicated, two consecutive
fallbacks reaching MCS0, upper/lower/invalid bounds, disconnected feedback,
and actual protected-frame descriptor selection. Earlier scoped independent
review does NOT cover the new adaptive controller.

Sanitized live session50543, channel36 starting MCS7, exited0:
- Initial DHCP DISCOVER received a firmware no-ACK; MCS7 -> MCS0.
- Second DISCOVER obtained an authenticated OFFER, REQUEST obtained ACK.
- Four current-rate ACKs caused MCS0 -> MCS1 during IP setup.
- Gateway ARP and matching example.com DNS answer from1.1.1.1 passed.
- requested=9 acked=7 no_ack=1 unobserved=1 malformed=0, qos_tx=9,
  link_beacons=77. Final DHCP release was not waited on.
RX IQ did not converge; existing correction retained. Station disconnect,
LED-off register readback and powerdown succeeded. This validates bounded
automatic recovery/probe-up, not optimal rates, sustained throughput, report
token reuse, aggregation, or full-driver completion.

### Firmware HT reconnect integration

Reuse the existing cleanup-gated two-success/four-attempt runner for the
opt-in `fw-tunnel-reconnect-test`, with the same destination and duration
arguments as `fw-tunnel-test`. A separate reconnect implementation would
duplicate cleanup ownership; changing the legacy command would remove its
diagnostic baseline. No helper protocol or privilege expansion is needed.
Each attempt reloads firmware, starts mailbox numbering at zero, and creates
fresh WPA state; acknowledged tunnel cleanup and successful radio powerdown
gate retry. Interface identity and sockets are not preserved. This does not
implement unplug recovery, indefinite networking, or native Wi-Fi integration.

Implementation checklist: command selection and usage added; both normal and
sanitized command argument checks extended; `make -s -j4 check` passed.
The argument tests stop at the no-controlling-TTY credential gate, so they
do not by themselves prove live reconnect behavior.

Live sanitized session84567 exited0 on channel36 with 15-second windows.
Attempt1 had no application traffic (the client started after its window),
returned timeout and powered down before retry. Attempts2/3 completed fresh
firmware, association, WPA and DHCP setup with 8/8 and 25/25 host/USB packets,
zero drops, and 33 total validated interface-bound DNS replies. All three
route add/delete cycles completed. Firmware media-disconnect and LED-off
readbacks succeeded each time; this is not physical LED verification.
RX IQ did not converge on attempts1/2 but converged on attempt3; this is not
a calibration reliability fix. No captive portal login was attempted.

### USB disconnect recovery design

Extend only `fw-tunnel-reconnect-test`: a LIBUSB_ERROR_NO_DEVICE result may
retry within the existing four-attempt/two-success budget even though radio
powerdown cannot be acknowledged on a removed device. Other teardown failures
remain terminal. Drop/acknowledge any owned tunnel before closing the dead
USB handle. Re-enumerate for at most 30 seconds, checking cancellation and
helper liveness. Reject duplicate target devices and non-disconnect USB errors.
After opening and claiming a fresh handle, re-run transport/factory checks and
require the complete immutable factory map to match the original before any
firmware initialization or radio traffic. Do not carry WPA keys, packet
numbers, leases, application sockets, or calibration state across attempts.

Reusing the stale handle cannot recover an unplug; a separate service would
duplicate lifecycle ownership and require new installation authority. The
chosen synchronous, bounded wait fits the existing helper and CLI. It does
not provide indefinite recovery or preserve an application's connection.

Plan: share unique-device open/claim handling; add the bounded reopen wait
and identity gate; test transport lifecycles with a fake libusb boundary plus
the existing native/sanitized checks. A physical unplug/replug run is a
separate qualification gate, not implied by mocked USB tests.

Implemented the shared open/claim and removal-only retry path. Native and
ASan/UBSan fake-libusb fixtures call the real openAdapter/waitForAdapter
functions and check list/handle ownership, duplicate/wrong VID devices,
descriptor/open/claim failures, a removal race during claim, disappearance
followed by discovery, timeout, cancellation, pending host cleanup, missing
helper, and helper failure before/during the wait. Existing reconnect tests
now cover the hotplug opt-in flag without relaxing other retry gates.
`make -s -j4 check` passed (session78868). Sanitized live USB probe passed
after the shared-open refactor. No physical unplug was performed; tests do
not yet exercise the entire main/firmware/factory-check sequence end to end.

USB ownership/error contract reference:
https://libusb.sourceforge.io/api-1.0/group__libusb__dev.html

Two live sanitized factory reads (session79360) matched all 512 bytes,
SHA256 35ba2e7d449b20fdad107dcbdc140196c0884635786fa28bd7831a10968acd2e.
This checks map stability, not the replacement rejection branch.

Independent static review `.agent-artifacts/review/usb-reconnect-review.md`
identified three issues: teardown error masking, cancellation during open,
and a fixed polling interval exceeding the discovery deadline. All were
confirmed against current callers and addressed:
- Added terminal SESSION_CLEANUP_FAILED/afterCleanup handling across radio,
  firmware, calibration, factory-access, association and interface cleanup.
  A later non-disconnect failure cannot be hidden behind NO_DEVICE or become
  an ordinary retryable session timeout. The real powerOff fake-transport
  regression failed before the fix (session23726) and passed after it.
- Recheck cancellation/deadline after enumeration/open/claim; release/close
  any newly claimed handle before returning a stop condition.
- Cap the next poll to the remaining budget. Tests observe the actual poll
  timeout and cover successful open after cancellation/expiry, not just the
  returned timeout code. Synchronous OS USB calls themselves are not preempted
  by this discovery budget.
Final full native/sanitized/static-analysis check passed (session89534).
The fixes have not had a second independent review or physical unplug test.
The Ponytail review found no actionable removable complexity in its scope.

### Foreground maintained session

Add `fw-connect FILE SSID 1|36 [TEST_IP]` using the existing firmware HT20
profile and tunnel path. Unlike the timed qualification commands, a healthy
configured session has no test-window deadline and does not require application
traffic to stay alive. Initial DHCP/address-conflict/gateway discovery remain
bounded; lease expiry, WPA/link failures, helper loss, USB errors and Ctrl-C
still run the existing teardown. Keep hidden credential input and the helper's
single-destination route; never alter en0/default route/DNS or sign into the
portal. No background service, persistent credentials or new dependencies.

Use seconds=0 only for this separate command, not as an accepted duration for
the test commands. Share the phase deadline decision and test setup boundaries,
all existing finite windows and an established session beyond an hour/day.
Make the IP loop reject failed/backward monotonic-clock reads. CLI tests must
reject extra duration arguments before password/helper/USB access. This command
maintains one healthy association; it does not yet retry after loss or preserve
sockets across reconnect, implement native Wi-Fi integration or unrestricted
routing. Those remain full-driver requirements, not excluded scope.

Implementation order: shared deadline policy and fixtures; command routing and
usage; full offline checks; live foreground/idle/traffic/cancellation validation
when the local helper can be authorized. A longer sleep/test timer or a shell
restart loop would not provide the same maintained association semantics.

Implemented; full `make -s -j4 check` passed session78359, including native and
sanitized phase deadline fixtures and both binaries' CLI credential-gate tests.
The maintained command does not accept an extra duration argument. The IP loop
now uses monotonic milliseconds and rejects invalid/backward clock reads.

Live sanitized session14226 on channel36 completed association, WPA2, DHCP and
gateway ARP, creating utun9 with destination1.1.1.1. It remained ready through
a further 30-second observed idle wait, beyond the former test-window deadline,
then eight queries explicitly bound to utun9 received matching DNS answers.
Ctrl-C produced host_to_USB=8, USB_to_host=8, dropped=0 and 1,008 observed link
beacons. The tunnel was cleaned up, DHCP RELEASE queued, station disconnect and
firmware media-disconnect run, LED-off readback and powerdown successful.
Exit1/INTERRUPTED is the existing cancellation convention, not an unexpected
live failure. RX IQ did not converge and previous correction was retained.
This does not establish indefinite stability, renewal/rekey during this mode,
physical hotplug recovery or unrestricted internet. No portal sign-in occurred.

### Shutdown error precedence

Before adding maintained-session retries, preserve cleanup failures across
cancellation and final host/capture teardown. Extract the existing final
cancellation decision so a fake-USB powerOff failure can exercise that exact
decision; then change it to report interruption only when no failure already
exists. Use afterCleanup for tunnel/capture failures even when a previous
result is negative. No retry should be permitted after unconfirmed teardown.
Test cancellation plus real faulted powerOff, a complete result matrix, and
failed helper acknowledgment. No destructive live failure injection required.

Confirmed with the actual powerOff sequence over fake libusb: the cancellation
assertion failed before the fix (session59668 exit134). afterCancellation now
preserves existing failures and only changes success to INTERRUPTED. The final
firmware-result call uses that decision; IP tunnel teardown, removal-path host
cleanup and final tunnel/capture cleanup now use afterCleanup rather than
discarding cleanup failures behind earlier errors. The result matrix includes
INTERRUPTED and verifies cancellation plus every existing error, alongside the
failed helper acknowledgment and retry-refusal tests. Full normal/sanitized
and static-analysis `make -s -j4 check` passed (session26355). No hardware was
intentionally disconnected or left active for these offline fault tests.

### Maintained-session recovery

Extend fw-connect through the shared reconnect loop, preserving the temporary
helper across attempts. Remove only its two-success/four-attempt test budget;
keep the existing failure whitelist, confirmed-powerdown requirement and
hotplug-only exception for a removed device. Saturate progress counters and
cap exponential backoff at eight seconds. On removal, first acknowledge host
cleanup, close the dead handle, then repeat the existing 30-second discovery
window until the same factory map returns, cancellation, or a non-timeout
failure. No active route remains during this wait. Duplicate devices, changed
factory identity, failed helper, security/access errors and cleanup failures
remain terminal. Each attempt rebuilds WPA/DHCP/firmware state. No socket
continuity, roaming, service installation or portal sign-in is introduced.

Plan: extend retry-policy matrix through saturated counts and both modes;
retain fake-USB cancellation/helper/error coverage; run full native/sanitized
checks. Live recovery after actual removal or loss is a separate qualification
gate and must not be claimed from policy tests or an ordinary successful link.

Implementation passed the full check (session52697). Scoped independent static
review `.agent-artifacts/review/maintained-recovery-review.md` found no
substantiated issues, including no Ponytail complexity finding. Live sanitized
session90904 validated the retained-helper path with 16/16 interface-bound DNS
queries, zero reported drops and Ctrl-C cleanup without retry. utun9 disappeared,
default gateway10.103.10.129/en0 and DNS hash remained unchanged; final firmware
readback was 0x00070600 and no driver/helper remained. This was not live loss or
unplug recovery. RX IQ again did not converge; existing correction retained.

Main-agent follow-up found a recovery blocker missed by that review: after WPA
declared a link lost and erased keys, dataTest attempted protected DHCP RELEASE.
sendLeased correctly rejected it, but afterCleanup turned the expected loss
into a terminal cleanup failure before wpaTest could return SESSION_LINK_LOST.
Extracted the actual release tail into releaseDhcp so the fault fixture calls
the production path. The disconnected-session regression failed before the
guard (session67246 exit134). Skip RELEASE when WPA is no longer completed;
preserve the prior failure, or return ACCESS if it had reported success.
Tests cover prior cancellation, removal, link loss and cleanup failure without
any USB access, plus maintained retry admission for the link-loss result. Real
transmit failures during a connected release remain cleanup failures. The
independent review predates this correction; no second review is claimed.
Final full normal/sanitized/helper/USB/static-analysis check passed session48947.

### DHCP lease-loss recovery

Introduce a distinct SESSION_LEASE_LOST result for expired/invalidated leases
and correlated DHCP NAK, retryable only in maintained mode after confirmed
cleanup. Keep all bounded commands' retry policies unchanged. Share lease
validation across the IP loop and protected sends: clock failure or backwards
time is IO (terminal), not a lease-expiry retry. A pending request cannot have
a future send time. Invalid leases stop traffic immediately, including RELEASE;
then host/radio cleanup precedes fresh WPA/DHCP and a new route. A lease that
expires between release preparation and send validation must not masquerade as
an attempted-USB cleanup failure. Real cleanup errors still dominate.

Reuse the existing lease state, authenticated/correlated reply parser and
reconnect loop rather than adding another DHCP client or mutating routes in
place. Test expiry boundaries, NAK/topology invalidation, invalid clocks, retry
gates, and the actual send/release functions with no USB/encryption on expired
leases. No live DHCP server changes or forced NAK are authorized by this test.

Implemented and passed full normal/sanitized/helper/USB/static checks
(session27144). Shared checkLease rejects invalid/backwards clocks, expired
lifetimes and invalidated leases before encryption/USB. Existing authenticated
NAK/topology fixtures now assert the lease-loss result; expiry tests cover the
exact millisecond boundary and maintained-only cleanup-gated admission. Actual
sendLeased/releaseDhcp fault fixtures use no USB handle and assert no packet
number or control-transfer change on expired leases. A cleanup-time clock fault
overrides a prior retryable lease loss with terminal cleanup failure. No live
lease expiry/NAK/reacquisition was induced, and this change has not had an
independent review. No driver/helper process remained after the offline run.

### Gateway neighbor refresh

Keep the existing single next-hop model but refresh the gateway after 60s.
Send up to three ARP requests, two seconds apart, through the authenticated
leased link. Keep using the cached entry while refresh is pending; on timeout
stop the session and follow the existing cleanup-gated retry path. Accept an
update only while a refresh is pending, from a valid authenticated ARP reply
whose sender IP is the configured gateway and whose target IP/MAC is ours.
Update the DHCP server hop too when that server is reached through the gateway.
Unsolicited/misdirected replies must not extend the timer or change the entry.
Clock failures remain terminal. Do not broaden routes or add an ARP table.

Plan: pure neighbor timer/reply tests for boundaries, retries, timeout, MAC
replacement, malformed/unrelated/unsolicited replies and clock failure; wire
into the existing IP loop; full offline checks; observe one ordinary live
refresh without changing the router or injecting neighbor faults.

Implemented with a single Gateway entry and the existing leased-send path.
Full normal/sanitized/helper/USB/static checks passed session17009. Fixtures
exercise 59,999/60,000ms refresh boundaries, three requests and exact timeout,
MAC replacement, no timer mutation for malformed/truncated/misdirected replies,
unsolicited/late reply rejection, and backwards/invalid clocks. Initial gateway
resolution is unchanged. Gateway-routed DHCP server hop follows a valid update.

Live attempt session67719 did not get past local administrator authorization
and exited1/ACCESS; no adapter claim or tunnel configuration was reported.
No live refresh, timeout recovery or actual gateway replacement is established.
The feature has not had an independent review. Existing default route/DNS were
preserved and no driver/helper remained after the attempt.

Follow-up validation, 2026-09-17: independent read-only Sol review completed
(session37642, `.agent-artifacts/review/lease-gateway-review.md`) with no
findings across lease-loss handling, gateway refresh, their direct callers,
cleanup/error precedence and maintained-only retry policy. Its Ponytail pass
found no actionable complexity. This also covers the disconnected RELEASE
guard described above; earlier statements about pending review are historical.
Fresh `make -s -j4 check` passed (session46744, exit0), including native and
sanitized fixtures, helper/fake-USB checks, 17 monitor-parser tests, two CLI
tests and static analysis. These are offline results: live gateway refresh,
lease-loss reacquisition and physical removal recovery remain unqualified.

### Pairwise rekey reconnect cause

The pinned upstream calls its reconnect callback in two PTK0-rekey paths;
both require WPA_COMPLETED. Our callback previously only aborted, losing the
explicit reconnect reason and making maintained sessions exit with ACCESS.
Preserve SESSION_LINK_LOST only for a completed session with an installed PTK
and no earlier failure. Keep ordinary authentication aborts, keyless sessions,
late callbacks and existing failures terminal. Existing retry budgets and
cleanup gates still apply; bounded non-reconnect commands do not gain a loop.

An encrypted synthetic M1 with a fresh EAPOL replay counter now traverses
receiveWpa and the linked upstream state machine. The regression failed before
the callback change (session8348 exit1). It checks the reconnect cause, cleanup
gate, pending-frame and all key/PN erasure. The full suite also caught the
existing keyless-callback invariant; the implementation now explicitly requires
an installed PTK rather than treating every callback as link loss.
Full `make -s -j4 check` passed after that guard (session63406 exit0), including
normal/sanitized, fake-USB/helper, Python and static-analysis checks. This new
callback change has not yet had an independent review.

This is a recovery improvement, not seamless pairwise rekey. PTK0 replacement
remains disabled until old/new key overlap, queued-frame ordering, replay-state
ownership and handshake-time data scheduling are implemented and validated.
No AP rekey was induced, no hardware was used, and no live recovery is claimed.

Independent read-only review completed in session12113 with no substantiated
correctness or Ponytail findings (`.agent-artifacts/review/ptk-reconnect-review.md`).
After that review, test-only additions check that a corrupted outer CCMP tag
cannot trigger the rekey callback or advance its RX PN, and that callbacks on
completed/keyed fixtures preserve prior ACCESS, IO, cleanup and cancellation
failures without retry admission. Production behavior is unchanged by those
additions. Full `make -s -j4 check` passed again (session70073 exit0).

### Staged receive-side pairwise key overlap

Retain at most one previous pairwise RX key and its 17 independent replay
counters when installing a different PTK. It is RX-only: outgoing data continues
to use the current key, and already queued EAPOL ciphertext is unchanged.
Try the current key first; only authenticated packets advance that key's replay
counter. If it does not authenticate, try the prior key only within ten seconds
of replacement and above its own per-TID counter. A valid current-key unicast
packet erases the prior key immediately; GTK traffic must not retire it.
Expiry, invalid/backwards time, disconnect and final teardown erase it too.
The ten-second limit is an implementation ceiling, not a protocol guarantee.

Duplicate installation of the current key leaves both generations and timers
unchanged. Reject reinstalling the retained previous key, preventing a local
rollback with reset transmit PN. This is not a history of all past keys;
upstream handshake/replay validation remains essential.

The new receive regression failed before the decrypt fallback (session94432).
It exercises old-key reception/replay, distinct counters, corrupted tags for
both keys, duplicate install, retained-key rollback rejection, GTK isolation,
current-key retirement, expiry/clock boundaries and disconnect erasure. Existing
published-vector CCMP tests still cover the cryptographic primitive.

DENY_PTK0_REKEY remains enabled: no live path is newly permitted to replace a
PTK during rekey yet. Handshake retry/key ordering and application scheduling
must be validated before removing that gate. This stage is offline-tested
receive infrastructure, not seamless renewal or live AP qualification.
Final full normal/sanitized/helper/fake-USB/Python/static-analysis check passed
(session92887 exit0). Independent review is pending for this overlap stage.

Independent review completed in session89302
(`.agent-artifacts/review/ptk-overlap-review.md`). It identified a real erasure
gap: wpaKey could return on invalid/backwards time or an expired retained-key
match without clearing that material first. A new callback-level regression
failed before the correction (session13692 exit1). Installation now checks and
erases invalid/expired prior state before returning, including duplicate-current
callbacks, while preserving the active key on failure.

The review also proposed allowing the matched old key once its RX window had
expired. That part was not adopted: a known rollback would reset TX PN and
reuse nonces. Remember the match before erasure and reject that installation
even at the expiry boundary. This remains limited to key material still known
at callback entry, not a claim of indefinite key-history protection. Tests
check backwards-time and exact-or-later expiry callback erasure while retaining
the new active key. No other correctness or Ponytail findings were reported.
Full `make -s -j4 check` passed after the correction (session83472 exit0).

### Offline pairwise rekey handshake

Added a synthetic four-way rekey exchange through receiveWpa and the linked
upstream state machine. Only the fixture sets DENY_PTK0_REKEY to zero, restoring
it before the existing reject-and-rejoin check. Production still denies it.
The fixture follows the existing manual key-install/queued-ciphertext check;
its old radio TK is that scripted replacement, while the PMK and upstream
handshake state come from the earlier four-way exchange. This exercises the
software key boundary, not an independently observed AP exchange.

M1 and M3 are encrypted under the old TK; M2 is decrypted offline to derive the
new PTK from its SNonce. M2/M4 MICs are independently checked with upstream
crypto helpers. Initial M4 retains old-key ciphertext even though its callback
installs the new TX key. A repeated M3 with the same EAPOL counter is rejected;
a later M3 with an increased counter and recalculated MIC gets a fresh M4
under the new TK without reinstalling/resetting keys. New-key data retires the
old RX key, and replayed/newly numbered old-key payloads are rejected afterward.

The first fixture expected a same-counter M3 retry response and failed
(session3448); upstream correctly rejects non-increasing EAPOL counters. The
fixture was corrected, not production replay validation. Full checks passed
session32904 before adding an explicit MIC/decryption assertion on the retry
M4. No packets were transmitted. Application scheduling during handshake and
independent review remain gates before enabling live rekey-in-place.
The final full suite, including retry-M4 assertions, passed session18065 exit0.

### Pause application forwarding during negotiation

Gate DHCP DISCOVER/REQUEST, IP setup probes/DNS, gateway refresh, lease-renewal
sends and utun dequeue on WPA_COMPLETED. Keep WPA timer/RX/EAPOL processing,
helper liveness/heartbeat, lease expiry, cancellation and explicit test deadlines
running. No new userspace packet queue: leave outbound application packets in
the existing kernel queue while negotiation runs; this is not a lossless-queue
guarantee. Inbound application delivery remains gated by receiveWpa.

Do not advance lease-ownership probing merely because three seconds elapsed
while transmission was paused. Require all three probes and preserve minimum
one-second probe / two-second query spacing after resumption. Reset the send
schedule on setup phase changes; existing overall setup/test deadlines remain.

Actual ipTest through fake USB failed before the gate (session68166 exit134):
it returned ACCESS without reaching RX while in handshake state. Added cases
exercise both pairwise/group negotiation and resume/no-resume paths through
ipTest and dataTest, assert RX remains active, and count zero application TX/PN
advance until completion. The fake USB then returns removal to bound the test.
These are setup-loop tests, not an established-tunnel heartbeat or real AP
rekey qualification. DENY_PTK0_REKEY remains enabled pending integration review.
Full normal/sanitized/helper/fake-USB/Python/static checks passed session40415
exit0 with all eight setup pause/resume combinations.
Independent read-only review completed in session51779 with no substantiated
correctness/security/Ponytail findings
(`.agent-artifacts/review/ptk-handshake-forwarding-review.md`). Its scope also
covered the offline full rekey fixture and retained-key expiry correction.
No code was changed on the strength of that review. Established-tunnel
heartbeat/dequeue behavior remains a separate test gate; neither this static
review nor setup-only fake USB proves interface continuity during a live rekey.

### Established-tunnel negotiation regression

Extended the existing fake-USB executable at OS/USB boundaries only. Real
ipTest performs spaced ownership probes and accepts a synthetic encrypted
gateway reply. Local stream/datagram sockets stand in for the helper and utun;
the fixture supplies an SCM_RIGHTS descriptor and mocks its interface-name
query. No actual utun, routes, privileged helper, firmware or radio is used.
On configuration, the fixture starts negotiation with an application packet
already queued. It verifies that a helper heartbeat occurs, the queued packet
is still present, and no application TX occurs before completion. In the resume
case, it decrypts the outgoing USB packet and compares the full payload to the
queued input; in the no-resume case it verifies the packet remains unread.
Both paths simulate USB removal and require acknowledged interface-drop and
descriptor cleanup. This is scheduling/IPC coverage, not a real rekey exchange
or lossless/sustained buffering qualification.

The initial fixture omitted valid renewal/rebind timers and triggered a DHCP
request on resume; corrected its lease to renew=60/rebind=105/lifetime=120.
Both scenarios then passed (session19297). Temporarily removing only the
dataReady dequeue gate made this regression fail (session30027 exit134), proving
sensitivity to the intended failure. The production gate was restored before
the final suite. The temporary mutation was never used against real hardware.
Full checks passed session73830 exit0. After tightening fixture assertions for
handshake state and EAGAIN, both normal and sanitized fake-USB executables
passed session99745 exit0. Production source retains the original dequeue
gate; this stage adds test coverage only. This new OS-boundary fixture has not
yet had an independent review.

Extended the established-tunnel fixture to five scenarios: USB removal while
paused, resume then removal, actual lease-age expiry, SIGINT-handler
cancellation, and the shared handshake-timeout callback. The latter three
occur only after the queued-packet/heartbeat assertion and return to the real
IP loop, which must produce LEASE_LOST, INTERRUPTED, or ACCESS with preserved
WPA timeout cause respectively. Each case requires the helper drop request and
acknowledged descriptor cleanup; non-resume cases leave the application packet
unread. Timeout also verifies key erasure. This injects timeout notification,
not elapsed ten-second timer scheduling (covered separately).
Full normal/sanitized/helper/fake-USB/Python/static checks passed session10941
exit0. Independent fixture review is running in session71823; production rekey
policy remains unchanged while that review is pending.

### Enable pairwise rekey in normal sessions

The pending independent fixture review completed with no substantiated findings
(`.agent-artifacts/review/tunnel-rekey-fixture-review.md`), covering cleanup,
descriptor closure, helper-control retention, bounded execution and local-only
OS effects. This is static review, not live AP qualification.

Removed the successful handshake fixture's test-only policy override so it
exercises startWpa's actual default. With the old deny policy, `make -s test`
failed at the pairwise handshake (session73168, exit2). Changed startWpa's
DENY_PTK0_REKEY value to zero; only the separate reject-and-rejoin fallback
fixture explicitly sets it to one. No new queue, subsystem or dependency was
added. Full `make -s -j4 check` passed (session68369, exit0), including native
and sanitized handshakes, established-tunnel scenarios, helper tests, Python
tests and static analysis.

Normal sessions now attempt in-place pairwise rekey with the existing bounded
RX overlap and application-TX pause. No hardware, AP configuration, routes or
DNS were changed during this step. Actual on-air rekey, sustained buffering
and live interface continuity remain unverified; this is not full-driver
completion or proof of seamless networking.

### Next rate capability: bounded HT20 short-GI TX

Reuse the fixed-MCS HT20 test path for `ht-sgi-test FILE SSID 1|36 [MCS]`.
Normal fixed/adaptive/firmware profiles remain unchanged until on-air
qualification. Compared with enabling SGI globally or implementing 40/80MHz
managed operation now, this isolates one rate feature using the current power,
QoS, WPA and cleanup machinery. Selection and association must both require
the AP HT capability SGI20 bit; loss of that capability in a matching beacon
ends the session. The shared HT-profile predicate accepts the requirement so
all call sites use the same validation. Store the selected TX policy on the
session's AP profile. Only HT QoS data sets TX descriptor W5 DATA_SHORT bit4;
legacy management/EAPOL stay unchanged. Do not advertise SGI RX in our
association request: that receive capability has not been qualified.

Source basis: pinned rtw88 tx.h/tx.c maps short_gi to descriptor W5 bit4;
Linux ieee80211-ht.h defines HT_CAP_SGI_20 as0x0020. IEEE's MIB description
identifies this peer bit as support for reception of20MHz short-GI packets:
https://www.ieee802.org/11/email/stds-802-11-editors/msg00055.html
Tests must cover both bands/MCS0..7, legacy exclusions, descriptor checksum,
missing-capability rejection without PN consumption, association atomicity,
and CLI bounds before hardware access. Follow with full checks and an
independent review before any live transmission of the new profile. Live ACKs
and data exchange will still not be an independent on-air rate measurement.

Implemented the opt-in profile and shared peer validation. The initial new
association-capability regression failed with the old implementation
(session58470, exit2); after implementation the normal selftest passed
(session25834). Added live-beacon capability-withdrawal coverage and CLI tests
for both valid bands, MCS bounds, malformed/missing/extra arguments and no
USB/helper access without a controlling terminal. Full `make -s -j4 check`
passed session85600 exit0 (normal/sanitized, helper/fake USB,19 monitor tests,
3 CLI tests and static analysis). Independent read-only correctness/Ponytail
review is running in session74811 with output targeted at
`.agent-artifacts/review/ht-sgi-tx-review.md`. No live SGI transmission has
been attempted; hardware qualification remains pending that review.

### Short-GI review and bounded hardware results

Review session74811 completed exit0 with no substantiated correctness,
security, performance, regression or unnecessary-complexity findings. Read its
final report at `.agent-artifacts/review/ht-sgi-tx-review.md`; no code changes
were required. Then ran the sanitized binary using only the already-authorized
SSID and channels, with credentials entered at the hidden local prompt.

| Session | Profile | Result | TX reports ACK/no-ACK/unobserved |
| --- | --- | --- | --- |
|71141|channel36 HT20 MCS0 short GI|exit0: WPA/DHCP/ARP/DNS passed|7/0/1|
|60069|channel36 HT20 MCS7 short GI|exit1: WPA passed, DHCP timed out|0/3/0|
|92803|channel1 HT20 MCS7 short GI|exit0: WPA/DHCP/ARP/DNS passed|7/0/1|
|78227|channel36 HT20 MCS7 long GI control|exit1: WPA passed, DHCP timed out|0/3/0|

The channel1 run needed three initial authentication attempts; it is not a
stability qualification. All four runs retained existing RX correction after
nonconvergent RX calibration and completed station-only disconnect/power-down.
Successful sessions queued DHCP RELEASE. Sanitizers reported no faults.
The control reproduces the channel36 high-MCS failure without short GI, so
this evidence does not establish an SGI-specific defect. Scan found two
matching BSSIDs per run and these logs do not pin the selected BSSID; do not
claim a rigorously same-AP A/B comparison or a calibrated RF cause.

No tunnel/helper, portal login, default-route or DNS mutation was requested.
This establishes bounded data exchange with the SGI TX descriptor selected,
not independent on-air timing verification, measured speed improvement,
sustained reliability or full higher-speed completion. Normal profiles remain
unchanged. Next rate work must investigate high-MCS reliability with controlled
peer/provenance and repeated comparisons, not infer success from the new flag.

### AP-selection confounder confirmed

Added the chosen BSSID to the existing join_test diagnostic, with no radio or
selection behavior change. The sanitized build succeeded (session52024), and
normal selftests passed (session71152). Bounded long-GI channel36 tests then
showed different selected APs: MCS0 session92585 selected02:aa:bb:cc:dd:ee,
passed WPA/DHCP/ARP/DNS with7 ACK/0 no-ACK/1 unobserved reports and exited0.
MCS7 session44418 selected02:aa:bb:cc:dd:ee, passed WPA after one initial
authentication timeout, then failed DHCP with0 ACK/3 no-ACK/0 unobserved and
exited1. MCS0 applied converged RX correction; MCS7 retained previous correction
after nonconvergence, another uncontrolled variable. Both cleaned up.

This demonstrates that first-compatible-beacon selection can change between
runs. Do not attribute the outcome solely to rate or GI. Stopped the planned
unselected low/high/low comparison after detecting this confounder. Next add
explicit BSSID selection for controlled tests, while retaining SSID/security/
channel eligibility and failing if the requested AP is not found. No MAC
spoofing, router changes or power-limit changes are needed. This is an AP
selection/provenance prerequisite, not evidence that the rate defect is fixed.
Post-test default gateway remained10.103.10.129/en0, DNS snapshot hash remained
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5, and no driver
or tunnel-helper process remained.

### Explicit AP selection

Implement a final `--bssid XX:XX:XX:XX:XX:XX` option on association commands.
Reuse upstream hwaddr_aton with an exact17-character length requirement,
reject zero/multicast addresses before secret prompts/hardware, and reject the
option for scan/monitor/probe/selftest-only modes. The existing scan filters
become one tested SSID/channel/BSSID conjunction; all security/PHY/EDCA checks
remain in the existing association path. Selection is retained across fresh
reconnect scans, without fallback to another AP. No spoofed source address,
new dependency, alternate transport or AP reconfiguration is involved.

The new CLI test failed against both pre-change binaries for valid requested
addresses (expected hidden-prompt failure without a TTY, got usage rejection).
Implementation includes a45-case shared-predicate check for exact/prefix/wrong
SSIDs, matching/wrong/unspecified channel and matching/wrong/unselected BSSID;
CLI coverage includes uppercase hex, malformed length/digits, zero/multicast,
unsupported commands and duplicate/missing-value syntax. No live association
has yet used the new option; full checks are running in session5796.

Full checks completed session5796 exit0, including native/sanitized tests,
helper/fake USB,19 monitor tests,4 CLI tests and static analysis. Then both
live sanitized runs with explicit BSSID02:aa:bb:cc:dd:ee selected exactly that
AP and reported a single matching scan entry. Channel36 long-GI MCS7
(session1483) completed WPA but timed out at DHCP with0 ACK/3 no-ACK/0
unobserved reports, exit1. The following MCS0 control (session30960) passed
WPA/DHCP/ARP/DNS with7 ACK/0 no-ACK/1 unobserved, exit0. Both reported measured
RX correction (different measured coefficients), so neither BSSID switching
nor merely retaining uncalibrated RX correction explains this pair. These
results still do not isolate descriptor handling, TX RF quality, interference
or calibrated link margin; no transmit-power or calibration thresholds changed.
The high-rate failure remains real on a fixed AP, not a completed repair.
Both powered down. Post-test default route/DNS matched the recorded baseline,
and no driver/helper remained. Explicit AP selection is live-exercised;
absence/unsupported-AP paths have source/unit coverage, not new live fault tests.

### Fixed-AP intermediate-rate evidence

Checked the pinned rtw88 CCX v0 format: the supported decoder establishes
correlated ACK status, not independent actual-rate/timing evidence. Descriptor
W4 DATARATE and per-rate TXAGC address mapping match the corresponding reference
fields at the inspected sites; this is not a full RF-configuration audit.
No register/calibration/power code was changed on this evidence.

Two additional sanitized long-GI HT20 runs pinned the same channel36 BSSID
02:aa:bb:cc:dd:ee. MCS3 (session28498, exit0) passed WPA/DHCP/ARP/DNS, with a
second DHCP REQUEST needed and6 ACK/2 no-ACK/1 unobserved TX reports. MCS5
(session67006, exit1) passed WPA but timed out after three DHCP DISCOVERs,
with0 ACK/3 no-ACK/0 unobserved. Both retained existing RX correction after
nonconvergence and cleaned up/powered down. Together with the prior pinned
MCS0 pass and MCS7 failure this establishes a rate-dependent result on this AP,
not sustained throughput, calibrated link margin, or a particular hardware
defect. MCS3 is a lossy bounded pass, not a proven stable operating ceiling.

Candidate explanations still include TX RF quality/calibration, link/interference
conditions, and unverified transmit-profile details. The single-run sequence
does not establish causality. The reference Jaguar CFO fields were located,
but no validated8821A tracking implementation was found in the inspected
chip-specific code; no speculative oscillator adjustment was added.
Further RF tuning needs correlated measurements or a controlled nearby peer.
This does not block other unfinished driver functionality. Final default route
and DNS matched the prior baseline and no driver/helper process remained.

### Live pairwise-rekey qualification command

Use existing upstream wpa_sm_key_request(sm,0,1) for exactly one authenticated
pairwise-only request after initial WPA completion. Add `rekey-test FILE SSID
1|36 [--bssid MAC]` to the existing bounded WPA/data test, not a new transport
or background service. Prefer this over AP reconfiguration or waiting for an
unknown timer: it targets this station's PTK and never requests a group rekey
or MIC-error countermeasures. An AP may ignore the request; timeout is a failed
qualification, not permission to change AP settings.

Count only successful, different pairwise-key installations in wpaKey;
duplicates and GTK changes must not satisfy the test. After request, allow one
bounded15-second handshake window; on confirmed new PTK and COMPLETED, run
the existing DHCP/ARP/DNS exchange, then normal cleanup. Preserve normal modes.
Offline tests must decrypt the request, verify its inner MIC and literal
pairwise/request/secure flags without ERROR, ensure legacy EAPOL framing,
exercise request guards and distinct-key counting, and validate CLI bounds.
Do not use new live request behavior before full checks and independent review.

Implemented the upstream request wrapper, distinct-pairwise-install counter,
bounded rekey phase and command parsing on the existing WPA/data path. The
new CLI regression failed before command wiring (exit1); full
`make -s -j4 check` then passed session45434 exit0. Native/sanitized fixtures
decrypt the generated request under the current PTK, independently recompute
its inner MIC, check literal key-info0x0b0a (no ERROR/group request), require
legacy non-QoS framing and verify pending/keyless/incomplete-state guards.
The existing group/retry fixture also asserts exactly three distinct pairwise
installs across initial/manual/rekey events, excluding GTK/duplicate installs.
The suite includes19 monitor tests and5 CLI tests. No hardware or network
settings changed in this implementation step. Independent read-only review
is running in session68475, report target
`.agent-artifacts/review/pairwise-request-review.md`; live request testing
remains pending that review. This new pre-DHCP qualification command does not
establish continuity of an already-configured tunnel during rekey.

### Rekey request review and live attempts

Independent review session68475 completed exit0; its final report found no
substantiated correctness/security/lifecycle/false-qualification/test-coverage
or Ponytail complexity issues. No source changes followed the review.

Sanitized live session2164 used channel36 and explicit BSSID02:aa:bb:cc:dd:ee.
It completed initial WPA (one message retransmission), sent the single
pairwise-only request, and timed out without observing any new EAPOL handshake:
received3/sent4/key_installs2/pairwise_installs1/stateCOMPLETED at timeout.
It did not enter DHCP. This is failed live qualification, not a claim that the
AP ignored a successfully delivered/authenticated request; no request-specific
ACK or independent AP-side observation was available.

One channel1 attempt (session69043) selected BSSID02:aa:bb:cc:dd:ee and failed
all three initial authentication attempts. It never reached WPA or sent a
rekey request, so it supplies no pairwise-renewal evidence. Both sessions exited1
and powered down cleanly, without sanitizer faults. No router settings, group
rekey, other-client disconnect, portal login, tunnel, route or DNS change was
requested. Final default gateway/en0 and DNS hash matched the recorded baseline;
no driver/helper remained. Do not repeat requests blindly: delivery/peer policy
needs better evidence, while other implementation work can continue.

### Request-specific ACK qualification

The bounded rekey mode now enables existing firmware TX reports and tags its
single pairwise request with token252. It issues no other management/data
report requests. The receive loop retains the first matching ACK/no-ACK report;
missing reports remain explicitly unobserved. Descriptor assertions failed
before implementation (session97508 exit2); the request fixture now verifies
the report bit, token and descriptor checksum alongside CCMP and inner MIC.
Full `make -s -j4 check` session73358 was polled to terminal exit0.

Sanitized live session26339 pinned channel36 BSSID02:aa:bb:cc:dd:ee. Initial
authentication, association and WPA completed. The single pairwise request
received a firmware-reported ACK, but no new EAPOL handshake appeared during
the15-second window: received2/sent3/key_installs2/pairwise_installs1, exit1
TIMEOUT. ACK establishes a reported MAC acknowledgment only; it does not prove
the AP accepted the EAPOL request, validated its MIC or supports requested
renewal. No speculative retry or router change followed. RX IQ calibration
did not converge and retained existing correction. No sanitizer fault appeared.
LED control readbacks passed on/off, but physical illumination was not observed.
Cleanup powered down the adapter and left no driver/helper process. Default
gateway10.103.10.129 on en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
matched baseline. Live rekey and established-tunnel continuity remain unverified.

### Firmware rate-selection observation design

Decode existing C2H0x0c events for firmware-managed HT sessions and MACID0,
using the pinned rtw88 four-byte minimum payload for8821A. Observe in WPA,
DHCP and tunnel receive loops; store only count and latest rate/SGI/optional
bandwidth. Missing bandwidth stays unknown rather than inferred from our
configuration. Report raw firmware values without claiming per-packet rate,
throughput or on-air validation. Do not request new transmissions or change RA.
Prefer this small observer over an independent capture setup unavailable here
or speculative radio tuning. Tests cover truncation, unrelated records/MACIDs,
all rate/SGI encodings, optional bandwidth and disabled firmware-rate mode.

Implemented the observer in all three managed receive loops, without changes
to radio configuration, descriptor generation or rate control. The new fixture
failed with a no-op observer (session7797 exit2), then full native/sanitized,
helper/fake-USB, Python and analysis checks passed (session92928 exit0).
Ponytail self-review found no dependency, new transport or abstraction to remove.

Sanitized live session22017 pinned channel36 BSSID02:aa:bb:cc:dd:ee and exited0.
Initial WPA (one retransmission), DHCP, gateway ARP and correlated DNS passed.
One RA report selected descriptor rate12 (HT MCS0), long GI; bandwidth was
absent and remained unknown. Eight QoS transmissions occurred; authenticated
RX counters showed five rate4 and three rate16 frames. No claim correlates
the one RA event to every packet or measures throughput. RX IQ calibration
again retained existing correction after nonconvergence. Cleanup released the
lease, notified firmware of disconnect and powered down; no sanitizer fault.
This provides actual firmware-report evidence beyond mailbox consumption,
not sustained-speed qualification or independent over-the-air PHY validation.

### Periodic station RSSI feedback design

The pinned reference sends H2C0x42 RSSI_MONITOR periodically; our managed
firmware-RA path currently omits it. Add feedback only for firmware-managed
sessions, from accepted selected-AP beacons or authenticated received data.
Use existing PHY power estimates, a bounded normalized RSSI estimate and
1/16 EWMA with10 fractional bits. Beacon addressing/FCS is validation, not
authentication. Never use unrelated, bad, missing-PHY or stale observations.
Send at most once per2 seconds while WPA is complete, sharing the existing
mailbox index with setup/cleanup. Invalid clocks or mailbox failures must not
silently advance report state. No monitor/fixed-rate changes. Tests precede
hardware qualification; feedback does not by itself prove improved rates.

Implemented shared sampling after the existing managed-frame validator and
periodic RSSI_MONITOR submission using the same mailbox index as setup and
disconnect. Normalized signal is explicitly an estimate: clamp100+dBm to1..96
for the single RF path, with1/16 EWMA; it does not reproduce the reference's
multi-path linear-power lookup. Stale averages reset after2 seconds. Samples
outside the supported PHY estimate range, invalid/backward times, unavailable
PHY and unaccepted frames cannot update it. Completed-WPA and freshness gates
apply before command submission; fixed-rate and monitor paths do not send it.

The no-op implementation failed its new selftest (exit2), then the completed
implementation passed `make -s -j4 check` session51433 exit0, including sanitizer
and analysis checks. Tests cover all signed-byte signal values, averaging,
freshness/rate-limit/state guards, accepted-beacon versus invalid-frame sampling,
literal H2C bytes, mailbox order and failure at every transport operation.
No successful report state is recorded on a mailbox failure. Independent
read-only review is running in session40682, final report destination
`.agent-artifacts/review/rssi-feedback-review.md`. No hardware run of this new
feedback command has occurred yet; live qualification waits for that review.

### RSSI feedback review and first hardware qualification

Review session40682 completed exit0 with no actionable findings in its scoped
static correctness/lifecycle/test and Ponytail review. Full checks had already
passed session51433; no source changes followed the review.

Sanitized live session62366 pinned channel36 BSSID02:aa:bb:cc:dd:ee and exited0.
WPA, DHCP (second DISCOVER), gateway ARP and correlated DNS passed. Four H2C0x42
commands were consumed, latest normalized RSSI estimate46; the sole RA report
remained descriptor rate12/MCS0, long GI and unspecified bandwidth. This proves
feedback submission and successful networking coexist in this bounded run,
not that firmware used the estimate or that rate/throughput improved. Nine
QoS transmissions; authenticated RX counts rate4=12 and rate16=3. RX IQ again
failed convergence and retained prior correction. No sanitizer fault appeared.
The lease was released, firmware disconnected and adapter powered down. Final
default gateway10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
matched baseline; no driver/helper remained. Sustained high-rate behavior,
independent PHY validation and other full-driver requirements remain open.

### Initial rate-adaptation level correction

Pinned rtw88/main.c rtw_sta_add initializes init_ra_lv=1; fw.c sends it in
RA_INFO then clears it for later updates. Our association-only RA_INFO helper
left that field at0. Set bit21 (command byte2 bit5), preserving rate ID3/5,
HT20/long-GI settings, power-training policy, MACID and MCS0..7 mask. Every
production caller was checked: the helper is used only for fresh association,
not periodic RSSI feedback. No new configuration switch or abstraction needed.
Literal expected command tests for both bands failed before the one-line fix
(session56359 exit2). Full checks and bounded hardware qualification follow;
this source mismatch alone does not establish why high-rate data failed.

Full `make -s -j4 check` session82940 completed exit0. Sanitized live session54252
pinned channel36 BSSID02:aa:bb:cc:dd:ee and exited0: WPA, DHCP (second REQUEST),
gateway ARP and correlated DNS passed. Firmware emitted two RA reports, last
descriptor rate19/HT MCS7, long GI, bandwidth absent. Four RSSI reports were
consumed, latest estimate46. Nine QoS transmissions, authenticated RX rate4=12
and rate16=3. RX IQ converged in this run, unlike the immediately prior run;
thus this is not a controlled causal A/B comparison. The corrected initialization
and observed MCS7 selection are verified; per-packet rate, high-rate delivery
and sustained throughput remain unverified. No sanitizer fault appeared.
Cleanup released the lease, disconnected firmware and powered down. No
driver/helper remained; gateway10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
matched baseline. No power, rate-mask, portal, route or DNS changes were made.

### Managed HT40 preparation: factory power calculation

Wider managed networking remains unfinished. Inspection found that the monitor
channel setup can configure center38/primary36 for40MHz reception, but managed
association, descriptors, protection and transmit-power handling are still20MHz.
Do not simply call monitorChannel from joinTest: all those agreements must be
implemented and tested together before wider data TX is enabled.

Added POWER_HT40 as a calculated-only preparation in the existing txPower
helper, restricted to primary36/secondary40. Pinned phy.c's
rtw_phy_get_5g_tx_power_index uses bw40_base directly for single-stream HT40,
without the HT20 high-nibble adjustment. Existing group0 base0x22, HT MCS7 PG
base24 and target20 half-dBm units yield base-4, rejecting invalid base/index.
No managed call site selects this power mode; only selftests and the existing
factory-read diagnostic use it. HT20, OFDM, CCK and monitor behavior are unchanged.
The first wider profile is5GHz; broader channels/bands remain work, not completion.

Extended the exhaustive factory-base/nibble test matrix and unsupported-channel
guards. Tests failed before the implementation (session98349 exit2).
Sanitized factory-read preflight exited0 and calculated index21 for the attached
adapter, restoring access state. This is not programmed power, RF output
measurement or HT40 networking qualification. Full-check session94514 completed
exit0, including sanitizer, fake-USB, Python and static-analysis checks.

### Staged HT40 negotiation and packet descriptors

Added a per-session ht40 profile flag, not exposed by CLI. Generalized the
shared HT target predicate while preserving existing HT20 rules. HT40 requires
primary36/secondary40, peer40MHz capability and operation permission, long GI,
and protection mode0; mode2 remains allowed for HT20 but is rejected for HT40
until the required TXOP protection is implemented. The association request
advertises40MHz/long-GI MCS0..7 with highest RX rate135, no SGI/LDPC/STBC claims.
Response parsing remains atomic. Matching runtime beacons retain the session
width when evaluated, and capability/width/secondary/protection changes stop
the session.

Fixed-rate QoS descriptors now have a staged DATA_BW=40 path. Non-QoS remains
legacy20MHz. Missing/withdrawn HT40 support, firmware/adaptive control and SGI
are rejected before PN consumption. No hardware activation is possible:
joinTest explicitly rejects ht40 until managed channel setup is integrated.
This is an intermediate implementation, not an HT40-ready driver.

Association and descriptor tests failed before their implementations
(sessions39002 and13681 exit2). A5GHz test fixture initially retained CCK rates
and correctly failed supportedTarget; it was corrected to an OFDM rate set.
Tests cover operation-byte combinations, protection modes, response atomicity,
literal capability IE bytes, all MCS/TID descriptor widths/checksums, PN guards
and runtime width withdrawal. Full final checks completed exit0 in session57405;
an earlier intermediate check64591 completed exit0. Independent static review
session7775 targets `.agent-artifacts/review/ht40-negotiation-review.md`.
No radio test or network change occurred during this stage.

The HT40 negotiation review session7775 completed exit0 with no substantiated
correctness, regression, layout, PN, peer-change, test-quality or complexity
findings. This does not remove the hardware-activation guard.

### Calibration-width prerequisite

Before sharing wider channel setup, inspection of pinned rtw8821a_iqk found
that LOK always forces20MHz, then restores40MHz before non-VDF TX/RX IQK.
Our routine assumed20MHz throughout and did not preserve RF0x18. Added an
explicit calibration width, restricted to existing20MHz channel1/36 and staged
40MHz center38. Restore40MHz after LOK on every calibration round. Save and
restore RF0x18 with the other RF registers, including failed measurements,
and verify its readback before reporting success. The only production caller
still requests20MHz. 80MHz VDF calibration remains unsupported.

New fake-register tests exercise actual calibrateRadio/measureIq code, checking
RF width at IQ measurement, final channel-register restoration after success
and injected USB failure, and invalid-profile rejection before any I/O. The
test failed on40MHz measurement before implementation (session45332 exit134).
No hardware test of this change has occurred. Full checks passed session93182 exit0;
independent static calibration review runs in session26729, output
`.agent-artifacts/review/ht40-calibration-review.md`. This calibration work
precedes, rather than replaces, shared channel setup and live HT40 networking.

### Calibration cleanup review correction

Review26729 finished with one confirmed P2 finding: RF0x18 mismatch was checked
only when the measurement result was successful. A prior timeout/removal could
therefore hide a known-bad restoration and retain retryable status. Changed the
readback check to depend on readback success, not measurement success, and feed
all mismatches through afterCleanup. A failed read never inspects an uninitialized
readback value. This retains SESSION_CLEANUP_FAILED regardless of prior outcome.

Extended the fake IQ fixture across20/40MHz, success/IO/timeout/removal, and
restore success/mismatch, including reconnect-gate assertions. The added
regression failed before the fix (session64824 exit134). Full-check session23552
is running; no hardware test of the calibration change has occurred yet.

The full-check session23552 completed exit0 after the cleanup correction.
Sanitized hardware regression session80724 then pinned channel36
BSSID02:aa:bb:cc:dd:ee and exited0. Width20 TX IQ/readback and RF state restoration
passed; RX did not converge and retained prior correction. WPA, first-attempt
DHCP DISCOVER/REQUEST, gateway ARP and correlated DNS passed. Two RSSI feedback
commands were consumed; two RA reports ended at descriptor19/MCS7 long GI,
bandwidth absent. Eight QoS transmissions; authenticated RX rate4=5/rate16=3.
No sanitizer fault. Cleanup released the lease, disconnected firmware and
powered down. Gateway10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
matched baseline; no driver/helper remained. This verifies the changed
calibration path's20MHz regression, not live40MHz or solved RX convergence.

### Shared channel setup and passive hardware regression

Extracted setRadioChannel and radioChannelReadback from the monitor path so
managed wider-channel setup can reuse identical programming and checks.
Monitor-specific no-link, paused-queue, receive-filter and crypto safeguards
remain in monitorReadback. Managed HT40 activation remains guarded off.
The fake-register matrix covers20/40/80MHz, primary36/40/44/48, both threshold
branches, individual readback corruption, invalid-profile preflight and the
separate monitor transmit guard. Baseline session56012 passed before extraction;
full check session85467 completed exit0 after extraction.

Sanitized hardware session53208 completed exit0: primary36, center38, width40,
five seconds, beacon-only BPF pinned to02:aa:bb:cc:dd:ee. Received886 frames,
saved48 management frames, all48 independently verified with valid FCS and
5180MHz metadata by tests/verify-monitor.py. Artifact:
`/tmp/t2u-shared-channel.yiApi7/channel36-width40.pcap`.
This proves passive reception survived the refactor, not40MHz payload decoding
or managed HT40 networking. LED on/off register readbacks passed; physical
illumination remains unobserved. Cleanup powered down the adapter, no driver
or helper remained, and default gateway10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
matched the prior baseline. Next integration must combine managed channel
setup, width-specific calibration and power, negotiation and explicit CLI
selection before removing the HT40 activation guard.

### Managed HT40 integration

Added explicit `ht40-test FILE SSID 36 [MCS]`, defaultMCS0, fixed0..7 and long GI,
with existing optional exact BSSID selection. Passive scan remains20MHz; selected
peer eligibility is checked with ht40 set before join. Unsupported protection,
width, secondary channel, rates and power reject before managed transmission.
The join path now rejects unsupported HT40 mode combinations instead of all
HT40 requests. prepareHt40 pauses/verifies all queues, uses shared primary36/
center38 channel programming, calibrates at40MHz, verifies channel state after
calibration, and verifies queues still paused. The normal20MHz calibration is
skipped only for this explicit profile. HT power programming selects POWER_HT40;
existing literal40MHz descriptor and association-capability tests apply.

Added actual managed setup fake-register tests for successful calibration and
IO/timeout/removal failures, queue pause, restored channel and invalid profile
rejection before USB access. CLI tests cover channel restrictions, MCS bounds,
argument counts and BSSID with no controlling TTY or hardware access. Full
native/sanitized/Python/helper/fake-USB/static-analysis check95064 exited0.
Independent read-only review22102 is pending in
`.agent-artifacts/review/ht40-managed-integration-review.md`.
No live managed40MHz transmission has occurred at this stage; review and a
bounded pinned-AP hardware test must precede any qualification claim.

Independent static review22102 completed exit0 with no substantiated correctness
or complexity findings. Before transmitting, inspected the prior beacon PCAP:
HT capability0x09ef, primary36, secondary offset1,40MHz allowed, protection0.
The live scan independently confirmed the same profile.

Sanitized managed HT40 session93452 completed exit0, pinned to
02:aa:bb:cc:dd:ee, fixedMCS0/long GI. Center38/width40 TX IQ measurement converged
at(509,-16); RX did not converge and retained prior correction. Setup readbacks,
authentication, association, WMM/EDCA and HT40 power index21 passed. WPA2
completed; DHCP required two DISCOVERs and one REQUEST. Gateway ARP and
correlated example.com DNS from1.1.1.1 passed through USB. Nine QoS TX reports:
8 ACK,0 no-ACK,1 unobserved; authenticated RX descriptor rates4=8 and16=3.
Release/disconnect queued, LED-off readback and power-down succeeded; no
sanitizer fault. Default gateway10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
unchanged; no t2u process remained. No portal sign-in, interface installation,
default-route change or other-client action occurred. This establishes one
bounded successful managed40MHz-profile connection, not independent over-air
bandwidth verification, throughput, higher-MCS qualification, RX calibration
reliability or sustained stability. Physical LED illumination remains unobserved.

### HT40 higher-rate comparison

Three sequential sanitized runs used the same pinned AP02:aa:bb:cc:dd:ee,
primary36/secondary40, power index21 and long GI, changing only requested MCS
at the CLI. RF conditions and recalibration still varied, so not a controlled
causal isolation of rate versus calibration.

- MCS3 session25142 exit0: TX IQ(509,-17), RX converged. WPA, DHCP after two
  DISCOVER/two REQUEST attempts, gateway ARP and DNS passed. TX reports8 ACK,
  1 no-ACK,1 unobserved; authenticated RX rate4=15/rate16=3.
- MCS7 session55772 exit1/TIMEOUT: TX IQ(510,-17), RX did not converge. WPA
  completed, but three DHCP DISCOVERs produced0 ACK/3 no-ACK/0 unobserved and
  no lease. Authenticated legacy RX frames continued (rate4=10). This profile
  is not qualified; successful association is not successful high-rate data.
- Follow-up MCS0 control session61820 exit0: TX IQ(511,-17), RX also failed
  convergence. First-attempt DHCP DISCOVER/REQUEST, ARP and DNS passed;
  7 ACK/0 no-ACK/1 unobserved. RX rate4=8/rate16=3. RX nonconvergence alone
  therefore does not imply the connection must fail, nor establish its cause.

All three cleaned up, powered down and showed no sanitizer fault. Final route
and DNS matched10.103.10.129/en0 and hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5;
no driver remained. No throughput or independent over-air width measurement.
Next work must retain robust low-rate operation while investigating higher-rate
RF reliability and integrating width-aware rate adaptation; do not label MCS7
working based on descriptor selection or association success.

### ACK-guided HT40 rate selection

Reuse the existing host ACK-guided MCS selector, not a duplicate width-specific
algorithm or unimplemented firmware bandwidth commands. Add `ht40-auto-test`
with the same primary36/secondary40, long-GI and initialMCS0 defaults, optional
MCS0..7 and BSSID. Remove the HT40 adaptive exclusion at join, radio setup and
CCMP descriptor boundaries; keep firmware and SGI exclusions. The existing
adaptive power loop covers all eight slots using POWER_HT40. Rate changes
retain DATA_BW40 and do not change negotiated width. The fixed profile and
normal HT20 behavior remain separate CLI choices.

New tests feed actual TX-report handling for every initial MCS, require fallback
to0, reject delayed old-rate and duplicate feedback as probe evidence, then
verify four fresh ACKs selectMCS1 while descriptor width/checksum remain valid.
Managed calibration/error tests now run fixed and adaptive profiles; unsupported
peer capabilities still reject before USB. CLI test cases cover both commands.
Full check35922 is running; live adaptive HT40 is not yet tested.

Full check35922 completed exit0 (native, sanitized, Python, helper, fake USB and
static analysis). Sanitized live session29257 then started HT40 atMCS7 on the
same pinned AP and completed exit0. The first DHCP DISCOVER received a no-ACK
report, which caused MCS7->MCS0. The second DISCOVER and first REQUEST obtained
a lease. Four ACKs then caused MCS0->MCS1; gateway ARP and correlated DNS passed.
Nine QoS sends:7 ACK,1 no-ACK,1 unobserved final transmission. WPA required one
extra EAPOL exchange; keys installed once per type. TX IQ(509,-16) converged,
RX did not; correction retained. RX authenticated descriptor rates4=19/16=3.
Release/disconnect, LED-off readback and power-down completed with no sanitizer
fault. Route10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
unchanged; no driver remained. This verifies bounded adaptive recovery on40MHz,
not high-MCS reliability, throughput, long-running rate control or full driver
completion. Existing63-report bound still limits this diagnostic mode. No new
independent review was run for the small adaptive integration; prior review
covered the underlying fixed40MHz setup, not these later changes.

### RX calibration investigation and correction verification

Compared the current USB non-VDF sequence with pinned rtw8821a_iqk and
rtw88xxa_iqk_finish. USB uses one RX loop (the two-loop variant is PCIe), three
rounds and strict pair-distance thresholds3 TX/4 RX; our selection matches.
No root cause of intermittent RX nonconvergence is established. Do not relax
thresholds or call fallback success a calibration fix. Reference ready/failure
tests deliberately bypass hardware flags; this port retains explicit checking.

Found a concrete verification gap: stable RX coefficients were written toC10
without readback, unlike TX. Added masked correction readback and failure on
mismatch before the session proceeds, with selected signed RX and packed value
logged only after successful verification. Both20/40MHz callers share the fix.
The fake transport now supplies RX(511,-5) to exercise signed packing and can
corrupt the accepted coefficient write. With seeded unrelated bits, tests
verify exact0xfffdfcff and failure on corruption. The regression failed against
the old implementation in session6078 exit134. Full check42949 is running.
This hardens calibration reporting; it does not explain observed nonconvergence.

Full check42949 completed exit0. Sanitized live regression52644 also exited0:
HT40 adaptive initialMCS0, pinned AP02:aa:bb:cc:dd:ee. TX IQ(510,-17) converged;
RX samples(491,6),(509,18),(509,0) did not, so the new RX write/readback branch
was not exercised on hardware. WPA, first-attempt DHCP, gateway ARP and DNS
passed, with MCS0->MCS1 after four ACKs;7 ACK/0 no-ACK/1 unobserved. Cleanup
powered down, no driver remained, default10.103.10.129/en0 and DNS hash
334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
unchanged. The new branch is fake-register/sanitizer verified only; this live
run verifies nonconvergent fallback still functions, not improved calibration.

### Firmware-controlled HT40 integration

Pinned get_rate_id uses GN_N1SS=5 for5GHz HT at both widths; fw.h encodes
bandwidth in byte3 bits1:0. Extend firmwareRaCommand with explicit width:
20MHz channels1/36 unchanged,40MHz primary36 only,80/other profiles rejected.
Literal40MHz command is40 00 25 41 00 f0 0f 00 (MACID0, initialRA1, long GI,
noLDPC/VHT, power training disabled, MCS0..7 mask). Descriptor firmware ownership
clears fixed-rate/fallback-disable bits while retaining40MHz DATA_BW for QoS;
legacy/EAPOL remains20MHz. Reject simultaneous host-adaptive/firmware control.

Add `fw40-rate-test FILE SSID 36` with exact BSSID option, existing RSSI feedback,
RA observation, cleanup and eligible-peer checks. All eight power slots use
the lower of HT20/HT40 indices because one TXAGC bank serves potential firmware
narrower-width selection. Negative/missing power rejects before setup.
Fixed/host-adaptive40MHz retain their prior power selection. No maintained
40MHz host-interface CLI is exposed yet; bounded firmware networking first.

Tests cover literal commands, invalid width/channel, actual descriptor ownership,
width/checksum/legacy behavior, and fixed/host-adaptive/firmware calibration
success/error matrices. CLI tests require valid primary36 and reject fixed MCS
arguments. Initial full check28335 started before the final shared power-limit
adjustment; a fresh full check is required for final verification.

Initial check28335 exited0; final full check53264 also exited0 after the power
adjustment. Sanitized live firmware40MHz session92063 exited0 on pinned
02:aa:bb:cc:dd:ee. Center38/width40 TX IQ(509,-16) converged, RX did not.
AllMCS0..7 power index20 readbacks passed (min of HT20=20 and HT40=21).
Association/WMM, WPA, first-attempt DHCP DISCOVER/REQUEST, gateway ARP and
correlated DNS passed. Eight QoS transmissions; authenticated RX rates4=7/16=3.
Two RSSI commands consumed, estimate45; two RA reports, latest descriptor19
(MCS7), long GI, bandwidth absent. This is firmware-reported selection, not
evidence each successful packet usedMCS7 or40MHz. No CCX diagnostic token
allocation is used in this firmware mode. Release/disconnect and firmware
disconnect completed; LED-off/power-down passed. Default10.103.10.129/en0 and
DNS hash334da3af8ad724a000accf8f999f2e6a819891d3746f0353baf5d65679d11bf5
unchanged, no driver remained and no sanitizer fault. No independent review
of this later firmware integration yet. Next: maintained40MHz interface path
and sustained validation, without treating this bounded test as full support.

### Maintained HT40 entry point

Added `fw40-connect FILE SSID 36 [TEST_IP]` by selecting the existing fwConnect
loop and ht40 profile; no duplicate reconnect machinery. It retains no healthy
session deadline, foreground lifetime, same-adapter factory-map gate, cleanup
requirements and unchanged default route/DNS. Only primary36/secondary40 is
eligible. The existing single-destinationIPv4 tunnel remains an explicit gap
against general host networking, not the definition of full-driver completion.

Extended no-TTY CLI cases for both maintained commands, invalid destinations,
forbidden duration arguments and channel restrictions. Extended established
tunnel socket/fake-USB fixtures with a firmwareHT40 QoS profile and seconds0.
They validate actual40MHz descriptor/firmware ownership bits and decrypt queued
host payload after rekey pause/resume, plus heartbeat, lease expiry, cancellation,
handshake timeout and interface-drop acknowledgment. No administrator prompt or
real interface change is launched by these tests. Full check91865 is running.
Live maintained40MHz validation still needs successful user admin authentication;
the earlier failed admin authorization is not retried automatically.

Full check91865 completed exit0 including native/sanitized maintainedHT40
socket/fake-USB cases, Python CLI checks, helper tests and static analysis.
The resumed host payload was decrypted and matched byte-for-byte; firmware
descriptor ownership and40MHz bandwidth checked at the actual bulk-out seam.
No hardware session or privileged interface was started in this stage. Live
rekey continuity, outage/hotplug recovery and sustained40MHz host traffic remain
unqualified despite passing simulations. No new independent review this stage.

### General IPv4 packet-policy prerequisite

The one-peer restriction exists independently in tunnel framing, helper request
validation/route setup and ipTest next-hop handling. General networking needs
all three changed, plus local-subnet ARP resolution; widening a packet predicate
alone cannot be reported as general host support. Preserve current routing while
building these pieces. Planned sequence: unicast packet framing, bounded
next-hop resolution/queued traffic, explicit helper routing policy and CLI, then
privileged/live multi-destination and LAN tests. IPv6/multicast remain separate
requirements rather than silently excluded from the full-driver goal.

Added remote=0 general-unicast mode to the existing outbound/inbound framers.
Nonzero remote retains pinned-peer filtering. Both modes require a valid local
unicast IP, reject reserved/multicast peer ranges and self-peer traffic, and
retain family, header checksum, MTU, local-address and complete-datagram checks.
Transport checksum/reassembly/options belong to the macOS stack; bytes are
preserved, not reimplemented in this driver. Interface CLI/helper still reject
remote0, so no existing runtime routing or accepted-peer policy is widened.

Added packet matrix: four valid public/private/documentation peers and four
reserved/multicast peers; all IPv4 IHL20..60; ICMP/TCP/UDP/GRE protocol numbers;
unfragmented/first/subsequent fragments;1500-byte datagrams. Both directions
verify byte preservation and old pinned-peer isolation. Full check97919 is
running. No hardware traffic, root helper, routes or network settings changed.

Full check97919 completed exit0: native/sanitized packet matrix, previous
single-destination/lifecycle tests, Python CLI checks, helper tests and static
analysis. General mode remains unreachable through production CLI/helper.
Next required implementation is next-hop resolution and bounded pending traffic,
followed by helper policy; general networking is not yet usable or live-tested.

### Local-subnet next-hop resolution

Added local-unicast next-hop selection and an eight-entry neighbor cache to
the tunnel forwarding loop. Reuses gateway ARP timing and authenticated reply
validation. One packet is retained per unresolved peer; further packets are
dropped instead of overwriting it. Three unanswered probes discard that peer's
queued packet, not the session. Fresh entries expire after 60 seconds; pending
entries cannot be evicted. Queued payload and cache are wiped at teardown.
Gateway refresh and existing single-destination helper policy remain intact.

Added subnet-boundary/cache/ARP self-tests and a local-peer profile to the
established fake-USB tunnel tests. The latter decrypts outgoing ARP and queued
data, checks the peer destination MAC rather than the gateway, and exercises
rekey pause/resume, lease expiry, cancellation, timeout and cleanup. Initial
make test reproduced a fixture failure: earlier lease validation left seconds
at 29. Added an explicit next-hop rejection check for that invalid lease, then
restored 60 seconds before valid-neighbor cases; production validation unchanged.

Full check91198 and independent review47068 are running. No hardware session,
administrator prompt or routing/DNS change was made. This does not yet establish
live LAN support or general multi-destination networking; helper policy remains
the next implementation step after validation/review findings are resolved.

Full check91198 completed exit0, including native/sanitized neighbor and
established local-peer tunnel tests, Python CLI/sweep tests, helper tests and
Clang static analysis. Review47068 remains live and pending; no review verdict
is inferred from passing tests. Live LAN and general host qualification remain
outstanding.

### General IPv4 scoped interface policy and ARP send timing

Review47068 completed with one substantiated P2: local-neighbor probe deadlines
used a timestamp sampled before up to eight sequential, potentially slow USB
writes. A late third probe could already be expired when sent. Both gateway and
neighbor refresh paths now rearm the two-second deadline after successful send;
each neighbor samples its own due time. gatewaySent rejects invalid/backwards
or overflowing clocks. A self-test simulates three delayed writes and accepts
the final reply during the corrected window. Receive processing already samples
monotonic time per authenticated MSDU; an initially redundant extra sample was
removed after Clang identified the dead store. No other review finding survived.

Explicit TEST_IP='all' now selects remote0 general unicast IPv4 in all tunnel
commands, including maintained HT20/HT40. Numeric0.0.0.0 remains invalid. Helper
protocol version3 prevents mixed old/new policy semantics. UINT32_MAX marks an
unset destination, while zero is a pinned general-mode policy; reconnects cannot
switch from general to pinned or vice versa. Native route arguments create and
delete only an interface-scoped 0.0.0.0/0 route, leaving global default and DNS
untouched by design. This follows the installed route(8) -net/-interface/-ifscope
documentation; actual privileged installation and traffic are not yet verified.

Helper tests cover general policy acceptance, both mode-switch rejection
directions, and exact add/delete scoped-route arguments. CLI tests cover explicit
all and rejected numeric zero. Added fake-USB general-mode forwarding profiles
for both local and off-link peers, retaining encrypted-payload/destination and
rekey-resume checks. Full check95340 passed for the intermediate tree, but its
static analysis saw the subsequently removed dead store; it does not qualify
the final tree. Final check64861 and focused review37685 are running. No live
hardware session, administrator prompt, route installation or DNS change.

Attempted native route parser validation with documented -d (no routing-table
modification) and -t (use /dev/null instead of a routing socket) on en0. macOS
rejected it before parsing with exit77, 'must be root to alter routing table'.
No elevation was attempted. Route syntax is therefore supported by the local
manual and exact-argument tests, not a successful native parser/runtime test.

Final check64861 completed exit0: normal/sanitized general-mode local/off-link
forwarding, delayed ARP timing, helper policy/route arguments, CLI/sweep tests
and static analysis passed. Focused review37685 remains pending; live scoped
route installation and actual multi-destination traffic are still unverified.

Focused review37685 completed without actionable correctness, security,
cleanup, timing, route-semantics or complexity findings. Review covered helper
general/pinned policy, scoped route arguments, CLI, and the ARP timing fix.

### Same-session multi-peer forwarding verification

Extended the existing general-mode fake-USB profile, not the production driver:
queue datagrams for both 1.1.1.1 and 8.8.8.8 before rekey pause/resume, decrypt
and compare each outgoing payload, require the gateway MAC for each, then
deliver two authenticated radio frames with distinct source IPs and packet
numbers. Read both host socket datagrams back and compare payloads byte for
byte. Separate local-peer resolution coverage remains. This closes the test
gap where general-mode peers were previously exercised only in separate
sessions. Tests are pending; it is not live throughput or privileged-route proof.

Normal run27212 and sanitized run15843 both completed exit0 on the final
bidirectional fixture: host_to_USB=2, USB_to_host=2, dropped=0, exact payloads
and gateway MAC verified in one session. Full check34803 also completed exit0;
its normal fixture preceded the inbound extension, so the two explicit final
runs are the authoritative bidirectional evidence. Production code is unchanged
from the reviewed/passing64861 tree. No sanitizer fault or static-analysis
warning appeared. Live general routing, IPv6/multicast, AP/injection and wider
PHY/monitor qualification remain outstanding; full-driver goal stays active.

### IPv4 multicast forwarding

Existing receiveWpa/CCMP already handles GTK-authenticated multicast. Extended
remote0 tunnel framing to accept multicast destinations, preserving strict
unicast source/own-address checks and leaving pinned-peer policy unchanged.
Outbound multicast skips ARP and maps the low23 address bits to 01:00:5e per
RFC1112 section6.4 (https://www.rfc-editor.org/info/rfc1112/). This is forwarding,
not a new IP/IGMP implementation: the host stack owns membership and protocols.
Apple's current published if_utun.c sets IFF_MULTICAST in both interface setup
paths (https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/if_utun.c).
That source evidence does not establish actual membership/discovery on this Mac.

Added boundary and alias-mapping tests, exact outbound/inbound payload checks,
multicast-source rejection and pinned isolation. Extended the real ipTest fake
USB session with a third outgoing multicast datagram and corresponding incoming
GTK-authenticated multicast frame: actual TX destination MAC/decrypted payload
and host-delivered payload are asserted. Full check46472 and review7725 are
running. Later edits change only diagnostic strings from unicast to IPv4 and
document the mode. No live multicast transmission, host configuration or root
prompt occurred. IPv6, general broadcast and live IGMP/discovery remain gaps.

Full check46472 passed before the subsequent hardware-filter correction:
normal/sanitized simulated session reports 3 outbound, 3 inbound, zero drops,
including GTK multicast and mapped TX MAC. Tracing the actual hardware setup
then found managed RCR0x900028ca had BIT_AM (bit2) disabled, despite the common
MAR hash registers being all ones. Pinned rtw88/reg.h:535 confirms BIT_AM.
Added managedReceiveFilter with exact register readback; only general tunnel
mode sets0x900028ce, retaining physical/BSSID and other filters. Fake register
tests verify both general and pinned values. This is required beyond packet
tests, not yet live hardware qualification. Final check log is
/tmp/t2u-multicast-filter-check.log; review7725 remains pending and began before
the filter correction, so its coverage must be checked before claiming review
of that later change. No additional hardware session was started.

Review7725 completed with no actionable correctness/security/caller/test or
complexity findings. Its observed output included managedReceiveFilter and the
pinned BIT_AM definition, so the hardware-filter correction was in scope.
Added subsequent fault tests for both filter modes: failed write must stop before
readback, failed read must propagate, and an accepted write with mismatched
BIT_AM readback must return IO. These run through the actual helper with fake
register transport, not just constant comparison. Normal37708 and sanitized55455
are running; both have already passed the new filter-fault section. Production
code is unchanged since the reviewed filter correction. Full check20339 is
also still running. No live filter readback, IGMP membership or discovery claim.

Full check20339, final normal37708 and final sanitized55455 all completed exit0.
Final fault tests passed along with bidirectional general/multicast forwarding
(3 outbound/3 inbound/0 drops), local-neighbor resolution and lifecycle cases.
No sanitizer or static-analysis warning was emitted. This closes offline
validation of the multicast filter and fault handling, not live qualification.

### IPv4 broadcast forwarding

Added broadcastIp for limited or own-subnet broadcast, checking directed-mask
contiguity and excluding /31-/32 host masks. General outbound framing now allows
limited broadcast; ipTest maps both local broadcast forms directly to all-ones
MAC without ARP or gateway use. Inbound framing takes the current lease mask,
allows those destinations only in general mode, and rejects broadcast sources.
All direct callers supply the actual lease mask. Pinned mode remains restricted;
remote-subnet broadcast forwarding is not introduced by this local MAC mapping.

Tests cover prefixes1..32, invalid masks, foreign subnet, broadcast source
rejection and pinned isolation. Expanded same-session fake USB fixture to two
unicast peers, multicast, limited broadcast and local-subnet broadcast. It
decrypts actual outbound bytes/MACs and sends GTK-authenticated broadcast frames
back to the host socket for exact comparison. Native unit tests passed;
full check81163 and scoped independent broadcast review are running. No live
packets, root helper, routes or DNS changes. This is not yet live discovery or
full-driver completion; IPv6 and other previously listed capabilities remain.

Normal integration section of check81163 passed: five outbound/five inbound
datagrams, zero drops, exact payload and next-hop checks for two unicast peers,
multicast, limited broadcast and subnet broadcast. Sanitized lifecycle section
and static analysis remain running. Review10442 is confirmed live, report path
.agent-artifacts/review/ipv4-broadcast-review.md; no final verdict yet.

Full check81163 completed exit0 including sanitizer/static analysis. Review10442
finished with one proposed P2: allow a broad subnet's calculated broadcast in
127/8 through outbound framing (e.g.10.0.0.2/1). Rejected that proposed change:
RFC1122 section3.2.1.3(g) prohibits 127/8 outside a host
(https://www.rfc-editor.org/rfc/rfc1122.html). It did expose a real asymmetry:
inbound broadcastIp accepted that address. Added a regression proving both
directions must reject it; make test44636 failed before the fix. Directed
broadcast classification now also requires the ordinary non-reserved address
predicate, while the explicit limited-broadcast exception remains. Full check
is running in /tmp/t2u-loopback-broadcast-check.log. Review otherwise found the
auth/pinned/multicast paths sound; this correction is independently derived.

### IPv6 architecture evidence and next implementation boundary

Apple's published nd6.c explicitly bypasses link-layer address resolution for
point-to-point interfaces around lines3949 onward:
https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/netinet6/nd6.c
Its if_utun.c sets IFF_POINTOPOINT/IFF_MULTICAST and IFEF_NOAUTOIPV6LL:
https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/if_utun.c
Read-only ifconfig of an existing unrelated utun confirmed point-to-point,
multicast and a link-local address; it was not modified and is not this driver.
Consequently, simply forwarding AF_INET6 cannot resolve actual Wi-Fi next-hop
MACs. Need a link-layer IPv6 neighbor resolver alongside the existing IPv4 ARP
resolver, plus explicit owned-address/helper lifecycle. Native host TCP/IP and
transport processing remain native; no replacement host stack or new dependency.

Checked bundled hostapd ndisc_snoop.c: it is AP snooping tied to hostapd station
and bridge-neighbor APIs, not a reusable station resolver. Do not link that
subsystem merely to obtain a packet parser. Next implementation: validated
NS/NA messages and a bounded neighbor state machine, then explicit link-local
configuration/DAD, router/prefix lifetime integration and dual-stack forwarding.
RFC4861 sections7.1.1/7.1.2 require hop255, checksum, code/length/target/option
validation and special handling of unspecified-source DAD and multicast NA:
https://www.rfc-editor.org/rfc/rfc4861.html
Reserved/unknown options must not cause indiscriminate rejection. IPv6 remains
disabled until ownership, DAD and next-hop behavior can be tested end to end.
This evidence changes the next implementation from framing-only to neighbor
resolution; it is not a claim of implemented IPv6 support. No hardware/root
session was started.

### IPv6 NS/NA parser prerequisite

Full loopback-broadcast check8787 completed exit0. Added Nd6Message/decodeNd6 as
the first resolver component, reused native in6_addr predicates and the existing
Internet checksum routine. No new dependency, neighbor learning or live call site.
Checks fixed-header IPv6/ICMPv6 size, hop255, checksum/code, addresses, DAD
solicited-node destination/no SLLA, multicast-NA solicited flag and bounded
option lengths. Unknown/inapplicable options are ignored; conflicting repeated
link addresses are rejected, identical repeats accepted. Output changes only
after complete validation. Packet input must eventually come from authenticated
managed reception; structural validity alone is not cache-update authorization.

Tests cover every truncation and byte-corruption position except traffic-class/
flow-label fields outside the pseudoheader, malformed options and address rules,
DAD, multicast NA, duplicates and ignored options. Independent Python stdlib
checksum calculation pins NS=0x7a1b and NA=0x181b fixture values. Initial native
test16371 passed. Final check37780 and review87527 are running. RFC6980 prohibits
fragmented ND (https://datatracker.ietf.org/doc/html/rfc6980); parser currently
rejects all extension chains, an explicit temporary ceiling to resolve before
IPv6 activation. Do not describe this as implemented/working IPv6 networking.
Next: extension handling and bounded solicited neighbor-resolution state, then
owned link-local/DAD/helper configuration and router/prefix lifetime integration.
No live packet or privileged helper was used.

### Initial IPv6 address-resolution component

Full parser check37780 completed exit0; parser review87527 remains pending.
Added solicit6Packet for ordinary solicited-node multicast NS with SLLA and
unspecified-source DAD NS without SLLA. It validates source/target/MAC inputs,
constructs hop255 and checksum, and is still not called from a live session.
Added Nd6Resolution for one initial lookup: three probes, supplied retransmit
interval (tests use1000ms), deadline armed after successful send, clock/error
gates, and a solicited NA accepted only for the exact outstanding target and
local destination with an authenticated MSDU source matching its advertised MAC.
Unsolicited, expired, mismatched or already-completed replies cannot update it.
This object is not the later REACHABLE/STALE/DELAY/PROBE cache or DAD lifecycle.

Native test26483 passed construction round trips and bounded resolution timing.
Further tests cover wrong destination, missing MAC and invalid/backwards clocks;
full check is running in /tmp/t2u-nd6-resolution-check.log. Review87527's original
scope was the parser; do not claim it covers these later resolver additions.
No real NS/NA packets were transmitted. Extension-header handling, neighbor
cache/lifetime states, owned address/DAD/helper and RA/prefix integration remain
necessary before enabling IPv6. User-space architecture and en0/DNS constraints
remain unchanged.

Parser review87527 completed: no concrete correctness/safety/complexity finding,
and independently confirmed both checksum vectors. This verdict applies to the
parser scope, not the later initial-resolution state. Final native resolver
self-test passed in check64845; remaining full-suite checks are still running.

### ND extension-header processing

Full initial-resolution check64845 completed exit0. Removed decodeNd6's
fixed-header-only limitation: bounded walk of Hop-by-Hop, Destination Options
and Routing headers with zero remaining segments. Hop-by-hop must be first;
TLVs honor Pad1 and skip/discard action classes with explicit bounds. Fragmented
ND remains rejected; AH/ESP are not blindly skipped or treated as authenticated.
Checksum pseudoheader length now excludes extension headers. Native host IPsec
integration/error responses remain outside this staged resolver component.
Primary reference: https://datatracker.ietf.org/doc/html/rfc8200 sections4.2-4.4.

Added positive extension chains with unchanged independent ICMP checksums,
every truncation, oversized headers/options, misplaced hop-by-hop, discard
options, nonzero routing segments, fragments and IPsec/no-next-header rejection.
Native test23934 passed. Full /tmp/t2u-nd6-extensions-check.log and focused
resolution/extensions review are running. No IPv6 live path or host setup was
enabled; next work remains cache reachability and owned-address/DAD integration.

### Staged neighbor reachability cache

The resolver now tracks INCOMPLETE, REACHABLE, STALE, DELAY, PROBE and FAILED.
Reachability expires using a caller-supplied interval. Using a stale entry starts
a five-second delay; subsequent probes use unicast NS and stop after three
unanswered attempts. The cached MAC remains usable during DELAY/PROBE, but not
after failure. Successful solicited replies refresh the reachability deadline.
Probe deadlines are armed after successful transmission, not before USB writes.

Native self-tests passed for expiry, delayed use, unicast probe construction,
refresh, bounded retries, terminal failure and backwards-clock rejection.
Prior pending process handles and temporary logs were unavailable on resume;
their completion is unproven. Fresh full verification is running as session2754
with /tmp/t2u-nd6-cache-check.log, and a new read-only review as session48620
with .agent-artifacts/review/nd6-cache-review.md as its intended final report.

These helpers remain self-test-only. Unsolicited advertisements, override rules,
upper-layer confirmation, owned-address/DAD lifecycle, router/prefix processing
and live utun integration remain incomplete. No IPv6 connection is claimed and
no host routes, DNS, adapter state or network traffic were changed by this work.

## macOS 27 milestones, 2026-10-24 to 2026-10-25

- Toolchain updated for macOS 27.0.1 (`arm64`): `Makefile` pins `SDKROOT` via
  `xcrun --sdk macosx --show-sdk-path` for all targets (including
  `wpa_supplicant`) and links `openssl@3` (`libcrypto.3`) ahead of
  `/opt/homebrew/lib` (`openssl@4`).
- Channel support widened from 1/36 to 2.4 GHz 1–13 and UNII-1 36/40/44/48.
  Live ch 44 TX IQ calibration, association, WPA2, DHCP and gateway ARP passed
  (and ch 11 WPA2/DHCP/ARP passed; ch 11 flakiness traced to a -70..-74 dBm
  BSSID vs -50 dBm sibling). UDP DNS for `example.com` is dropped on the test
  LAN, so `ip-test` now prefers the DHCP-provided resolver and prints the lease.
- Unclean-exit recovery: initialization detects orphaned running firmware and
  cycles it (falling back to `libusb_reset_device`); `power-off` is idempotent.
  Verified by SIGKILLing an AP session and running the next command.
- Targeted scan retunes up to 3x before reporting an AP absent.
- Privileged tunnel/sharing helpers try `sudo -n`, `sudo -A` (`SUDO_ASKPASS`),
  then `osascript` GUI prompt.
- Tunnel protocol version is now `3` (`src/tunnel-helper.c:261`,
  `src/t2u.c:181`), and `fw40-connect` accepts `all` as well as a single
  destination (`src/t2u.c:7818-7824`).

## Phase 1 read-only audit, 2026-12-22

- Offline suite `make check` passed on macOS 27.0.1 (`26A434`), Apple clang
  21.0.0, SDK `MacOSX26.4.sdk`: 250 `PASS:` lines, 0 warnings/sanitizer/analyzer
  errors. Firmware SHA-256 and `rtw8821a_table.c` SHA-256 matched;
  `build/rtl8821a-tables.h` matched regeneration byte-for-byte. Stale
  `build/probe-vmnet-dhcp` was rebuilt cleanly.
- Verified hardware identity: `2357:0120` is Wi-Fi-only **RTL8811AU** C-cut
  (`SYS_CFG1[0x00f0]=0x04412535`, `CHIP_VER=2`, `rf_board_option=0x09`, 1T1R,
  no BT coex, USB 2.0 High-Speed ceiling despite BOS SuperSpeed bits;
  `references/rtw88/usb.c:1194-1208`).
- Key confirmed defects queued for Phase 2A (not yet fixed as of this entry):
  `txPower()` hardcodes EFUSE power group 0 (`src/t2u.c:1088-1094` vs
  `references/rtw88/phy.c:1906-1949`); no FCC/regd gating on ch 12–13;
  `TEST_WIFI` not enforced in station CLI; `tunnelStart()` can leak/zombie
  `sudo` child `ticket` PID (`src/t2u.c:216-226`); `leaseDue()` allows only one
  renew/rebind attempt when remaining window <= 60 s (`src/t2u.c:3112-3114`);
  `firmwareRaCommand()` omits legacy CCK/OFDM fallback bits (`src/t2u.c:1165`);
  strict beacon WMM/HT/slot equality drops healthy STA sessions
  (`src/t2u.c:2102-2116`); `tunnel-helper.c` and `share-helper.c` lack parent
  directory `lstat` validation; `build/t2u-share-test` and `share-helper.c`
  analysis are missing from `Makefile`.
- All 47 `.agent-artifacts/review/*.md` notes (Sep 16–19) were checked against
  current code; the earlier P1/P2/P3 fixes were already landed (except
  intentional policy updates for `127/8` rejection and enabled PTK0 rekey).
