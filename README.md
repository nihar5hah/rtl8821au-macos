# rtl8821au-macos

Native Apple Silicon (`arm64`) userspace Wi-Fi driver, Wireshark `extcap` capture plugin, and macOS menu bar app for the **TP-Link Archer T2U Plus** (`2357:0120`, Realtek **RTL8811AU** C-cut 1T1R).

No kernel extensions (kexts), no SIP changes, no DriverKit entitlements, and no Linux VM required.

---

## Architecture

```mermaid
flowchart LR
  UI["T2U Wi-Fi.app (Swift Menu Bar)\nIOKit USB Hotplug • Keychain • Auto-Connect"] -->|--json & --passphrase-fd| DRV
  CLI["t2u CLI / Wireshark extcap (t2u0)"] --> DRV
  DRV["t2u (Unprivileged C11 Userspace Driver)\nlibusb • wpa_supplicant 2.12 • OpenSSL 3 • libpcap"] -->|USB 2.0 Bulk/Ctrl| HW["TP-Link Archer T2U Plus\nRTL8811AU (2357:0120)"]
  DRV -->|Unix socket| TUN["t2u-tunnel (Narrow Root Helper)\nutun + SCDynamicStore IPv4/IPv6/DNS"]
  DRV -->|Unix socket| SHR["t2u-share-test (Narrow Root Helper)\nvmnet IPv4/IPv6 NAT Hotspot Bridge"]
```

- **Unprivileged USB driver (`build/t2u`):** handles USB transport, EFUSE calibration, firmware loading, MAC/BB/RF tables, IQ calibration, adaptive PHY dynamic management (DIG, CCK PD, thermal TX power tracking), 802.11 framing (VHT80/HT40/HT20, A-MPDU, A-MSDU, USB TX aggregation, TX LDPC), WPA2/WPA3-SAE/OWE/PMF/802.1X (PEAP/TTLS/TLS/PWD/FAST/TEAP)/opt-in WPA1-TKIP & WEP, WPS/DPP onboarding, 802.11h/k/v/r/u/z/s, hardware AES Security CAM, monitor/injection/survey/sidecar capture, hotspot, repeater, IBSS, Mesh, and Wi-Fi Direct.
- **Minimal root helpers (`t2u-tunnel`, `t2u-share-test`):** only invoked for macOS `utun` networking and `vmnet` NAT sharing; optional one-time install places them in `root:wheel 0755 /Library/Application Support/T2UWiFi` with a narrow `sudoers.d` rule so normal use requires no password prompts.

---

## Capabilities & Verification Status

| Capability | Status | Notes |
|---|---|---|
| USB transport, EFUSE calibration, firmware 42.4 load, LED, unclean-exit recovery | **Live HW verified** | Tested on RTL8811AU C-cut (`2357:0120`), macOS 26.5 & 27.0 (`arm64`). |
| 2.4 GHz & 5 GHz passive scan, `--json` NDJSON telemetry, `--mac random\|<MAC>` | **Live HW verified** | Tested across all 2.4 GHz and 5 GHz channels. |
| Monitor mode (2.4 GHz `20/40+/40-`, 5 GHz `20/40/80` incl. DFS) + `--hop` | **Live HW verified** | Standard DLT 127 Radiotap PCAP; verified with `tcpdump` and `t2u-pcap-analyze.py`. |
| Monitor 64-bit TSF unwrap (`--tsf`), capture-loss accounting, `--rssi-offset`, passive `survey` | **Offline verified** | Covered by `selftest`, ASan/UBSan, and `tcpdump`; live hardware validation pending. |
| Wireshark live capture (`scripts/t2u-extcap.py`, interface `t2u0`) | **Live HW verified** | Verified FIFO streaming at 5 GHz 80 MHz; Wireshark GUI click-through pending install. |
| Simultaneous RX+TX (`monitor-inject`) & raw 802.11 injection (`inject`) | **Live HW verified** | Legacy, HT, and 5 GHz VHT rates; firmware TX ACK verified against real APs. |
| Station mode: WPA2-PSK/CCMP, DHCP, DNS, TCP/HTTP, macOS `utun` internet | **Live HW verified** | Measured up to 54 Mbit/s on 2.4 GHz HT20 before VHT80 upgrade; VHT80 live benchmark pending. |
| Station PHY & throughput: VHT80 MCS0–9, SGI80/40/20, 1SS RX STBC, TX A-MPDU, TX A-MSDU, 6-MPDU USB TX agg, `--tx-ldpc`, protection/retry/802.11h TPC (`--rts-threshold`, `--cts-to-self`, `--retry-limit`, `--tx-power-cap`, `--short-preamble`), `phy_stats` | **Offline verified** | Verified in `selftest` + ASan/UBSan + `clang --analyze`; live 5 GHz VHT80 throughput & TX LDPC pending. Note: A-MSDU TX with `--hw-crypto` CAM needs live HW check. |
| Station security: Open (`--open`), WPA3-SAE H&P/H2E (`--wpa3`), OWE (`--owe`), PMF (`--pmf`), PMKSA cache, Transition Disable, 802.1X (`--eap peap\|ttls\|tls\|pwd\|fast\|teap` + GTC/MD5, `--pac-file`, `--eap-domain-match`, TLS 1.2+), HW AES CAM (`--hw-crypto`), IPv6 SLAAC/RA, opt-in legacy WPA1-TKIP (`--wpa1`, SW-only + 60 s Michael MIC countermeasures) & WEP-40/104 (`--wep`, SW-only) | **Offline verified** | Covered by regular + ASan/UBSan suite (`make check`); live peer testing pending. With system CAs, server cert must match `@domain` or `--eap-domain-match` (TLS < 1.2 refused). `--hw-crypto` falls back to SW CCMP on PMF/WPA3/OWE/WPA1/WEP sessions (RTL8821AU CAM breaks unicast mgmt nonces) and after rekeying (prevents nonce reuse). `--wpa1` and `--wep` are strictly opt-in and never auto-selected. |
| Station CSA (IE 37/60/Action) & passive-first DFS client (`--dfs-client`), Client Power Save (`--ps`, `--uapsd`, `--bg-scan`), FragAttacks-safe RX defrag + `--frag-threshold`, 4-addr WDS (`--wds`), reconnect backoff + hotplug recovery | **Offline verified** | Fake-USB + ASan/UBSan verified; DFS client listens for beacon before TX and enforces regional caps. Live RF testing pending. |
| Station roaming & extensions: 802.11k/11v (`--roam-rssi`), live Over-the-Air 802.11r FT (`--ft`, `FT-PSK`/`FT-SAE`/`FT-802.1X` with fallback), 802.11u ANQP & Hotspot 2.0 parsing (`anqp-scan`/`--anqp`), Passpoint provider selection + `0600` credential store (`--passpoint-cred`, `--passpoint-allow-fallback`, `t2u-passpoint.py`), 802.11z TDLS (`--tdls-peer`), sidecar capture (`--monitor-pcap`) & `0600` `--keylog` | **Offline + fake-USB verified** | HS 2.0 ANQP (NAI Realm/domain/venue/roaming consortium/WAN metrics/connection capability/operator name), realm matching, method/priority selection, credential validation and explicit-flag precedence unit-tested; FT Auth+Reassoc and secret wiping verified via fake-USB + ASan/UBSan; live RF peer testing pending. |
| WPS PBC/PIN (`--wps-pbc`, `--wps-pin-fd`) & Wi-Fi Easy Connect DPP (`dpp-bootstrap`, `--dpp-uri`, Action/GAS) OTA onboarding | **Offline + fake-USB verified** | End-to-end OTA Auth/Assoc/EAPOL M1–M8 (with `WSC_FRAG_ACK`) and DPP Auth+GAS credential handoff + secret wiping verified via fake-USB + ASan/UBSan; live RF peer testing pending. |
| Adaptive PHY DM (DIG `0x0c50`, CCK PD `0x0a0a`, Thermal TX power tracking `RF 0x42`) | **Live init + offline verified** | Runs in STA, AP, and monitor loops; unit-tested across FA/thermal bounds. |
| Hotspot / AP (`ap-local`): 5 GHz VHT80 (433 Mbps PHY), HT40/HT20, Open, WPA2, WPA3-SAE, WPA2/WPA3, OWE & companion hidden `--owe-transition` BSSID, AP PMF (`--pmf`, BIP/CCMP/SA Query), **WPA3-Enterprise AP** (`--wpa3-ent`, local EAP-TLS server with `--eap-server-cert/--eap-server-key/--eap-server-ca|--eap-server-no-verify/--eap-server-identity`, AKM 802.1X-SHA256, PMF required), AP 802.11r FT (`--ft`), AP WPS Registrar (`--wps-registrar`), AP 802.11u ANQP responder (`--anqp-domain`), AP CSA (`--csa`), `--acs`/`auto`, Multi-SSID (`--extra-ssid`), `--sta-rate-limit` & DRR airtime fairness, AP 11k/11v/TPC, AP WDS, custom DHCP options, HW-CAM (non-PMF WPA2 only), up to 16 clients, WMM, PS/TIM, rekey | **Live start + single-client WPA2/DHCP/ICMP verified; WPA3-Enterprise offline verified** | Base AP + single-client WPA2 live; OWE-transition, FT, WPS Registrar, ANQP, PMF, CSA, ACS, Multi-SSID offline; WPA3-Enterprise in-memory EAP-TLS→MSK→4-way→CCMP→PMF/SA Query→EAPOL-Logoff→rejoin verified by `test-ap-eap` (+ bad-CA/identity rejection, sanitized); `--hw-crypto` falls back to SW CCMP when PMF is enabled or after rekeying; live multi-client RF testing pending. |
| Internet-Sharing Hotspot (`ap-share-test`, `vmnet` IPv4+IPv6 NAT) | **Broker & host forwarding verified** | Broker NAT/DNS and sysctl restoration verified; end-to-end phone internet through radio pending. |
| Concurrent same-channel Repeater (`repeater`, dual-port MAC `0x610`/`0x700`, NAT + proxy-ARP + DHCP or L2 `--wds`) | **Offline verified** | Dual-port MAC register sequence verified against upstream `rtw88`; NAT/ARP/DHCP/WDS verified offline; live RF verification pending. |
| Ad-Hoc IBSS (`ibss`), IEEE 802.11s Mesh (`mesh`, MPM + self-initiated HWMP PREQ/PREP/PERR + 4-addr QoS data), & Wi-Fi Direct (`p2p-scan`, `p2p-go`) | **Live `ibss`/`p2p-scan` verified; `mesh`/`p2p-go` offline verified** | Mesh enforces non-DFS channels and handles peering, self-initiated PREQ discovery with pending-TX queue, local ARP/ICMP, and multi-hop relay. |
| Companion Python tools: `t2u-pcap-analyze.py` (+ `--devices-json`), `t2u-pcap-merge.py`, `t2u-remote-pcap.py` (Wireshark/Kismet TCP), `t2u-pcapng-dsb.py`, `t2u-gps-wardrive.py`, `t2u-dashboard.py` (`127.0.0.1` SSE UI), `t2u-conformance-audit.py` | **Offline verified** | Verified with unit suites (`make check`) and `/usr/sbin/tcpdump`; `t2u-pcap-analyze.py` also verified bit-for-bit on a 20,851-frame live 80 MHz capture. |
| Frame-level lab TX tooling: `deauth`/`teardown`, `nav-test`, `beacon-gen`, `auth-stress`, `btm-steer`, `eapol-logoff`, `inject`/`inject-test` `--set-ta/--set-ra/--set-bssid/--set-addr4/--set-seq/--set-frag/--set-duration` (+ `--set-seq-fixed`), `karma` probe responder, `lookalike-ap` + `ap-local --clone-pcap/--clone-hex/--clone-ssid/--clone-bssid/--clone-security/--clone-channel/--ap-bssid` | **Offline verified** | Pure frame-builder/parser selftests (`labSelftest`, `responderSelftest`, `karmaSelftest`), CLI arg tests and fake-USB-free validation; live over-the-air TX/RX and peer behaviour pending. Default channels stay non-DFS unless `--force-dfs-tx` is set. |
| Section 8 lab override switches: `--force-dfs-tx` (TX on DFS `52–144`, ch % 4 == 0, conservative DFS power caps), `--tx-power-override DBM` (0..63 dBm fixed TXAGC index, conflicts with `--tx-power-cap`), `--inject-any-addr` (skips inject-test SSID/BSSID scan filters and own-MAC/address restrictions) | **Offline verified** | `labOverrideSelftest` + CLI tests prove defaults stay non-DFS/EFUSE-capped/address-filtered and each opt-in changes only the intended gates; live hardware behaviour pending. |
| Python lab tools: `t2u-eapol-tool.py` (EAPOL M1–M4/PMKID extraction → hashcat 22000/JSON + `--pcap-out` filtered PCAP export + offline verify), `t2u-wps-toolkit.py`, `t2u-krack-test.py`, `t2u-sae-audit.py`, `t2u-pmf-probe.py`, `t2u-frag-audit.py`, `t2u-fuzzer.py` (optional `--monitor-cmd`/`--monitor-script` response feedback), `t2u-netsim.py`, `t2u-lure.py` (lookalike orchestrator: captive portal/netsim, deauth lure, `--relay` NAT relay; dry-run), `t2u-passpoint.py` (credential store/match/connect-args), `t2u-lab.py` (unified console + REPL + `--log` JSONL session logging) | **Offline verified** | Unit suites in `make check`; active/inject/monitor modes tested with fake injectors/scripts; live RF tests pending. `t2u-lure.py --relay` orchestrates the existing NAT repeater; a clone-BSSID transparent relay is not possible with the single-radio AP+STA engine. |
| Native macOS menu bar app (`T2U Wi-Fi.app`), USB hotplug LaunchAgent, Keychain, `0600` SavedProfiles, sleep/wake auto-resume, captive portal detection, live dashboard & PHY controls | **Base app verified live; Wave-3 UI/lifecycle offline verified** | Zero-warning Swift 6.3 build + `test-swift-parse.py`; live macOS sleep/wake cycle test pending. |

### Honest Hardware & macOS Limits
- **Not in Apple's native Wi-Fi menu:** macOS `NetworkingDriverKit` is Ethernet-only, and Apple provides no public Wi-Fi driver API. Use `T2U Wi-Fi.app` in the menu bar or the `t2u` CLI.
- **1T1R 802.11ac silicon ceiling:** single spatial stream only (up to 433 Mbps VHT80 PHY on 5 GHz; USB 2.0 High-Speed). Supports TX LDPC (gated on AP RX-LDPC) and 1SS RX STBC, but **not** RX LDPC (`rx_ldpc=false`), TX STBC, 2×2+ streams, 160 MHz, Wi-Fi 6/6E/7 (HE/EHT), FTM/802.11mc RTT, CSI, or wideband SDR spectrum analysis.
- **Remaining PHY items are unsupported on RTL8821A:** 5/10 MHz narrow channels, VHT beamformee/NDP feedback, and Realtek manufacturing/RF test modes are not exposed by the 88xxA PHY or mainline rtw88 ops/firmware. See [PHY-REMAINING-REPORT.md](PHY-REMAINING-REPORT.md) for rtw88 file:line evidence; no fake capability bits or register guesses were added.
- **No DFS master radar detection or WoWLAN:** DFS channels (`52–64`, `100–144`) have no radar pulse detector (CAC). By default AP/IBSS/Mesh/Repeater/inject/STA TX stays on non-DFS channels (`1–13`, `36–48`, `149–165`) within calibrated EFUSE/regional TX power caps. Opt-in `--dfs-client` listens for an AP beacon before transmitting and honors CSA. The explicit lab switch `--force-dfs-tx` allows DFS TX without CAC/radar detection; `--tx-power-override DBM` bypasses EFUSE/regional/`--tx-power-cap` caps; `--inject-any-addr` relaxes injection address filters. These overrides are off by default. Userspace USB drivers cannot participate in macOS Wake-on-WLAN.
- **AP security scope:** AP supports WPA2-PSK, WPA3-SAE, WPA2/WPA3 transition, OWE/OWE-transition, PMF, FT, WPS Registrar, 802.11u ANQP and WPA3-Enterprise with a local EAP-TLS server (`--wpa3-ent`; AKM 802.1X-SHA256, PMF required, client-cert verification via `--eap-server-ca` or opt-out via `--eap-server-no-verify`). No RADIUS backend and no PEAP/TTLS/MSCHAPv2 server methods; `--eap-server-no-verify` still requires a client certificate because the bundled EAP-TLS server enforces it. WPA3-Enterprise requires explicit cert/key flags and cannot combine with WPS/FT/clone-security/PSK modes.
- **Lab tooling notice:** frame-level tooling (`deauth`, `karma`, `lookalike-ap`, fuzzers, handshake/WPS/SAE/PMF tools) and the Section 8 overrides are intended for networks and hardware you own or are explicitly authorized to test. Default operation remains non-DFS within calibrated/regional caps and address filters.

---

## Quick Start

### 1. Prerequisites (macOS Apple Silicon)

Install Xcode Command Line Tools (or Xcode) and Homebrew dependencies:

```sh
brew install libusb openssl@3
```

### 2. Fetch pinned upstream dependencies & build

This repository does **not** redistribute Realtek's binary firmware or `wpa_supplicant` source. Fetch them directly from upstream with SHA-256 verification:

```sh
./scripts/fetch-deps.sh
make -j8 all app
```

Run the full verification suite (normal + ASan/UBSan + Python tests + Clang static analysis):

```sh
make check
```

### 3. Run or install the Menu Bar App (`T2U Wi-Fi.app`)

**Try without installing:**
```sh
open "build/T2U Wi-Fi.app"
```

**Full plug-and-play install** (copies to `/Applications/T2U Wi-Fi.app`, installs root-owned helpers in `/Library/Application Support/T2UWiFi`, adds a narrow `visudo`-validated `/etc/sudoers.d/t2u-wifi` rule for passwordless `utun`/`vmnet`, and registers a LaunchAgent that starts at login **and** auto-launches on USB `2357:0120` plug-in):
```sh
sudo ./scripts/install-macos.sh
```

**Complete uninstall:**
```sh
sudo ./scripts/uninstall-macos.sh
```

### 4. Optional: Wireshark Live Capture (`extcap`)

Expose the adapter directly inside Wireshark as interface `t2u0` (DLT 127 `IEEE802_11_RADIO`, no sudo needed):

```sh
mkdir -p ~/.config/wireshark/extcap
ln -sf "$(pwd)/scripts/t2u-extcap.py" ~/.config/wireshark/extcap/t2u-extcap.py
```

---

## CLI Quick Reference

```sh
FW=references/rtw88/firmware/rtw8821a_fw.bin

# Scan (human-readable or NDJSON with randomized MAC)
./build/t2u scan $FW
./build/t2u --json --mac random scan $FW

# Station mode (prompts privately for password, or accepts --passphrase-fd N from a pipe)
./build/t2u connect $FW "YOUR-SSID"
./build/t2u connect $FW "YOUR-SSID" --wpa3 --mac random --default-route --dns auto
./build/t2u connect $FW "YOUR-SSID" --hw-crypto --pmf off --mac random --default-route --dns auto
./build/t2u connect $FW "YOUR-SSID" --dfs-client --tx-ldpc --ps --ft --roam-rssi -72 --monitor-pcap sidecar.pcap --keylog keys.log
./build/t2u connect $FW "OPEN-OWE" --owe
./build/t2u connect $FW "GUEST-WIFI" --open
./build/t2u connect $FW "LEGACY-WPA1" --wpa1
./build/t2u connect $FW "LEGACY-WEP" --wep
./build/t2u connect $FW "CORP-WIFI" --eap peap --identity user@example.com --ca-cert ca.pem
./build/t2u connect $FW "CORP-WIFI" --eap peap --identity user@example.com --eap-domain-match radius.example.com
./build/t2u connect $FW "FAST-WIFI" --eap fast --identity user@example.com --pac-file ~/.t2u-fast.pac --ca-cert ca.pem
./build/t2u connect $FW "WPS-NET" --wps-pbc
./build/t2u anqp-scan $FW 36 02:11:22:33:44:55 --passpoint-realm example.com
./build/t2u dpp-bootstrap 36

# Monitor mode & passive channel survey (no admin; 20/40/40+/40-/80 MHz, TSF unwrap, '-' streams PCAP)
./build/t2u monitor $FW 36 0 capture.pcap '' 80 --tsf
./build/t2u monitor $FW 6 30 capture.pcap '' 40+
./build/t2u monitor $FW 1,6,11 30 capture.pcap '' 20 --hop 250
./build/t2u --json survey $FW 1,6,11,36,44,149 200

# Simultaneous RX + TX monitor-inject & direct raw frame injection
./build/t2u monitor-inject $FW 1,6,11 rx.pcap --tx tx.pcap --hop 250 --rate 4
./build/t2u inject $FW 36 frame.bin 4 1 0 20 --ack

# Hotspot / Access Point (HT20/HT40/5 GHz VHT80, PMF, FT, WPS Registrar, ANQP, CSA, ACS, OWE, Multi-SSID)
./build/t2u ap-local $FW T2U-Hotspot auto 0 --ap-width 80 --wpa2-wpa3 --pmf optional --ft --anqp-domain hotspot.local
./build/t2u ap-local $FW Corp-WiFi 36 0 --wpa3-ent --eap-server-cert server.pem --eap-server-key server.key --eap-server-ca ca.pem
python3 scripts/t2u-passpoint.py cred-add creds.json --id corp --realm corp.example --method tls --identity alice@corp.example --ca-cert ca.pem --client-cert alice.pem --private-key alice.key
./build/t2u anqp-scan $FW 36 AA:BB:CC:DD:EE:FF --passpoint-cred creds.json --json
./build/t2u connect $FW "Corp-WiFi" --passpoint-realm corp.example --passpoint-cred creds.json --passphrase-fd 3
python3 scripts/t2u-lure.py --dry-run --firmware $FW --pcap target.pcap --lure --lure-bssid AA:BB:CC:DD:EE:FF --lure-channel 6 --captive-portal --portal-host 127.0.0.1 --portal-port 8080
./build/t2u ap-local $FW T2U-Main 36 0 --extra-ssid T2U-Guest --sta-rate-limit 5000 --csa 60:44
./build/t2u ap-local $FW T2U-Open 36 0 --open --owe-transition T2U-Hidden-OWE
./build/t2u ap-local $FW T2U-WPS 36 0 --wps-registrar

# Repeater, Ad-Hoc IBSS, IEEE 802.11s Mesh & Wi-Fi Direct
./build/t2u repeater $FW UpstreamSSID LocalHotspot 36
./build/t2u ibss $FW T2U-AdHoc 6
./build/t2u mesh $FW T2U-Mesh 36 0 --mesh-ip 192.168.80.1
./build/t2u p2p-scan $FW 6
./build/t2u p2p-go $FW MacGO 6

# Frame-level lab tooling (own-network / authorized lab use; defaults stay non-DFS)
./build/t2u deauth $FW 6 AA:BB:CC:DD:EE:FF 02:11:22:33:44:55 7 5 100 --disassoc
./build/t2u nav-test $FW 6 1000 5 50 --type rts
./build/t2u beacon-gen $FW LabNet 6 100 50 --privacy --rsn
./build/t2u auth-stress $FW 02:11:22:33:44:55 6 50 20 --rotate-mac
./build/t2u btm-steer $FW 6 02:11:22:33:44:55 AA:BB:CC:DD:EE:FF 5 100 --candidate 02:de:ad:be:ef:01,36
./build/t2u eapol-logoff $FW 6 AA:BB:CC:DD:EE:FF 02:11:22:33:44:55 1
./build/t2u karma $FW 6 30 --ssid LabNet --json
./build/t2u lookalike-ap $FW target-beacon.pcap 6
./build/t2u inject $FW 6 frame.bin 4 1 0 20 --set-ta 02:aa:bb:cc:dd:ee --set-seq 100
./build/t2u --force-dfs-tx --tx-power-override 20 inject $FW 52 frame.bin 4 1

# Lab analysis / simulation tools (stdlib Python 3)
python3 scripts/t2u-eapol-tool.py extract capture.pcap --out hs.22000
python3 scripts/t2u-eapol-tool.py verify capture.pcap --essid LabNet --passphrase-fd 3
python3 scripts/t2u-wps-toolkit.py parse capture.pcap
python3 scripts/t2u-sae-audit.py capture.pcap --json
python3 scripts/t2u-pmf-probe.py capture.pcap
python3 scripts/t2u-frag-audit.py analyze capture.pcap
python3 scripts/t2u-fuzzer.py --out corpus --dry-run
python3 scripts/t2u-netsim.py http --port 8080 --captive-portal
python3 scripts/t2u-lab.py help
python3 scripts/t2u-lab.py --dry-run deauth IFACE 6 BSSID TARGET

# Companion offline & live tools (stdlib Python 3)
python3 scripts/t2u-pcap-analyze.py capture.pcap
python3 scripts/t2u-pcapng-dsb.py capture.pcap keys.log out.pcapng
python3 scripts/t2u-pcap-merge.py -o merged.pcap ch6.pcap ch36.pcap
python3 scripts/t2u-remote-pcap.py --listen 127.0.0.1:9000 -- ./build/t2u monitor $FW 36 0 - '' 80
python3 scripts/t2u-conformance-audit.py capture.pcap --markdown audit.md
python3 scripts/t2u-dashboard.py --port 8765

# Clean hardware power-off
./build/t2u power-off
```

---

## Design Notes & Deep Dives

- [docs/connection-design.md](docs/connection-design.md) — USB transport, EFUSE calibration, IQ calibration, WPA2/WPA3/802.1X, BlockAck, `utun` tunnel, and AP architecture notes.
- [docs/monitor-design.md](docs/monitor-design.md) — Radiotap framing, RX descriptors, BPF filtering, wide-channel capture, and channel-sweep notes.

---

## Security & Regulatory Notice

- **Only use frame injection, monitor capture, and custom MAC features on networks and hardware you own or are explicitly authorized to test.**
- The USB driver stays unprivileged; passphrases are read from a private TTY prompt or a non-file pipe/socketpair (`--passphrase-fd`) and stored only in macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) when requested by the menu bar app.

---

## License & Attribution

- Original driver, menu bar app, helpers, and scripts: **BSD-3-Clause** (see [LICENSE](LICENSE)).
- Hardware register definitions, tables, and sequences derived from [`rtw88`](https://github.com/lwfinger/rtw88) under its BSD-3-Clause option (see [NOTICE](NOTICE)).
- WPA2/WPA3-SAE/802.1X cryptographic and authenticator modules from [`wpa_supplicant 2.12`](https://w1.fi/) under BSD-3-Clause (see [NOTICE](NOTICE)).
- Firmware (`rtw8821a_fw.bin`) is copyright Realtek Corporation and downloaded directly by the user from upstream `linux-firmware` via `scripts/fetch-deps.sh`; it is not redistributed in this repository.
