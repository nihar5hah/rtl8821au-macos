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

- **Unprivileged USB driver (`build/t2u`):** handles USB transport, EFUSE calibration, firmware loading, MAC/BB/RF tables, IQ calibration, adaptive PHY dynamic management (DIG, CCK PD, thermal TX power tracking), 802.11 framing, WPA2/WPA3/802.1X, hardware AES Security CAM, monitor/injection, hotspot, IBSS, and Wi-Fi Direct.
- **Minimal root helpers (`t2u-tunnel`, `t2u-share-test`):** only invoked for macOS `utun` networking and `vmnet` NAT sharing; optional one-time install places them in `root:wheel 0755 /Library/Application Support/T2UWiFi` with a narrow `sudoers.d` rule so normal use requires no password prompts.

---

## Capabilities & Verification Status

| Capability | Status | Notes |
|---|---|---|
| USB transport, EFUSE calibration, firmware 42.4 load, LED, unclean-exit recovery | **Live HW verified** | Tested on RTL8811AU C-cut (`2357:0120`), macOS 26.5 & 27.0 (`arm64`). |
| 2.4 GHz & 5 GHz passive scan, `--json` NDJSON telemetry, `--mac random\|<MAC>` | **Live HW verified** | Tested across all 2.4 GHz and 5 GHz channels. |
| Monitor mode (2.4 GHz `20/40+/40-`, 5 GHz `20/40/80` incl. DFS) + `--hop` | **Live HW verified** | Standard DLT 127 Radiotap PCAP; verified with independent parser. |
| Wireshark live capture (`scripts/t2u-extcap.py`, interface `t2u0`) | **Live HW verified** | Verified FIFO streaming at 5 GHz 80 MHz; Wireshark GUI click-through pending install. |
| Simultaneous RX+TX (`monitor-inject`) & raw 802.11 injection (`inject`) | **Live HW verified** | Legacy, HT, and 5 GHz VHT rates; firmware TX ACK verified against real APs. |
| Station mode: WPA2-PSK/CCMP, DHCP, DNS, TCP/HTTP, macOS `utun` internet | **Live HW verified** | Measured up to 54 Mbit/s local LAN / matched host internet speed; HT/VHT80 rate control. |
| Station mode: Open (`--open`), WPA3-SAE (`--wpa3`), PMF (`--pmf`), 802.1X (`--eap peap\|ttls\|tls`), HW AES CAM (`--hw-crypto`), IPv6 SLAAC/RA | **Offline verified** | Covered by regular + ASan/UBSan suite (`make check`); live peer testing pending. |
| Adaptive PHY DM (DIG `0x0c50`, CCK PD `0x0a0a`, Thermal TX power tracking `RF 0x42`) | **Live init + offline verified** | Runs in STA, AP, and monitor loops; unit-tested across FA/thermal bounds. |
| Hotspot / AP (`ap-local`): 5 GHz VHT80 (433 Mbps PHY), HT40, HT20, Open, WPA2, WPA3-SAE, WPA2/WPA3, HW-CAM, up to 16 clients, WMM, PS/TIM, GTK/PTK rekey | **Live start + single-client WPA2/DHCP/ICMP verified** | Live 5 GHz VHT80 Open and WPA2/WPA3+HW-CAM AP init/calibration/beacons verified; multi-client/WPA3 live peer join pending. |
| Internet-Sharing Hotspot (`ap-share-test`, `vmnet` IPv4+IPv6 NAT) | **Broker & host forwarding verified** | Broker NAT/DNS and sysctl restoration verified; end-to-end phone internet through radio pending. |
| Ad-Hoc IBSS (`ibss`) & Wi-Fi Direct (`p2p-scan`, `p2p-go`) | **Live `ibss`/`p2p-scan` verified** | `p2p-go` peer association verified offline. |
| Native macOS menu bar app (`T2U Wi-Fi.app`), USB hotplug LaunchAgent, Keychain, Auto-Connect | **Built, installed & running live** | Zero-warning Swift 6.3 build; passwordless helpers + `com.apple.iokit.matching` verified live. |

### Honest Hardware & macOS Limits
- **Not in Apple's native Wi-Fi menu:** macOS `NetworkingDriverKit` is Ethernet-only, and Apple provides no public Wi-Fi driver API. Use `T2U Wi-Fi.app` in the menu bar or the `t2u` CLI.
- **1T1R 802.11ac silicon ceiling:** single spatial stream only (up to 433 Mbps VHT80 PHY on 5 GHz; USB 2.0 High-Speed). Cannot demodulate 2x2+ multi-stream or 802.11ax (Wi-Fi 6 / HE) frames.
- **DFS channels (52–64, 100–144) are receive-only:** radar detection (CAC) is not implemented. Transmit channels are 2.4 GHz `1–13` and 5 GHz `36–48`, `149–165`, bounded by calibrated per-channel EFUSE + regional TX power limits.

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
./build/t2u connect $FW "YOUR-SSID" --wpa3 --hw-crypto --mac random --default-route --dns auto
./build/t2u connect $FW "GUEST-WIFI" --open
./build/t2u connect $FW "CORP-WIFI" --eap peap --identity user@example.com --ca-cert ca.pem

# Monitor mode (no admin; 20/40/40+/40-/80 MHz, live hopping, '-' streams PCAP to a pipe)
./build/t2u monitor $FW 36 0 capture.pcap
./build/t2u monitor $FW 6 30 capture.pcap '' 40+
./build/t2u monitor $FW 1,6,11 30 capture.pcap '' 20 --hop 250

# Simultaneous RX + TX monitor-inject & direct raw frame injection
./build/t2u monitor-inject $FW 1,6,11 rx.pcap --tx tx.pcap --hop 250 --rate 4
./build/t2u inject $FW 36 frame.bin 4 1 0 20 --ack

# Hotspot / Access Point (up to 16 clients, HT20/HT40/5 GHz VHT80 433 Mbps, WMM, PS/TIM, HW-CAM)
./build/t2u ap-local $FW T2U-Hotspot 36 0 --ap-width 80 --wpa2-wpa3 --hw-crypto
./build/t2u ap-local $FW T2U-Open 36 0 --ap-width 80 --open

# Ad-Hoc IBSS & Wi-Fi Direct
./build/t2u ibss $FW T2U-AdHoc 6
./build/t2u p2p-scan $FW 6
./build/t2u p2p-go $FW MacGO 6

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
