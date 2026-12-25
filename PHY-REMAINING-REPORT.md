# Remaining PHY items: 5/10 MHz, VHT beamformee, manufacturing/RF test modes

**Device:** RTL8811AU (RTL8821A C-cut), 1T1R, 802.11ac, USB 2.0
**Reference driver:** upstream rtw88 snapshot at `/tmp/rtw88-ref`
**This repo:** branch `wt-lab-phy` (base commit `1921059`); `references/rtw88/` holds only `rtw8821a_table.c` and `firmware/rtw8821a_fw.bin`.
**Date:** 2026-12-25

## Verdict summary

| Roadmap item | Verdict | Main evidence | Code change |
|---|---|---|---|
| (a) 5/10 MHz narrow channels | **Unsupported on RTL8821A** | rtw88's common channel parser rejects 5/10 MHz (`main.c:833-880`); the 88xxA PHY has no narrowband BB/RF programming (`rtw88xxa.c:1398-1509`) and groups 5/10 with 20 MHz | None. `--width 5\|10` rejected and covered by selftest + `tests/test-phy-limits.py` |
| (b) VHT beamformee / NDP feedback | **Unsupported on RTL8821A in rtw88** | 8821A ops `.config_bfee = NULL`, `.set_gid_table = NULL`, `.cfg_csi_rate = NULL` (`rtw8821a.c:880-882`); `bfer_su_max_num`/`bfer_mu_max_num` are 0 (`main.h:1436-1437`, absent in `rtw8821a.c:1146-1215`); `rtw_bf_phy_init()` is never called for 8821A (`rtw8821c.c:154`, `rtw8822b.c:147`, `rtw8822c.c:1912` only); repo VHT caps keep SU/MU beamformee bits clear | None. Capability bits and absence of `--beamformee` covered by `tests/test-phy-limits.py` |
| (c) Manufacturing / RF test modes | **Unsupported in mainline rtw88; vendor-firmware MP path uncertain** | No MP/test H2C or C2H command in rtw88 (`fw.h:51-65`, `fw.h:553-584`); only calibration-time tone registers (`reg.h:664`, `rtw8821a.c:269-271`); no MP API in `mac80211.c` | None. Documented only |

No new PHY capability was advertised or implemented. The three items are hardware/firmware limits for the RTL8821A under the available rtw88 evidence, not missing driver plumbing.

---

## (a) 5/10 MHz narrow channels

### Verdict

**Unsupported on RTL8821A.** Mainline rtw88 never programs a 5 or 10 MHz channel from cfg80211, and the 88xxA (8812A/8821A) channel code has no narrowband branch at all: RF, MAC and BB all fall back to 20 MHz. Newer Realtek PHYs (8821C, 8822B, 8822C) do contain narrowband BB register writes in rtw88, which shows the 88xxA PHY is missing that programming rather than the common layer just hiding it.

### Evidence: rtw88 reference (`/tmp/rtw88-ref`)

| Fact | Citation |
|---|---|
| 5/10 MHz enum values exist, but the width tables stop at 80 MHz (`RTW_CHANNEL_WIDTH_MAX = 3`, `RTW_MAX_CHANNEL_WIDTH = RTW_CHANNEL_WIDTH_80`) | `main.h:125`, `main.h:240-251`, `main.h:2141`, `main.h:2164-2168` |
| `rtw_get_channel_params()` handles only `NL80211_CHAN_WIDTH_20_NOHT`, `_20`, `_40`, `_80`; every other width (including 5/10) sets `center_chan = 0` in `default:` | `main.c:833-880` (default at `main.c:872-874`) |
| `rtw_set_channel()` warns `"Invalid channel"` and returns when `center_chan == 0`, so no register is written for 5/10 MHz | `main.c:882-892` |
| Channel tables and wiphy setup contain no 5/10 MHz channels or narrowband advertisement | `main.c:46-90`, `main.c:141-166`, `main.c:2406-2436` |
| No `rtw_channel_width_to_bw` helper exists in this rtw88 snapshot | grep over `/tmp/rtw88-ref` |
| 8821A uses `rtw88xxa_set_channel` | `rtw8821a.c:866` |
| `rtw88xxa_set_reg_bw()` sets RFMOD only for 80 MHz (`BIT_RFMOD_80M`) and 40 MHz (`BIT_RFMOD_40M`); 5/10 would leave 20 MHz | `rtw88xxa.c:1398-1409` |
| `rtw88xxa_post_set_bw_mode()` switch has only 20/40/80; `default:` shares the 20 MHz case, writing `REG_ADCCLK (0x8ac) 0x003003c3 = 0x00300200`, `REG_ADC160 (0x8c4) BIT(30) = 0`, L1PKTH 7/8 | `rtw88xxa.c:1411-1484`; default/20 MHz at `rtw88xxa.c:1433-1444` |
| `rtw88xxa_set_channel_rf()`: `RTW_CHANNEL_WIDTH_5`, `RTW_CHANNEL_WIDTH_10`, `RTW_CHANNEL_WIDTH_20` and `default` all write `RF18_BW_MASK = 3` (20 MHz) | `rtw88xxa.c:1489-1509` (cases at `1494-1500`) |
| 88xxA hardware capability sets `hw_cap.bw` to 20/40/80 only | `rtw88xxa.c:171-178` |
| `rtw_set_channel_mac()` also handles only 20/40/80 | `mac.c:12-60` |
| Contrast: 8821C has explicit 5/10 MHz BB code (5 MHz `0x200240`, 10 MHz `0x300380` on `REG_ADCCLK`; `ADC160` bit30 = 0; `ADC40` bit31 = 1) | `rtw8821c.c:536-553` |
| Contrast: 8822B has 5/10 MHz BB code (`REG_ADCCLK` `BIT(6)`/`BIT(7)` + 20 MHz code, `ADC40` bit31 = 1) | `rtw8822b.c:699-717` |
| Contrast: 8822C has 5/10 MHz BB code (`REG_DFIRBW`, `REG_TXBWCTL`, `REG_TXCLK`, `REG_SBD`, `REG_PT_CHSMO`) | `rtw8822c.c:2406-2425` |
| Even the newer chips' 5/10 paths are unreachable from cfg80211 because `rtw_get_channel_params()` rejects 5/10 first | `main.c:833-880` |

### Evidence: this repo

| Fact | Citation |
|---|---|
| `parseWidthSpec()` accepts exactly `20`, `40`, `40+`, `40-`, `80`; rejects 5, 10, 160 | `src/t2u_mon_tx.h:203-211` |
| `capturePlanEx()` implements only 20/40/80; all other widths fail | `src/t2u.c:636-664` |
| Selftest sweeps widths 0..160 and requires only 20/40/80 to plan | `src/t2u.c:1009-1016` |
| `setRadioChannelDir()` (pinned `rtw88xxa_post_set_bw_mode`): 20 MHz returns after `setChannel()` (`0x8ac = 0x00300200` at `src/t2u.c:9020`); 40/80 write `0x668` RFMOD `0x80`/`0x100`, `0x8ac` `0x00300201`/`0x00300202`, `0x8c4` bit30 only for 80 MHz, plus `0x838`, `0x848`, `0xa00` and RF18 `0xc00`/`0x400`/0 — no 5/10 codes | `src/t2u.c:11126-11149`, `src/t2u.c:9020` |
| Usage text lists only `20\|40\|40+\|40-\|80`; extcap `VALID_WIDTHS = ("20","40","40+","40-","80")` | `src/t2u.c:12517`, `src/t2u.c:12519`; `scripts/t2u-extcap.py:21` |
| Firmware is a fixed Realtek 8051 blob (`rtw8821a_fw.bin`, 31,898 bytes); mainline H2C list has no narrowband width command | `references/rtw88/firmware/rtw8821a_fw.bin`; `/tmp/rtw88-ref/rtw8821a.c:1148-1149`; `/tmp/rtw88-ref/fw.h:553-584` |

### Implemented

Nothing in the TX/RX path. `--width 5` and `--width 10` (and `160`) remain rejected by `parseWidthSpec()` and the CLI. The selftest now asserts rejection explicitly (`src/t2u_mon_tx.h`, selftest `parseWidthSpec("5", ...)` and `parseWidthSpec("10", ...)`), and `tests/test-phy-limits.py` checks both the parser source and the CLI exit code (`2`) for `monitor`, `monitor-inject`, `inject`, `survey`, `ap-local --ap-width`, and `monitor-channels`.

### What would settle the uncertainty

1. Obtain the Realtek 8821au vendor driver's channel-width path (or a USB/register trace of its 5/10 MHz setup) and compare its 88xxA BB/RF/MAC registers with `rtw88xxa.c`.
2. On hardware, inject/receive a known 5 MHz and 10 MHz HT frame from a narrowband-capable AP (for example an ath9k/ath10k build with 5/10 MHz enabled) and measure with a second radio or spectrum analyser: occupied bandwidth, center frequency, EVM/PER, RSSI, and regulatory mask.
3. Only if that trace and measurement exist should a narrowband sequence be added to `capturePlanEx()` and `setRadioChannelDir()`. Guessing register values would not be safe or honest.

---

## (b) VHT beamformee / NDP feedback

### Verdict

**Unsupported on RTL8821A in rtw88.** The chip can be told it is a beamformee only through chip-specific ops that configure beamformee entries, GID tables, CSI report parameters and CSI rate. For 8821A all three ops are `NULL`, the beamformee slot limits are 0, and the BF PHY initialization routine is never called. The driver therefore does not advertise SU/MU beamformee bits and must not add a `--beamformee` switch.

### Evidence: rtw88 reference (`/tmp/rtw88-ref`)

| Fact | Citation |
|---|---|
| 8821A chip ops: `.config_bfee = NULL`, `.set_gid_table = NULL`, `.cfg_csi_rate = NULL` | `rtw8821a.c:880-882` |
| `rtw_chip_config_bfee()` only calls the op when non-NULL, so it is a no-op on 8821A | `bf.h:102-107` |
| `rtw8821a_hw_spec` sets neither `bfer_su_max_num` nor `bfer_mu_max_num`; struct fields default to 0 | `rtw8821a.c:1146-1215`; `main.h:1436-1437` |
| `rtw_bf_assoc()` returns early when `bfer_mu_cnt >= chip->bfer_mu_max_num` (MU) or `bfer_su_cnt >= chip->bfer_su_max_num` (SU); with limits 0 no beamformee entry is ever created or configured | `bf.c:36-113` (MU check `70-73`, SU check `88-91`) |
| `rtw_bf_phy_init()` writes `REG_MU_TX_CTL`, `REG_WMAC_MU_BF_OPTION`, `REG_WMAC_MU_BF_CTL`, `REG_TXBF_CTRL`, `REG_NDPA_OPT_CTRL`, `REG_BBPSF_CTRL`; it is called only by 8821C/8822B/8822C, never by 8821A | `bf.c:357-392`; `rtw8821c.c:154`; `rtw8822b.c:147`; `rtw8822c.c:1912` |
| SU/MU enable/remove helpers write BFER address/PAID/CSI report params and GID/CSI rate tables; the 8821C implementation wires these (`rtw8821c_bf_config_bfee_su/mu`), 8821A has no equivalent | `bf.c:197-326`; `rtw8821c.c:1155-1182`; `rtw8821c.c:1680-1682` |
| `rtw_init_vht_cap()` unconditionally sets `MU_BEAMFORMEE_CAPABLE \| SU_BEAMFORMEE_CAPABLE` and `bfee_sts_cap << BEAMFORMEE_STS_SHIFT` with `bfee_sts_cap = 3`; this wiphy-level advertisement is broader than what 8821A can configure, so it is not evidence of 8821A support | `main.c:1700-1742` (`1721-1724`); `main.c:2021` |
| `rtw_init_vht_cap()` is called for 8821A because `.vht_supported = true` | `rtw8821a.c:1167-1168`; `main.c:1805-1809` |
| `support_bf` defaults true and gates `rtw_bf_assoc()` on association; `rtw_bf_disassoc()` runs on disconnect, but both are no-ops on 8821A because of the zero limits and NULL ops | `main.c:26`, `main.c:39-43`; `mac80211.c:423-424`, `mac80211.c:431` |
| No beamforming/NDP H2C command in the mainline command set | `fw.h:553-584` |

### Evidence: this repo

| Fact | Citation |
|---|---|
| Association-request HT Capability Information is `0x012c` (`ht[2]=0x2c`, `ht[3]=0x01`): LDPC bit 0 clear, TX STBC bit 7 clear, RX STBC bits 8-9 = 1 (1SS RX STBC only) | `src/t2u.c:2108` |
| Association-request VHT Capabilities are `0x01800100` (`0x01800120` at 80 MHz with SGI80 bit 5): RXSTBC_1 (bit 8) and MAX_A_MPDU exponent 3 (bits 23-25); RXLDPC (bit 4) clear, TXSTBC (bit 7) clear, SU beamformer/beamformee (bits 10/11) clear, MU beamformer/beamformee (bits 12/14) clear, channel-width bits 2-3 = 0 (no 160 MHz) | `src/t2u.c:2116-2118`; selftest expects `0x01800100`/`0x01800120` at `src/t2u.c:4276` and `src/t2u.c:8408` |
| Reassociation request repeats the same HT/VHT capability literals | `src/t2u.c:10462-10475` |
| AP beacon HT capability is `0x002c` (HT20) or `0x006e` (HT40): no LDPC bit 0, no TX STBC bit 7 | `src/t2u_ap.h:536-539` |
| AP beacon VHT capability is `0x01800020` (SGI80 + MAX_AMPDU exponent 3): no RXLDPC, no TXSTBC, no SU/MU beamformee, no 160 MHz | `src/t2u_ap.h:552-555` |
| No `--beamformee` flag or beamformee capability handling exists in `src/` | grep over `src/` |

### Implemented

Nothing. No `--beamformee` flag and no VHT capability change. `tests/test-phy-limits.py` decodes the HT/VHT capability literals in `src/t2u.c` and `src/t2u_ap.h` and asserts the unsupported bits stay clear (RXLDPC, TX STBC, SU/MU beamformee, 160 MHz).

### What would settle the uncertainty

1. Capture the air with a second monitor radio while the 8821A associates to an explicit-beamforming 802.11ac AP on 5 GHz. Check whether the adapter transmits NDPA/NDP and compressed beamforming feedback, or whether the AP's sounding times out.
2. Compare the vendor 8821au driver's beamformee path for 8821A (register writes to `REG_MU_TX_CTL`, `REG_WMAC_MU_BF_OPTION`, `REG_WMAC_MU_BF_CTL`, `REG_ASSOCIATED_BFMER0_INFO`, `REG_TX_CSI_RPT_PARAM_BW20`, `REG_TXBF_CTRL`, `REG_NDPA_OPT_CTRL`, `REG_BBPSF_CTRL`) against the rtw88 8821C/8822B helpers. If the vendor driver has working 8821A ops with the same register map, implementing `config_bfee`/`set_gid_table`/`cfg_csi_rate` plus `rtw_bf_phy_init()` for 8821A could be reconsidered; until then, unsupported.

---

## (c) Manufacturing / RF test modes

### Verdict

**Unsupported in mainline rtw88; vendor-firmware MP path uncertain.** Mainline rtw88 has no manufacturing-test H2C/C2H command set and no test-mode API. The only tone/continuous-TX registers present are used inside calibration, not exposed. Realtek's production MP commands are not documented in the available sources, and the adapter runs a fixed Realtek firmware blob. Implementing continuous TX, CW tone, continuous RX or PER from guesswork would be unsafe and unverifiable.

### Evidence: rtw88 reference (`/tmp/rtw88-ref`)

| Fact | Citation |
|---|---|
| Complete mainline H2C command list: RSVD_PAGE 0x0, MEDIA_STATUS_RPT 0x01, SET_PWR_MODE 0x20, LPS_PG_INFO 0x2b, DEFAULT_PORT 0x2c, RA_INFO 0x40, RSSI_MONITOR 0x42, RA_INFO_HI 0x46, BCN_FILTER_OFFLOAD 0x56/0x57, WL_PHY_INFO 0x58, SCAN 0x59, ADAPTIVITY 0x5A, COEX_TDMA_TYPE 0x60, QUERY_BT_INFO 0x61, FORCE_BT_TX_POWER 0x62, IGNORE_WLAN_ACTION 0x63, WL_CH_INFO 0x66, QUERY_BT_MP_INFO 0x67, BT_WIFI_CONTROL 0x69, WIFI_CALIBRATION 0x6d, QUERY_BT_HID_INFO 0x73, KEEP_ALIVE 0x03, DISCONNECT_DECISION 0x04, WOWLAN 0x80, REMOTE_WAKE_CTRL 0x81, AOAC_GLOBAL_INFO 0x82, NLO_INFO 0x8C, RECOVER_BT_DEV 0xD1. None is continuous TX/CW/continuous RX/PER | `fw.h:553-584` |
| Complete C2H list has no MP/PER report; `C2H_BT_MP_INFO` and `H2C_CMD_QUERY_BT_MP_INFO` are Bluetooth MP, not Wi-Fi manufacturing test | `fw.h:51-65`, `fw.h:572` |
| `H2C_CMD_RSSI_MONITOR` and `H2C_CMD_WIFI_CALIBRATION` are runtime RSSI reporting and calibration, not test modes | `fw.h:559`, `fw.h:574` |
| No `hal_mpt`, `mpt`, `testmode`, `test_mode`, `manufactur`, `rf_loopback` or equivalent symbols in rtw88 | grep over `/tmp/rtw88-ref` |
| `REG_SINGLE_TONE_CONT_TX` (0x0914) is defined but only read by `rtw8812a_do_lck()` to preserve TX pause during LCK; no write API or test command | `reg.h:664`; `rtw8812a.c:81-116` |
| 8821A IQK writes tone-index fields in `REG_OFDM0_XA_TX_IQ_IMBALANCE` (0xc80) and `REG_OFDM0_A_TX_AFE` (0xc84) only during calibration | `rtw8821a.c:269-271`, `rtw8821a.c:469-472`, `rtw8821a.c:570-573` |
| 8822C tone registers (`REG_TX_TONE_IDX`, `REG_SINGLE_TONE_SW`) are also calibration-only | `rtw8822c.h:270`, `rtw8822c.h:284`; `rtw8822c.c:1359`, `rtw8822c.c:1497`, `rtw8822c.c:1560` |
| `REG_WMAC_LBK_BF_HD` (0x045d) is a FIFO boundary, not an RF loopback test mode | `rtw88xxa.c:466` |

### Evidence: this repo

| Fact | Citation |
|---|---|
| No MP/test H2C command, CW tone, continuous TX/RX or PER command in `src/t2u.c`; existing knobs are protocol/PHY tuning (`--tx-ldpc`, `--tx-power-cap`, etc.) and `calibrate` IQK | `src/t2u.c:8785-8960`, usage `src/t2u.c:12519-12560` |
| Firmware is `references/rtw88/firmware/rtw8821a_fw.bin` (31,898 bytes, 8051 CPU per rtw88 chip spec); no readable MP command table in its strings (absence of strings is not proof, but no documented interface exists) | `references/rtw88/firmware/rtw8821a_fw.bin`; `/tmp/rtw88-ref/rtw8821a.c:1148-1149` |
| TX is restricted to managed non-DFS channels and calibrated EFUSE power by `managedChannel()` and `staTxPower()`/`txPower()` | `src/t2u.c:612-625`, `src/t2u.c:1682`, `src/t2u_mon_tx.h:247-249` |

### Implemented

Nothing. Documented only. Adding a manufacturing mode needs a verified command set and bench safety controls (channel, power, duration, antenna, thermal), none of which are available from mainline rtw88.

### What would settle the uncertainty

1. Obtain the Realtek 8821au vendor MP driver or capture USB traffic from its MP test tool running continuous TX, CW tone, continuous RX and PER/RSSI on this exact adapter with the mainline `rtw8821a_fw.bin`.
2. Decode the vendor H2C commands and register writes, then verify them on a bench with an attenuator/spectrum analyser on legal channels and calibrated power.
3. If the mainline firmware accepts those commands, an opt-in `--rf-test` command with strict channel/power/duration guards could be added later. Until then the verdict is unsupported/uncertain.

---

## Files changed in this worktree

- `src/t2u_mon_tx.h`: selftest asserts `parseWidthSpec("5", ...)` and `parseWidthSpec("10", ...)` return false (no narrowband width support).
- `tests/test-phy-limits.py`: new stdlib test for the evidence-backed PHY limits (5/10/160 MHz rejection, capture-plan and radio-programming widths, HT/VHT capability bits for STA and AP, no beamformee flag, report citations present).
- `Makefile`: runs `python3 tests/test-phy-limits.py` from `check`.
- `PHY-REMAINING-REPORT.md`: this report.

No driver behaviour changed: no `--width 5|10`, no `--beamformee`, no RF test mode.
