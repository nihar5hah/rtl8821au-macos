#if !defined(T2U_PHY_TUNE_INTEGRATION) && !defined(T2U_PHY_TUNE_CORE_H)
#define T2U_PHY_TUNE_CORE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "common/ieee802_11_defs.h"

// Radio/PHY tuning, 802.11h TPC power constraint & report, TX LDPC check,
// 20/40 BSS coexistence (OBSS), and per-frame TX/RX descriptor statistics.
//
// TX LDPC hardware/driver verification (RTL8821A):
// Note: references/rtw88/ in this checkout holds only rtw8821a_table.c and
// firmware/rtw8821a_fw.bin. Verified against upstream Linux rtw88 and vendor
// Realtek 8821au (morrownr/8821au-20210708):
// - rtw88/rtw8821a.c:1194: .rx_ldpc = false (RX LDPC unsupported; NEVER set
//   HT cap bit 0 or VHT cap bit 4 in Association Request).
// - rtw88/main.c:1242-1252: rtw_update_sta_info() sets ldpc_en = VHT_LDPC_EN
//   on AP VHT_CAP_RXLDPC (0x10) or HT_LDPC_EN on AP HT_CAP_LDPC_CODING (0x01).
// - rtw88/fw.c:751 & fw.h:669-670: SET_RA_INFO_LDPC(h2c_pkt, !!si->ldpc_en)
//   sets BIT(26) (command[3] |= 0x04).
// - rtw88/tx.c:78,404,415 & tx.h:55: RTW_TX_DESC_W5_DATA_LDPC = BIT(7)
//   (buffer[20] |= 0x80).
// - Vendor hal/rtl8812a/rtl8812a_hal_init.c:5002-5020: HAL_DEF_TX_LDPC returns
//   _TRUE for IS_HARDWARE_TYPE_8821, while HAL_DEF_RX_LDPC returns _FALSE.
// Therefore TX LDPC is supported as an opt-in (--tx-ldpc), gated on AP RX-LDPC.

enum {
  PHY_RTS_THRESHOLD_MAX = 2347,
  PHY_RETRY_DEFAULT_REG = 0x3030,
  PHY_OBSS_MAX_CHANNELS = 32,
  WLAN_EID_PWR_CONSTRAINT_ID = 32,
  WLAN_EID_TPC_REPORT_ID = 35,
  WLAN_EID_OBSS_COEX_ID = 72,
  WLAN_EID_OBSS_INTOL_ID = 73,
  WLAN_SM_ACTION_TPC_REQUEST = 2,
  WLAN_SM_ACTION_TPC_REPORT = 3,
  WLAN_PUB_ACTION_2040_COEX = 0,
  PHY_OBSS_FLAG_INFO_REQ = 0x01,
  PHY_OBSS_FLAG_40_INTOL = 0x02,
  PHY_OBSS_FLAG_20_WIDTH_REQ = 0x04,
};

struct PhyTuneConfig {
  bool hasTxPowerCap;
  uint8_t txPowerCapDbm;   // 0..30 dBm; cap-down only, never raises EFUSE/regional limits.
  bool hasTxPowerOverride; // Lab --tx-power-override: fixed dBm setpoint, bypasses caps.
  uint8_t txPowerOverrideDbm; // 0..63 dBm; converted to half-dBm TXAGC index (clamped 0..63).
  uint16_t rtsThreshold;   // 0..2347; 0 = always RTS, 2347 = default/off unless required.
  bool ctsToSelf;          // Use TX_DESC_W3_CTS2SELF (bit 11) instead of USE_RTS (bit 12).
  uint8_t shortRetryLimit; // 1..63 -> reg 0x42a [15:8] (default 0x30 = 48).
  uint8_t longRetryLimit;  // 1..63 -> reg 0x42a [7:0]  (default 0x30 = 48).
  bool shortPreamble;      // Allow 2.4 GHz CCK short preamble when AP cap bit 5 is set.
  bool txLdpc;             // Opt-in TX LDPC when AP advertises HT/VHT RX-LDPC.
  bool obssIntolerant;     // Advertise 40 MHz Intolerant & refuse HT40 on 2.4 GHz.
};

static struct PhyTuneConfig phyTuneCfg = {
  .rtsThreshold = PHY_RTS_THRESHOLD_MAX,
  .shortRetryLimit = 0x30,
  .longRetryLimit = 0x30,
};

static bool phyTuneParseUint(const char *s, unsigned lo, unsigned hi, unsigned *out) {
  if (!s || !*s || !out || s[0] < '0' || s[0] > '9') return false;
  char *end = NULL;
  unsigned long v = strtoul(s, &end, 10);
  if (*end || v < lo || v > hi) return false;
  *out = (unsigned)v;
  return true;
}

static bool phyTuneParseTxPowerCap(const char *arg, uint8_t *outDbm) {
  unsigned v = 0;
  if (!outDbm || !phyTuneParseUint(arg, 0, 30, &v)) return false;
  *outDbm = (uint8_t)v;
  return true;
}

static bool phyTuneParseTxPowerOverride(const char *arg, uint8_t *outDbm) {
  unsigned v = 0;
  if (!outDbm || !phyTuneParseUint(arg, 0, 63, &v)) return false;
  *outDbm = (uint8_t)v;
  return true;
}

static int phyTuneOverridePowerIndex(unsigned dbm) {
  unsigned index = dbm * 2u;
  return index > 63u ? 63 : (int)index;
}

static bool phyTuneParseRtsThreshold(const char *arg, uint16_t *outBytes) {
  unsigned v = 0;
  if (!outBytes || !phyTuneParseUint(arg, 0, PHY_RTS_THRESHOLD_MAX, &v)) return false;
  *outBytes = (uint16_t)v;
  return true;
}

static bool phyTuneParseRetryLimit(const char *arg, uint8_t *shortOut, uint8_t *longOut) {
  if (!arg || !shortOut || !longOut) return false;
  const char *colon = strchr(arg, ':');
  if (!colon || colon == arg || strchr(colon + 1, ':')) return false;
  char sbuf[16];
  size_t slen = (size_t)(colon - arg);
  if (slen == 0 || slen >= sizeof(sbuf)) return false;
  memcpy(sbuf, arg, slen);
  sbuf[slen] = '\0';
  unsigned s = 0, l = 0;
  if (!phyTuneParseUint(sbuf, 1, 63, &s) || !phyTuneParseUint(colon + 1, 1, 63, &l))
    return false;
  *shortOut = (uint8_t)s;
  *longOut = (uint8_t)l;
  return true;
}

static uint16_t phyTuneRetryReg(void) {
  uint8_t s = phyTuneCfg.shortRetryLimit ? phyTuneCfg.shortRetryLimit : 0x30u;
  uint8_t l = phyTuneCfg.longRetryLimit ? phyTuneCfg.longRetryLimit : 0x30u;
  if (s > 63u) s = 63u;
  if (l > 63u) l = 63u;
  return (uint16_t)(((uint16_t)s << 8) | l);
}

// TX LDPC gate: requires opt-in, HT active, and AP RX-LDPC capability.
static bool phyTuneTxLdpcActive(bool enabled, bool htEnabled, bool vht,
                                bool hasHt, uint16_t htCap, uint32_t vhtCap) {
  if (!enabled || !htEnabled) return false;
  if (vht) return (vhtCap & 0x10u) != 0; // IEEE80211_VHT_CAP_RXLDPC
  return hasHt && (htCap & 0x01u) != 0;  // IEEE80211_HT_CAP_LDPC_CODING
}

static void phyTuneApplyRaLdpc(bool active, uint8_t command[8]) {
  if (active && command) command[3] |= 0x04u; // SET_RA_INFO_LDPC = BIT(26).
}

static void phyTuneApplyDescLdpc(bool active, uint8_t desc[40]) {
  if (!active || !desc) return;
  WPA_PUT_LE32(desc + 20, WPA_GET_LE32(desc + 20) | (1u << 7)); // RTW_TX_DESC_W5_DATA_LDPC.
}

// Protection decision and descriptor update (RTS vs CTS-to-self).
static bool phyTuneNeedsRts(uint16_t rtsThreshold, size_t mpduLen, bool unicast) {
  if (!unicast || rtsThreshold >= PHY_RTS_THRESHOLD_MAX) return false;
  return rtsThreshold == 0 || mpduLen > rtsThreshold;
}

static void phyTuneApplyProtection(uint8_t desc[40], bool needProt, bool ctsToSelf) {
  if (!needProt || !desc) return;
  uint32_t w3 = WPA_GET_LE32(desc + 12) & ~((1u << 11) | (1u << 12));
  w3 |= ctsToSelf ? (1u << 11) : (1u << 12); // CTS2SELF (bit 11) or USE_RTS (bit 12).
  WPA_PUT_LE32(desc + 12, w3);
  WPA_PUT_LE32(desc + 16, (WPA_GET_LE32(desc + 16) & ~(0x1fu << 24)) | (4u << 24)); // 6M OFDM protection rate.
  WPA_PUT_LE32(desc + 20, WPA_GET_LE32(desc + 20) & ~(1u << 12)); // Never DATA_RTS_SHORT for OFDM.
}

// 2.4 GHz CCK short preamble (rates 1..3 = 2M/5.5M/11M; never 1M rate 0 or OFDM/5 GHz).
static bool phyTuneUseShortPreamble(bool enabled, unsigned channel, uint16_t apCap) {
  return enabled && channel >= 1 && channel <= 13 && (apCap & 0x0020u) != 0;
}

static void phyTuneApplyCckShortPreamble(uint8_t desc[40], bool enabled,
                                         unsigned channel, uint16_t apCap) {
  if (!desc || !phyTuneUseShortPreamble(enabled, channel, apCap)) return;
  unsigned rate = WPA_GET_LE32(desc + 16) & 0x7fu;
  if (rate >= 1u && rate <= 3u)
    WPA_PUT_LE32(desc + 20, WPA_GET_LE32(desc + 20) | (1u << 4)); // DATA_SHORT.
}

// 802.11h Power Constraint IE (IE 32) and Country IE (IE 7) parsing.
static bool phyTuneParsePowerConstraint(const uint8_t *body, size_t len, uint8_t *outDb) {
  if (!body || !outDb || len != 1) return false;
  *outDb = body[0];
  return true;
}

// IEEE 802.11-2020 §9.4.2.9: Country IE has 3-byte country string + 3-byte triplets
// (plus optional 1-byte pad). Triplets with first byte >= 201 are operating extensions.
static bool phyTuneParseCountryMaxPower(const uint8_t *body, size_t len,
                                        unsigned channel, int8_t *outMaxDbm) {
  if (!body || !outMaxDbm || !channel || len < 6) return false;
  size_t rem = len - 3;
  if (rem % 3 == 2) return false; // Invalid trailing bytes (0 or 1 pad byte allowed).
  bool found = false;
  int8_t best = 0;
  for (size_t off = 3; off + 3 <= len; off += 3) {
    uint8_t first = body[off], count = body[off + 1];
    int8_t maxPwr = (int8_t)body[off + 2];
    if (first >= 201 || count == 0) continue;
    unsigned step = (first <= 14) ? 1u : 4u;
    if (channel < first) continue;
    unsigned delta = channel - first;
    if (delta % step != 0 || (delta / step) >= count) continue;
    if (!found || maxPwr < best) { best = maxPwr; found = true; }
  }
  if (!found) return false;
  *outMaxDbm = best;
  return true;
}

// Clamp TX power index (0.5 dB/step, 0..63) DOWNWARD ONLY. Never raises power.
static int phyTuneClampPowerIndex(int index, bool hasCountryMax, int8_t countryMaxDbm,
                                  bool hasConstraint, uint8_t constraintDb,
                                  bool hasUserCap, unsigned userCapDbm) {
  int result = index > 63 ? 63 : index;
  if (result <= 0) return result;
  if (hasCountryMax) {
    int effDbm = (int)countryMaxDbm - (hasConstraint ? (int)constraintDb : 0);
    int regIdx = effDbm <= 0 ? 0 : (effDbm > 31 ? 63 : effDbm * 2);
    if (regIdx < result) result = regIdx;
  } else if (hasConstraint && constraintDb > 0) {
    int cIdx = result - (int)constraintDb * 2;
    if (cIdx < 0) cIdx = 0;
    if (cIdx < result) result = cIdx;
  }
  if (hasUserCap) {
    unsigned capped = userCapDbm > 30u ? 30u : userCapDbm;
    int uIdx = (int)(capped * 2u);
    if (uIdx < result) result = uIdx;
  }
  return result;
}

static bool phyTuneFcsOk(const uint8_t *frame, size_t lenWithFcs) {
  if (!frame || lenWithFcs < 4) return false;
  return (uint32_t)crc32(0, frame, (uInt)(lenWithFcs - 4)) ==
         WPA_GET_LE32(frame + lenWithFcs - 4);
}

// TPC Report IE (IE 35): [35, 2, txPowerDbm, linkMargin].
static size_t phyTuneBuildTpcReportIe(uint8_t out[4], int8_t txPowerDbm, int8_t linkMargin) {
  if (!out) return 0;
  out[0] = WLAN_EID_TPC_REPORT_ID;
  out[1] = 2;
  out[2] = (uint8_t)txPowerDbm;
  out[3] = (uint8_t)linkMargin;
  return 4;
}

// Parse Spectrum Management TPC Request (Category 0, Action 2).
static bool phyTuneParseTpcRequest(const uint8_t *frame, size_t lenWithFcs,
                                   const uint8_t own[6], const uint8_t bssid[6],
                                   uint8_t *dialogTokenOut) {
  if (!frame || !own || !bssid || !dialogTokenOut || lenWithFcs < 24 + 3 + 4) return false;
  if (frame[0] != 0xd0 || (frame[1] & 0x40)) return false;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, bssid, 6) ||
      memcmp(frame + 16, bssid, 6)) return false;
  if (!phyTuneFcsOk(frame, lenWithFcs)) return false;
  if (frame[24] != WLAN_ACTION_SPECTRUM_MGMT || frame[25] != WLAN_SM_ACTION_TPC_REQUEST)
    return false;
  *dialogTokenOut = frame[26];
  return true;
}

// Build Spectrum Management TPC Report Action frame (Category 0, Action 3, no FCS).
static size_t phyTuneBuildTpcReportFrame(uint8_t out[64], const uint8_t own[6],
                                         const uint8_t bssid[6], uint8_t dialogToken,
                                         int8_t txPowerDbm, int8_t linkMargin) {
  if (!out || !own || !bssid) return 0;
  memset(out, 0, 31);
  out[0] = 0xd0;
  memcpy(out + 4, bssid, 6);
  memcpy(out + 10, own, 6);
  memcpy(out + 16, bssid, 6);
  out[24] = WLAN_ACTION_SPECTRUM_MGMT;
  out[25] = WLAN_SM_ACTION_TPC_REPORT;
  out[26] = dialogToken;
  phyTuneBuildTpcReportIe(out + 27, txPowerDbm, linkMargin);
  return 31;
}

// 20/40 BSS Coexistence Public Action frame (Category 4, Action 0, IE 72 + optional IE 73).
struct ObssCoexInfo {
  uint8_t coexFlags;
  bool hasIntolerantReport;
  uint8_t opClass;
  uint8_t channelCount;
  uint8_t channels[PHY_OBSS_MAX_CHANNELS];
};

static size_t phyTuneBuildObssCoexFrame(uint8_t out[128], const uint8_t da[6],
                                        const uint8_t sa[6], const uint8_t bssid[6],
                                        uint8_t coexFlags, uint8_t opClass,
                                        const uint8_t *intolerantChannels, size_t chCount) {
  if (!out || !da || !sa || !bssid || chCount > PHY_OBSS_MAX_CHANNELS) return 0;
  if (chCount > 0 && !intolerantChannels) return 0;
  memset(out, 0, 128);
  out[0] = 0xd0;
  memcpy(out + 4, da, 6);
  memcpy(out + 10, sa, 6);
  memcpy(out + 16, bssid, 6);
  out[24] = WLAN_ACTION_PUBLIC;
  out[25] = WLAN_PUB_ACTION_2040_COEX;
  out[26] = WLAN_EID_OBSS_COEX_ID;
  out[27] = 1;
  out[28] = coexFlags;
  size_t len = 29;
  if (chCount > 0) {
    out[len++] = WLAN_EID_OBSS_INTOL_ID;
    out[len++] = (uint8_t)(1 + chCount);
    out[len++] = opClass;
    memcpy(out + len, intolerantChannels, chCount);
    len += chCount;
  }
  return len;
}

static bool phyTuneParseObssCoexFrame(const uint8_t *frame, size_t lenWithFcs,
                                      const uint8_t own[6], const uint8_t bssid[6],
                                      struct ObssCoexInfo *out) {
  if (!frame || !out || lenWithFcs < 24 + 2 + 3 + 4) return false;
  if (frame[0] != 0xd0 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return false;
  static const uint8_t bcast[6] = {255, 255, 255, 255, 255, 255};
  if (own && memcmp(frame + 4, own, 6) && memcmp(frame + 4, bcast, 6)) return false;
  if (bssid && (memcmp(frame + 10, bssid, 6) || memcmp(frame + 16, bssid, 6))) return false;
  if (!phyTuneFcsOk(frame, lenWithFcs)) return false;
  if (frame[24] != WLAN_ACTION_PUBLIC || frame[25] != WLAN_PUB_ACTION_2040_COEX) return false;

  struct ObssCoexInfo info;
  memset(&info, 0, sizeof(info));
  bool sawCoex = false;
  const uint8_t *pos = frame + 26;
  const uint8_t *end = frame + lenWithFcs - 4;
  while ((size_t)(end - pos) >= 2) {
    uint8_t id = pos[0], len = pos[1];
    pos += 2;
    if ((size_t)(end - pos) < len) return false;
    if (id == WLAN_EID_OBSS_COEX_ID) {
      if (len != 1 || sawCoex) return false;
      info.coexFlags = pos[0];
      sawCoex = true;
    } else if (id == WLAN_EID_OBSS_INTOL_ID) {
      if (len < 1 || len - 1 > PHY_OBSS_MAX_CHANNELS) return false;
      info.hasIntolerantReport = true;
      info.opClass = pos[0];
      info.channelCount = (uint8_t)(len - 1);
      if (info.channelCount) memcpy(info.channels, pos + 1, info.channelCount);
    }
    pos += len;
  }
  if (!sawCoex || pos != end) return false;
  *out = info;
  return true;
}

// Per-frame TX/RX descriptor-class statistics.
struct PhyFrameStats {
  uint64_t txTotal, txMgmt, txCtrl, txData;
  uint64_t txLegacy, txHt, txVht;
  uint64_t txBw20, txBw40, txBw80;
  uint64_t txRts, txCts2Self;
  uint64_t txAcked, txNoAck, txRetries;
  uint64_t rxTotal, rxMgmt, rxCtrl, rxData;
  uint64_t rxLegacy, rxHt, rxVht;
  uint64_t rxBw20, rxBw40, rxBw80;
};

static void phyStatsCountType(uint8_t fc0, uint64_t *mgmt, uint64_t *ctrl, uint64_t *data) {
  unsigned t = (fc0 >> 2) & 3u;
  if (t == 0) (*mgmt)++;
  else if (t == 1) (*ctrl)++;
  else if (t == 2) (*data)++;
}

static void phyStatsCountClassAndBw(unsigned rate, unsigned bw,
                                    uint64_t *legacy, uint64_t *ht, uint64_t *vht,
                                    uint64_t *bw20, uint64_t *bw40, uint64_t *bw80) {
  if (rate < 12u) (*legacy)++;
  else if (rate < 44u) (*ht)++;
  else (*vht)++;
  unsigned b = bw & 3u;
  if (b == 0) (*bw20)++;
  else if (b == 1) (*bw40)++;
  else if (b == 2) (*bw80)++;
}

static void phyStatsObserveTxDesc(struct PhyFrameStats *s, const uint8_t desc[40], uint8_t fc0) {
  if (!s || !desc) return;
  uint32_t w3 = WPA_GET_LE32(desc + 12);
  uint32_t w4 = WPA_GET_LE32(desc + 16);
  uint32_t w5 = WPA_GET_LE32(desc + 20);
  s->txTotal++;
  phyStatsCountType(fc0, &s->txMgmt, &s->txCtrl, &s->txData);
  phyStatsCountClassAndBw(w4 & 0x7fu, (w5 >> 5) & 3u,
                          &s->txLegacy, &s->txHt, &s->txVht,
                          &s->txBw20, &s->txBw40, &s->txBw80);
  if (w3 & (1u << 12)) s->txRts++;
  if (w3 & (1u << 11)) s->txCts2Self++;
}

static void phyStatsObserveTxReport(struct PhyFrameStats *s, bool acked, unsigned retries) {
  if (!s) return;
  if (acked) s->txAcked++;
  else s->txNoAck++;
  s->txRetries += retries;
}

static void phyStatsObserveRx(struct PhyFrameStats *s, uint8_t fc0, unsigned rate, unsigned bw) {
  if (!s) return;
  s->rxTotal++;
  phyStatsCountType(fc0, &s->rxMgmt, &s->rxCtrl, &s->rxData);
  phyStatsCountClassAndBw(rate, bw,
                          &s->rxLegacy, &s->rxHt, &s->rxVht,
                          &s->rxBw20, &s->rxBw40, &s->rxBw80);
}

static double phyStatsAckRatioPct(const struct PhyFrameStats *s) {
  if (!s) return 0.0;
  uint64_t total = s->txAcked + s->txNoAck;
  return total ? (100.0 * (double)s->txAcked) / (double)total : 0.0;
}

static int phyStatsFormatSummary(const struct PhyFrameStats *s, bool json,
                                 char *buf, size_t cap) {
  if (!s || !buf || !cap) return 0;
  double pct = phyStatsAckRatioPct(s);
  if (json) {
    return snprintf(buf, cap,
      "{\"type\":\"phy_stats\",\"tx_total\":%llu,\"tx_mgmt\":%llu,\"tx_ctrl\":%llu,"
      "\"tx_data\":%llu,\"tx_legacy\":%llu,\"tx_ht\":%llu,\"tx_vht\":%llu,"
      "\"tx_bw20\":%llu,\"tx_bw40\":%llu,\"tx_bw80\":%llu,\"tx_rts\":%llu,"
      "\"tx_cts2self\":%llu,\"tx_acked\":%llu,\"tx_no_ack\":%llu,\"tx_ack_pct\":%.1f,"
      "\"tx_retries\":%llu,\"rx_total\":%llu,\"rx_mgmt\":%llu,\"rx_ctrl\":%llu,"
      "\"rx_data\":%llu,\"rx_legacy\":%llu,\"rx_ht\":%llu,\"rx_vht\":%llu,"
      "\"rx_bw20\":%llu,\"rx_bw40\":%llu,\"rx_bw80\":%llu}",
      (unsigned long long)s->txTotal, (unsigned long long)s->txMgmt,
      (unsigned long long)s->txCtrl, (unsigned long long)s->txData,
      (unsigned long long)s->txLegacy, (unsigned long long)s->txHt,
      (unsigned long long)s->txVht, (unsigned long long)s->txBw20,
      (unsigned long long)s->txBw40, (unsigned long long)s->txBw80,
      (unsigned long long)s->txRts, (unsigned long long)s->txCts2Self,
      (unsigned long long)s->txAcked, (unsigned long long)s->txNoAck, pct,
      (unsigned long long)s->txRetries, (unsigned long long)s->rxTotal,
      (unsigned long long)s->rxMgmt, (unsigned long long)s->rxCtrl,
      (unsigned long long)s->rxData, (unsigned long long)s->rxLegacy,
      (unsigned long long)s->rxHt, (unsigned long long)s->rxVht,
      (unsigned long long)s->rxBw20, (unsigned long long)s->rxBw40,
      (unsigned long long)s->rxBw80);
  }
  return snprintf(buf, cap,
    "PHY stats: tx=%llu (mgmt=%llu ctrl=%llu data=%llu; leg=%llu ht=%llu vht=%llu; "
    "bw=20:%llu/40:%llu/80:%llu; rts=%llu cts2self=%llu; ack=%llu/%llu %.1f%% retries=%llu) "
    "rx=%llu (mgmt=%llu ctrl=%llu data=%llu; leg=%llu ht=%llu vht=%llu; "
    "bw=20:%llu/40:%llu/80:%llu)",
    (unsigned long long)s->txTotal, (unsigned long long)s->txMgmt,
    (unsigned long long)s->txCtrl, (unsigned long long)s->txData,
    (unsigned long long)s->txLegacy, (unsigned long long)s->txHt,
    (unsigned long long)s->txVht, (unsigned long long)s->txBw20,
    (unsigned long long)s->txBw40, (unsigned long long)s->txBw80,
    (unsigned long long)s->txRts, (unsigned long long)s->txCts2Self,
    (unsigned long long)s->txAcked,
    (unsigned long long)(s->txAcked + s->txNoAck), pct,
    (unsigned long long)s->txRetries, (unsigned long long)s->rxTotal,
    (unsigned long long)s->rxMgmt, (unsigned long long)s->rxCtrl,
    (unsigned long long)s->rxData, (unsigned long long)s->rxLegacy,
    (unsigned long long)s->rxHt, (unsigned long long)s->rxVht,
    (unsigned long long)s->rxBw20, (unsigned long long)s->rxBw40,
    (unsigned long long)s->rxBw80);
}

static void phyStatsPrintSummary(const struct PhyFrameStats *s, bool json) {
  char line[1024];
  int n = phyStatsFormatSummary(s, json, line, sizeof(line));
  if (n > 0) puts(line);
}

#endif // !T2U_PHY_TUNE_INTEGRATION && !T2U_PHY_TUNE_CORE_H

#if defined(T2U_PHY_TUNE_INTEGRATION) && !defined(T2U_PHY_TUNE_INTEGRATION_H)
#define T2U_PHY_TUNE_INTEGRATION_H

static void phyTuneAppendFcs(uint8_t *frame, size_t bodyLen) {
  uint32_t fcs = (uint32_t)crc32(0, frame, (uInt)bodyLen);
  WPA_PUT_LE32(frame + bodyLen, fcs);
}

static int phyTuneSelftest(void) {
  struct PhyTuneConfig savedCfg = phyTuneCfg;
  phyTuneCfg = (struct PhyTuneConfig){
    .rtsThreshold = PHY_RTS_THRESHOLD_MAX,
    .shortRetryLimit = 0x30,
    .longRetryLimit = 0x30,
  };
  int rc = 1, failLine = 0;
#define PT_FAIL() do { failLine = __LINE__; goto out; } while (0)
#define PT_CHECK(c) do { if (!(c)) PT_FAIL(); } while (0)

  // 1. CLI parsers & bounds validation.
  uint8_t dbm = 0, srl = 0, lrl = 0;
  uint16_t rts = 0;
  if (!phyTuneParseTxPowerCap("0", &dbm) || dbm != 0) goto out;
  if (!phyTuneParseTxPowerCap("15", &dbm) || dbm != 15) goto out;
  if (!phyTuneParseTxPowerCap("30", &dbm) || dbm != 30) goto out;
  if (phyTuneParseTxPowerCap("31", &dbm) || phyTuneParseTxPowerCap("-1", &dbm) ||
      phyTuneParseTxPowerCap("12x", &dbm) || phyTuneParseTxPowerCap("", &dbm)) goto out;
  if (!phyTuneParseTxPowerOverride("0", &dbm) || dbm != 0) PT_FAIL();
  if (!phyTuneParseTxPowerOverride("31", &dbm) || dbm != 31) PT_FAIL();
  if (!phyTuneParseTxPowerOverride("63", &dbm) || dbm != 63) PT_FAIL();
  if (phyTuneParseTxPowerOverride("64", &dbm) || phyTuneParseTxPowerOverride("-1", &dbm) ||
      phyTuneParseTxPowerOverride("12x", &dbm) || phyTuneParseTxPowerOverride("abc", &dbm) ||
      phyTuneParseTxPowerOverride("", &dbm) || phyTuneParseTxPowerOverride(NULL, &dbm)) PT_FAIL();
  if (phyTuneOverridePowerIndex(0) != 0 || phyTuneOverridePowerIndex(31) != 62 ||
      phyTuneOverridePowerIndex(32) != 63 || phyTuneOverridePowerIndex(63) != 63) PT_FAIL();

  if (!phyTuneParseRtsThreshold("0", &rts) || rts != 0) goto out;
  if (!phyTuneParseRtsThreshold("512", &rts) || rts != 512) goto out;
  if (!phyTuneParseRtsThreshold("2347", &rts) || rts != 2347) goto out;
  if (phyTuneParseRtsThreshold("2348", &rts) || phyTuneParseRtsThreshold("-1", &rts) ||
      phyTuneParseRtsThreshold(" 100", &rts)) goto out;

  if (!phyTuneParseRetryLimit("7:4", &srl, &lrl) || srl != 7 || lrl != 4) goto out;
  if (!phyTuneParseRetryLimit("1:63", &srl, &lrl) || srl != 1 || lrl != 63) goto out;
  if (phyTuneParseRetryLimit("0:4", &srl, &lrl) || phyTuneParseRetryLimit("4:64", &srl, &lrl) ||
      phyTuneParseRetryLimit("4:4:1", &srl, &lrl) || phyTuneParseRetryLimit("4:", &srl, &lrl) ||
      phyTuneParseRetryLimit(":4", &srl, &lrl) || phyTuneParseRetryLimit("4", &srl, &lrl)) goto out;
  if (phyTuneRetryReg() != 0x3030u) goto out;
  phyTuneCfg.shortRetryLimit = 7; phyTuneCfg.longRetryLimit = 4;
  if (phyTuneRetryReg() != 0x0704u) goto out;
  phyTuneCfg.shortRetryLimit = 0x30; phyTuneCfg.longRetryLimit = 0x30;

  // 2. TX LDPC gating (never advertises RX LDPC in AssocReq).
  if (phyTuneTxLdpcActive(false, true, false, true, 0x01, 0)) goto out;
  if (phyTuneTxLdpcActive(true, false, false, true, 0x01, 0)) goto out;
  if (phyTuneTxLdpcActive(true, true, false, true, 0x00, 0x10)) goto out; // HT ignores VHT bit.
  if (!phyTuneTxLdpcActive(true, true, false, true, 0x01, 0)) goto out;   // HT RX-LDPC.
  if (phyTuneTxLdpcActive(true, true, true, true, 0x01, 0x00)) goto out;  // VHT ignores HT bit.
  if (!phyTuneTxLdpcActive(true, true, true, true, 0x00, 0x10)) goto out;  // VHT RX-LDPC.
  uint8_t raCmd[8] = {0x40, 0, 0x2a, 0x52, 0x10, 0xf0, 0x3f, 0};
  phyTuneApplyRaLdpc(true, raCmd);
  if (raCmd[3] != 0x56) goto out;
  uint8_t ldpcDesc[40] = {0};
  phyTuneApplyDescLdpc(true, ldpcDesc);
  if (WPA_GET_LE32(ldpcDesc + 20) != (1u << 7)) goto out;

  // 3. 802.11h Power Constraint, Country IE, and cap-down-only power clamping.
  uint8_t pwrConDb = 0;
  if (phyTuneParsePowerConstraint((const uint8_t[]){3, 0}, 2, &pwrConDb)) PT_FAIL();
  if (!phyTuneParsePowerConstraint((const uint8_t[]){3}, 1, &pwrConDb) || pwrConDb != 3) PT_FAIL();
  // Country IE: "US " + 2.4G (ch 1..11, 20 dBm) + op ext (201, 115, 0) + 5G (ch 36, 4 ch, 17 dBm) + pad.
  const uint8_t countryUs[] = {'U', 'S', ' ', 1, 11, 20, 201, 115, 0, 36, 4, 17, 0};
  int8_t cMax = 0;
  if (!phyTuneParseCountryMaxPower(countryUs, sizeof(countryUs), 6, &cMax) || cMax != 20) PT_FAIL();
  if (!phyTuneParseCountryMaxPower(countryUs, sizeof(countryUs), 44, &cMax) || cMax != 17) PT_FAIL();
  if (phyTuneParseCountryMaxPower(countryUs, sizeof(countryUs), 38, &cMax)) PT_FAIL(); // Non-step-4.
  if (phyTuneParseCountryMaxPower(countryUs, sizeof(countryUs), 149, &cMax)) PT_FAIL();
  if (phyTuneParseCountryMaxPower(countryUs, 5, 6, &cMax)) PT_FAIL(); // Too short.
  if (phyTuneParseCountryMaxPower((const uint8_t[]){'U', 'S', ' ', 1, 11}, 5, 6, &cMax)) PT_FAIL();
  if (phyTuneParseCountryMaxPower((const uint8_t[]){'U', 'S', ' ', 1, 11, 20, 0, 0}, 8, 6, &cMax)) PT_FAIL();
  // Cap-down only: base 26 (13 dBm) with country=20, constraint=0 -> stays 26 (never raised to 40).
  if (phyTuneClampPowerIndex(26, true, 20, false, 0, false, 0) != 26) PT_FAIL();
  // Country=15, constraint=3 -> 12 dBm (24) clamps 30 down to 24.
  if (phyTuneClampPowerIndex(30, true, 15, true, 3, false, 0) != 24) PT_FAIL();
  // Constraint without country lowers by constraint * 2, clamped at 0.
  if (phyTuneClampPowerIndex(30, false, 0, true, 4, false, 0) != 22) PT_FAIL();
  if (phyTuneClampPowerIndex(6, false, 0, true, 10, false, 0) != 0) PT_FAIL();
  // User --tx-power-cap strictly caps down, never raises.
  if (phyTuneClampPowerIndex(26, false, 0, false, 0, true, 20) != 26) PT_FAIL();
  if (phyTuneClampPowerIndex(30, false, 0, false, 0, true, 11) != 22) PT_FAIL();
  if (phyTuneClampPowerIndex(30, true, 15, true, 3, true, 9) != 18) PT_FAIL();
  if (phyTuneClampPowerIndex(30, true, 15, true, 3, true, 0) != 0) PT_FAIL();
  // Negative countryMax - powerConstraint clamps to 0.
  if (phyTuneClampPowerIndex(20, true, 2, true, 5, false, 0) != 0) PT_FAIL();

  // Integration with decodeBeacon() and ratePower().
  uint8_t bcn[128] = {0x80};
  const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t own[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  memset(bcn + 4, 255, 6); memcpy(bcn + 10, bssid, 6); memcpy(bcn + 16, bssid, 6);
  bcn[34] = 0x11;
  size_t pos = 36;
  bcn[pos++] = 0; bcn[pos++] = 4; memcpy(bcn + pos, "Test", 4); pos += 4;
  // Put Country IE BEFORE DS Params to verify deferred channel lookup works.
  bcn[pos++] = 7; bcn[pos++] = 6; bcn[pos++] = 'U'; bcn[pos++] = 'S'; bcn[pos++] = ' ';
  bcn[pos++] = 36; bcn[pos++] = 4; bcn[pos++] = 14;
  bcn[pos++] = 32; bcn[pos++] = 1; bcn[pos++] = 3; // Power Constraint = 3 dB -> max 11 dBm (22).
  bcn[pos++] = 3; bcn[pos++] = 1; bcn[pos++] = 36;
  phyTuneAppendFcs(bcn, pos); pos += 4;
  struct Beacon parsed;
  if (decodeBeacon(bcn, pos, &parsed)) PT_FAIL();
  if (!parsed.hasCountryMaxPower || parsed.countryMaxPowerDbm != 14 ||
      !parsed.hasPowerConstraint || parsed.powerConstraintDb != 3) PT_FAIL();
  if (ratePower(&parsed, 4, 20) != 22) PT_FAIL(); // 20+10=30 clamped down to (14-3)*2=22.
  phyTuneCfg.hasTxPowerCap = true; phyTuneCfg.txPowerCapDbm = 8;
  if (ratePower(&parsed, 4, 20) != 16) PT_FAIL(); // Clamped further down to 8*2=16.
  phyTuneCfg.txPowerCapDbm = 25;
  if (ratePower(&parsed, 4, 20) != 22) PT_FAIL(); // User cap > reg cap never raises!
  phyTuneCfg.hasTxPowerCap = false;

  // 4. TPC Report IE (IE 35) & TPC Request -> TPC Report Action frame.
  uint8_t tpcIe[4];
  if (phyTuneBuildTpcReportIe(tpcIe, 11, -5) != 4 ||
      memcmp(tpcIe, (uint8_t[]){35, 2, 11, (uint8_t)-5}, 4)) PT_FAIL();
  uint8_t tpcReq[40] = {0xd0};
  memcpy(tpcReq + 4, own, 6); memcpy(tpcReq + 10, bssid, 6); memcpy(tpcReq + 16, bssid, 6);
  tpcReq[24] = 0; tpcReq[25] = 2; tpcReq[26] = 0x42;
  phyTuneAppendFcs(tpcReq, 27);
  uint8_t token = 0;
  if (!phyTuneParseTpcRequest(tpcReq, 31, own, bssid, &token) || token != 0x42) PT_FAIL();
  tpcReq[25] = 4; phyTuneAppendFcs(tpcReq, 27);
  if (phyTuneParseTpcRequest(tpcReq, 31, own, bssid, &token)) PT_FAIL();
  tpcReq[25] = 2; tpcReq[1] = 0x40; phyTuneAppendFcs(tpcReq, 27);
  if (phyTuneParseTpcRequest(tpcReq, 31, own, bssid, &token)) PT_FAIL(); // Protected rejected.
  tpcReq[1] = 0; tpcReq[26] = 0x43; // Corrupt FCS.
  if (phyTuneParseTpcRequest(tpcReq, 31, own, bssid, &token)) PT_FAIL();
  uint8_t tpcRep[64];
  if (phyTuneBuildTpcReportFrame(tpcRep, own, bssid, 0x42, 11, 0) != 31 ||
      tpcRep[0] != 0xd0 || memcmp(tpcRep + 4, bssid, 6) || memcmp(tpcRep + 10, own, 6) ||
      tpcRep[24] != 0 || tpcRep[25] != 3 || tpcRep[26] != 0x42 ||
      memcmp(tpcRep + 27, (uint8_t[]){35, 2, 11, 0}, 4)) PT_FAIL();

  // 5. RTS threshold, CTS-to-self, CCK short preamble.
  if (phyTuneNeedsRts(2347, 1500, true) || phyTuneNeedsRts(0, 100, false) ||
      !phyTuneNeedsRts(0, 100, true) || phyTuneNeedsRts(500, 500, true) ||
      !phyTuneNeedsRts(500, 501, true)) PT_FAIL();
  uint8_t protDesc[40] = {0};
  WPA_PUT_LE32(protDesc + 16, 0x1fu << 24);
  WPA_PUT_LE32(protDesc + 20, 1u << 12);
  phyTuneApplyProtection(protDesc, true, false);
  if ((WPA_GET_LE32(protDesc + 12) & ((1u << 11) | (1u << 12))) != (1u << 12) ||
      (WPA_GET_LE32(protDesc + 16) >> 24) != 4u || (WPA_GET_LE32(protDesc + 20) & (1u << 12))) PT_FAIL();
  phyTuneApplyProtection(protDesc, true, true);
  if ((WPA_GET_LE32(protDesc + 12) & ((1u << 11) | (1u << 12))) != (1u << 11)) PT_FAIL();

  uint8_t cckDesc[40] = {0};
  WPA_PUT_LE32(cckDesc + 16, 0); // 1M CCK never uses short preamble.
  phyTuneApplyCckShortPreamble(cckDesc, true, 6, 0x0020);
  if (WPA_GET_LE32(cckDesc + 20) & (1u << 4)) PT_FAIL();
  WPA_PUT_LE32(cckDesc + 16, 3); // 11M CCK.
  phyTuneApplyCckShortPreamble(cckDesc, true, 6, 0x0000); // AP cap bit 5 clear.
  if (WPA_GET_LE32(cckDesc + 20) & (1u << 4)) PT_FAIL();
  phyTuneApplyCckShortPreamble(cckDesc, true, 36, 0x0020); // 5 GHz rejected.
  if (WPA_GET_LE32(cckDesc + 20) & (1u << 4)) PT_FAIL();
  phyTuneApplyCckShortPreamble(cckDesc, true, 6, 0x0020); // Valid 2.4G CCK short preamble.
  if (!(WPA_GET_LE32(cckDesc + 20) & (1u << 4))) PT_FAIL();

  // 6. 20/40 BSS Coexistence / OBSS (IE 72/73 + AP bit 14 + --obss-intolerant).
  uint8_t coexFrame[128];
  const uint8_t badCh[2] = {1, 6};
  size_t coexLen = phyTuneBuildObssCoexFrame(coexFrame, own, bssid, bssid,
                                             PHY_OBSS_FLAG_40_INTOL | PHY_OBSS_FLAG_20_WIDTH_REQ,
                                             81, badCh, 2);
  if (coexLen != 34) PT_FAIL();
  phyTuneAppendFcs(coexFrame, coexLen);
  struct ObssCoexInfo coexInfo;
  if (!phyTuneParseObssCoexFrame(coexFrame, coexLen + 4, own, bssid, &coexInfo) ||
      coexInfo.coexFlags != (PHY_OBSS_FLAG_40_INTOL | PHY_OBSS_FLAG_20_WIDTH_REQ) ||
      !coexInfo.hasIntolerantReport || coexInfo.opClass != 81 ||
      coexInfo.channelCount != 2 || coexInfo.channels[0] != 1 || coexInfo.channels[1] != 6) PT_FAIL();
  // Retry allowed; DS/MoreFrag/Protected/Order and non-zero fragNum rejected.
  coexFrame[1] = 0x08; phyTuneAppendFcs(coexFrame, coexLen);
  if (!phyTuneParseObssCoexFrame(coexFrame, coexLen + 4, own, bssid, &coexInfo)) PT_FAIL();
  {
    static const uint8_t badFc1[] = {0x01, 0x02, 0x04, 0x40, 0x80};
    for (unsigned i = 0; i < sizeof(badFc1); i++) {
      coexFrame[1] = badFc1[i]; phyTuneAppendFcs(coexFrame, coexLen);
      if (phyTuneParseObssCoexFrame(coexFrame, coexLen + 4, own, bssid, &coexInfo)) PT_FAIL();
    }
    coexFrame[1] = 0; coexFrame[22] = 0x01; phyTuneAppendFcs(coexFrame, coexLen);
    if (phyTuneParseObssCoexFrame(coexFrame, coexLen + 4, own, bssid, &coexInfo)) PT_FAIL();
    coexFrame[22] = 0;
  }
  coexFrame[27] = 9; phyTuneAppendFcs(coexFrame, coexLen); // Truncated IE 72 length.
  if (phyTuneParseObssCoexFrame(coexFrame, coexLen + 4, own, bssid, &coexInfo)) PT_FAIL();

  // AP 40 MHz Intolerant (bit 14) refuses HT40 on 2.4 GHz; allowed on 5 GHz.
  struct Beacon coexAp = {
    .channel = 6, .hasHt = true, .hasHtOperation = true, .hasWmm = true,
    .ht40 = true, .htCapabilities = 0x0002, .htMcs = {255},
    .htOperation = {6, 5},
  };
  if (!htTarget(&coexAp, false)) PT_FAIL();
  coexAp.htCapabilities |= 0x4000;
  if (htTarget(&coexAp, false)) PT_FAIL();
  coexAp.htCapabilities = 0x0002;
  phyTuneCfg.obssIntolerant = true;
  if (htTarget(&coexAp, false)) PT_FAIL();
  // AssocReq advertises 40 MHz Intolerant (ht[3] bit 6) on 2.4 GHz when opted in, never RX LDPC.
  struct Beacon assocAp = {
    .ssidLength = 4, .channel = 6, .capability = 1, .rateCount = 2, .rates = {0x82, 0x0c},
    .open = true, .hasHt = true, .hasHtOperation = true, .hasWmm = true,
    .htCapabilities = 0x0001, .htMcs = {255}, .htOperation = {6, 0},
    .wmmAc = {{3, 0xa4, 0, 0}, {0x27, 0xa4, 0, 0}, {0x42, 0x43, 0x5e, 0}, {0x62, 0x32, 0x2f, 0}},
  };
  memcpy(assocAp.ssid, "Test", 4); memcpy(assocAp.bssid, bssid, 6);
  bool savedQos = qosTest, savedHt = htTest, savedSgi = htSgiTest, savedOpen = secCfg.openMode;
  qosTest = htTest = true; htSgiTest = false; secCfg.openMode = true;
  uint8_t assocBuf[512];
  size_t assocLen = managementFrame(assocBuf, &assocAp, own, 0);
  qosTest = savedQos; htTest = savedHt; htSgiTest = savedSgi; secCfg.openMode = savedOpen;
  if (!assocLen) PT_FAIL();
  bool foundHt = false;
  for (size_t p = 40 + 28; p + 2 <= assocLen;) {
    uint8_t id = assocBuf[p], n = assocBuf[p + 1];
    if (p + 2 + n > assocLen) break;
    if (id == 45 && n == 26) {
      foundHt = true;
      if (assocBuf[p + 2] & 0x01) PT_FAIL();    // MUST NEVER advertise RX LDPC.
      if (!(assocBuf[p + 3] & 0x40)) PT_FAIL(); // 40 MHz Intolerant advertised.
    }
    p += 2 + n;
  }
  if (!foundHt) PT_FAIL();
  phyTuneCfg.obssIntolerant = false;

  // Integration with ccmpEncrypt: CTS-to-self, RTS threshold, and TX LDPC descriptor bits.
  struct Beacon txAp = assocAp;
  txAp.channel = 36; txAp.rates[0] = 0x8c; txAp.htOperation[0] = 36; txAp.htOperation[1] = 5;
  txAp.ht40 = true; txAp.vht = true; txAp.vht80 = true; txAp.htEnabled = true; txAp.htFirmware = true;
  txAp.htCapabilities = 0x0002; txAp.hasVht = true; txAp.hasVhtOperation = true;
  txAp.vhtCapabilities = 0x00000010u; // AP advertises VHT RX-LDPC.
  txAp.vhtRxMap = 0xfffe;
  memcpy(txAp.vhtOperation, (uint8_t[5]){1, 42, 0, 0xfc, 0xff}, 5);
  struct WpaSession ws = {.ap = &txAp, .open = true, .state = WPA_COMPLETED};
  memcpy(ws.own, own, 6);
  uint8_t txBuf[4096], payload[64] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0};
  phyTuneCfg.rtsThreshold = 50; // Triggers protection on >50B MPDU.
  phyTuneCfg.ctsToSelf = true;
  phyTuneCfg.txLdpc = true;
  if (!ccmpEncrypt(&ws, bssid, payload, sizeof(payload), 0, txBuf)) PT_FAIL();
  if ((WPA_GET_LE32(txBuf + 12) & ((1u << 11) | (1u << 12))) != (1u << 11)) PT_FAIL(); // CTS2SELF.
  if (!(WPA_GET_LE32(txBuf + 20) & (1u << 7))) PT_FAIL(); // DATA_LDPC.
  txAp.vhtCapabilities = 0; // AP lacks VHT RX-LDPC -> DATA_LDPC stays clear.
  if (!ccmpEncrypt(&ws, bssid, payload, sizeof(payload), 0, txBuf)) PT_FAIL();
  if (WPA_GET_LE32(txBuf + 20) & (1u << 7)) PT_FAIL();
  phyTuneCfg.txLdpc = false; phyTuneCfg.ctsToSelf = false; phyTuneCfg.rtsThreshold = PHY_RTS_THRESHOLD_MAX;

  // 7. Per-frame TX/RX statistics & JSON/text formatting.
  struct PhyFrameStats st = {0};
  phyStatsObserveTxDesc(&st, txBuf, 0x88); // VHT BW80 data frame.
  uint8_t rtsDesc[40] = {0};
  WPA_PUT_LE32(rtsDesc + 12, 1u << 12);
  WPA_PUT_LE32(rtsDesc + 16, 12);
  WPA_PUT_LE32(rtsDesc + 20, 1u << 5);
  phyStatsObserveTxDesc(&st, rtsDesc, 0x88); // HT BW40 data with RTS.
  uint8_t mgmtDesc[40] = {0};
  WPA_PUT_LE32(mgmtDesc + 16, 4);
  phyStatsObserveTxDesc(&st, mgmtDesc, 0xd0); // Legacy BW20 mgmt.
  phyStatsObserveTxReport(&st, true, 2);
  phyStatsObserveTxReport(&st, true, 0);
  phyStatsObserveTxReport(&st, false, 3);
  phyStatsObserveRx(&st, 0x80, 4, 0);   // Legacy BW20 mgmt beacon.
  phyStatsObserveRx(&st, 0xb4, 4, 0);   // Legacy BW20 ctrl.
  phyStatsObserveRx(&st, 0x88, 53, 2);  // VHT BW80 data.
  phyStatsObserveRx(&st, 0x88, 15, 1);  // HT BW40 data.
  if (st.txTotal != 3 || st.txMgmt != 1 || st.txData != 2 || st.txLegacy != 1 ||
      st.txHt != 1 || st.txVht != 1 || st.txBw20 != 1 || st.txBw40 != 1 ||
      st.txBw80 != 1 || st.txRts != 1 || st.txAcked != 2 || st.txNoAck != 1 ||
      st.txRetries != 5 || st.rxTotal != 4 || st.rxMgmt != 1 || st.rxCtrl != 1 ||
      st.rxData != 2 || st.rxLegacy != 2 || st.rxHt != 1 || st.rxVht != 1 ||
      st.rxBw20 != 2 || st.rxBw40 != 1 || st.rxBw80 != 1) PT_FAIL();
  char jsonBuf[1024], txtBuf[1024];
  int jn = phyStatsFormatSummary(&st, true, jsonBuf, sizeof(jsonBuf));
  int tn = phyStatsFormatSummary(&st, false, txtBuf, sizeof(txtBuf));
  if (jn <= 0 || (size_t)jn >= sizeof(jsonBuf) || tn <= 0 || (size_t)tn >= sizeof(txtBuf)) PT_FAIL();
  if (!strstr(jsonBuf, "\"type\":\"phy_stats\"") || !strstr(jsonBuf, "\"tx_ack_pct\":66.7") ||
      !strstr(jsonBuf, "\"tx_retries\":5") || !strstr(jsonBuf, "\"rx_vht\":1") ||
      !strstr(jsonBuf, "\"rx_bw80\":1") || !strstr(txtBuf, "PHY stats: tx=3")) PT_FAIL();
  // Worst-case 64-bit counter values must fit without truncating in 1024-byte summary buffer.
  struct PhyFrameStats maxSt;
  memset(&maxSt, 0xff, sizeof(maxSt));
  jn = phyStatsFormatSummary(&maxSt, true, jsonBuf, sizeof(jsonBuf));
  tn = phyStatsFormatSummary(&maxSt, false, txtBuf, sizeof(txtBuf));
  if (jn <= 0 || (size_t)jn >= sizeof(jsonBuf) || tn <= 0 || (size_t)tn >= sizeof(txtBuf)) PT_FAIL();

  // 8. receiveWpa TPC Request queuing (unprotected accepted when non-PMF, dropped on PMF).
  struct Beacon tpcAp = {.channel = 36, .open = true};
  memcpy(tpcAp.bssid, bssid, 6);
  struct WpaSession tpcW = {.ap = &tpcAp, .open = true, .state = WPA_COMPLETED,
                            .lastLinkMs = monotonicMs(), .tpcTxPowerDbm = 12};
  memcpy(tpcW.own, own, 6);
  tpcReq[1] = 0; tpcReq[24] = 0; tpcReq[25] = 2; tpcReq[26] = 0x55;
  phyTuneAppendFcs(tpcReq, 27);
  uint8_t decTmp[4096];
  (void)receiveWpa(&tpcW, tpcReq, 31, decTmp);
  if (tpcW.tpcReplyLen != 31 || tpcW.tpcReply[24] != 0 || tpcW.tpcReply[25] != 3 ||
      tpcW.tpcReply[26] != 0x55 || tpcW.tpcReply[27] != 35 || tpcW.tpcReply[29] != 12) PT_FAIL();
  tpcW.tpcReplyLen = 0;
  tpcW.pmfActive = true; tpcW.keySet[4] = true;
  (void)receiveWpa(&tpcW, tpcReq, 31, decTmp);
  if (tpcW.tpcReplyLen != 0) PT_FAIL();

  rc = 0;
out:
  phyTuneCfg = savedCfg;
  if (rc) fprintf(stderr, "phyTuneSelftest failed at line %d\n", failLine);
  else puts("PASS: PHY tuning (TX LDPC gate, 802.11h TPC/Country/Power Constraint, RTS/CTS2SELF, retry limit, short preamble, OBSS 20/40, per-frame stats)");
  return rc;
#undef PT_CHECK
#undef PT_FAIL
}

#endif // T2U_PHY_TUNE_INTEGRATION && !T2U_PHY_TUNE_INTEGRATION_H
