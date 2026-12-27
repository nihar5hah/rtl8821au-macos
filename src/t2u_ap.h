// Multi-client HT20/WMM/PS/Rekey AP subsystem (up to 16 STAs, iPhone RSNXE fix,
// TIM/PS-Poll/HIQ sleeping-client buffering, GTK/PTK rekey, IPv4/IPv6 share-helper v5).
// Included twice by src/t2u.c:
//   1) Without T2U_AP_RADIO (after ccm/ccmpHeader/ApLease): core structs, beacon, auth, CCMP, PS, Ethernet.
//   2) With T2U_AP_RADIO (at apRadioTest): live TIM update, HIQ/PS drains, share v5, apRadioTest().

#if !defined(T2U_AP_RADIO) && !defined(T2U_AP_CORE_H)
#define T2U_AP_CORE_H

#include "common/sae.h"
#include "crypto/crypto.h"
#include "t2u_eap_server.h"
#include "crypto/tls.h"
#include "ap/wpa_auth_i.h"

enum { AP_EAP_MAX_PATH = 256 };

struct ApEapConfig {
  bool enabled;
  bool noVerify;                  // --eap-server-no-verify: skip client cert chain verification (proof of key still required)
  char certPath[AP_EAP_MAX_PATH]; // --eap-server-cert (PEM server cert incl. chain)
  char keyPath[AP_EAP_MAX_PATH];  // --eap-server-key (PEM private key)
  char caPath[AP_EAP_MAX_PATH];   // --eap-server-ca (optional trusted client CA)
  char identity[129];             // --eap-server-identity (optional exact identity allowlist)
};

static size_t oweBuildDhIe(const uint8_t pub[32], uint8_t *out, size_t cap);
static int oweDeriveKeys(struct crypto_ecdh *ecdh, const uint8_t ownPub[32],
                         const uint8_t peerPub[32], bool isApRole,
                         uint8_t outPmk[32], uint8_t outPmkid[16]);

enum {
  AP_MAX_STAS = 16,
  AP_PS_QUEUE_LEN = 32,
  AP_AUTH_TIMEOUT_MS = 15000,
  AP_INACTIVITY_MS = 180000,
  AP_MAX_NEIGHBORS = 8,
  AP_TX_BURST_MAX = 16,
  AP_DRR_DEFAULT_QUANTUM = 1536,
  AP_DEFAULT_TPC_DBM = 17,
  AP_WPS_TIMEOUT_MS = 120000
};

struct ApPsFrame {
  uint8_t source[6];
  uint8_t data[1600];
  size_t length;
};

struct ApNeighbor {
  uint8_t bssid[6];
  uint32_t bssidInfo;
  uint8_t opClass, channel, phyType;
};

struct ApBeaconOpts {
  bool isProbeResp;
  bool hasOweTrans;
  uint8_t oweTransBssid[6];
  uint8_t oweTransSsid[32];
  uint8_t oweTransSsidLen;
  uint8_t oweRsn[257];
  size_t oweRsnLen;
  bool hasExtraBss;
  uint8_t extraBssid[6];
  uint8_t extraSsid[32];
  uint8_t extraSsidLen;
  bool extraOpen;
  const uint8_t *extraRsn;
  size_t extraRsnLen;
  bool hasTpc;
  int8_t tpcPowerDbm;
  bool hasFt;
  uint8_t ftMdid[MOBILITY_DOMAIN_ID_LEN];
  uint8_t ftCapab;
  bool hasWps;
  const uint8_t *wpsIe;
  size_t wpsIeLen;
  bool hasAnqp;
};

struct ApFtEntry {
  bool valid;
  uint8_t staMac[6];
  int akm; // WPA_KEY_MGMT_FT_PSK or WPA_KEY_MGMT_FT_SAE
  bool pmfRequested;
  uint8_t pmkR0[48];
  size_t pmkR0Len;
  uint8_t pmkR0Name[WPA_PMK_NAME_LEN];
  uint8_t pmkR1[48];
  size_t pmkR1Len;
  uint8_t pmkR1Name[WPA_PMK_NAME_LEN];
  uint8_t anonce[WPA_NONCE_LEN];
  uint8_t snonce[WPA_NONCE_LEN];
  struct wpa_ptk ptk;
  bool authPending;
  bool ptkValid;
  uint64_t authAtMs;
};

struct ApAcsStats {
  unsigned channel;
  uint32_t faDelta, ccaDelta;
  unsigned busyPct, bssCount;
  int maxRssiDbm;
  bool hasRssi;
  int noiseDbm;
  uint64_t score;
};

struct ApDrr {
  int32_t deficit[AP_MAX_STAS];
  uint32_t quantum;
  unsigned cursor;
};

struct ApConfig {
  unsigned width; // 20, 40, or 80 (5 GHz VHT80 = 433 Mbps PHY)
  int secondaryDir; // 0=auto, +1=HT40+, -1=HT40-
  unsigned seconds; // 0 = run until Ctrl-C (ap-local / p2p-go)
  bool openMode;
  bool wpa3Mode;
  bool transitionMode; // WPA2-PSK + WPA3-SAE transition
  bool oweMode;        // RFC 8110 Enhanced Open AP
  bool wpa3EntMode;    // --wpa3-ent (WPA3-Enterprise 802.1X-SHA256 + PMF required)
  struct ApEapConfig eapServer;
  bool ftMode;         // --ft (IEEE 802.11r AP Fast BSS Transition)
  bool wpsRegistrar;   // --wps-registrar (AP WPS PBC or --wps-pin-fd)
  bool acsMode;        // --acs or channel "auto"
  bool wdsMode;        // --wds (4-address ToDS=1|FromDS=1 bridging)
  unsigned csaAfter;   // --csa SECONDS:CHANNEL: announce after SECONDS (0 = off)
  unsigned csaChannel; // --csa target channel (0 = off)
  char oweTransitionSsid[33]; // --owe-transition HIDDEN_SSID
  char extraSsid[33];         // --extra-ssid NAME (Multiple BSSID IE 71)
  char anqpDomain[128];       // --anqp-domain DOMAIN (802.11u ANQP responder)
  unsigned staRateLimitKbps;  // --sta-rate-limit KBPS (0 = unlimited)
  uint32_t dhcpStart;         // --dhcp-range START-END (0 = default 192.168.77.2)
  uint32_t dhcpEnd;           // --dhcp-range START-END (0 = default 192.168.77.17)
  uint32_t dhcpLeaseSec;      // --dhcp-lease SEC (0 = default 600)
  uint32_t dhcpDns;           // --dhcp-dns IP (0 = omit Option 6)
  // Lookalike AP builder (--ap-bssid, --clone-pcap/--clone-hex).
  bool apBssidSet;
  uint8_t apBssid[6];
  bool cloneActive;        // a clone source was parsed
  bool cloneUseSsid;       // --clone-ssid (default on)
  bool cloneUseBssid;      // --clone-bssid (default on)
  bool cloneUseSecurity;   // --clone-security (default on)
  uint8_t cloneSsid[32];
  uint8_t cloneSsidLen;
  uint8_t cloneBssid[6];
  uint8_t cloneChannel;
  uint16_t cloneCapability;
  bool clonePrivacy;
  uint8_t cloneRsn[257];
  uint16_t cloneRsnLen;
  uint8_t cloneWpaIe[257];
  uint16_t cloneWpaIeLen;
  uint8_t cloneHtCap[28];
  uint8_t cloneHtCapLen;
  uint8_t cloneHtOp[24];
  uint8_t cloneHtOpLen;
  uint8_t cloneVhtCap[14];
  uint8_t cloneVhtCapLen;
  uint8_t cloneVhtOp[7];
  uint8_t cloneVhtOpLen;
};
static struct ApConfig apCfg = {.width = 20};

static bool parseIpv4Addr(const char *str, uint32_t *out) {
  if (!str || !*str || !out) return false;
  struct in_addr a;
  if (inet_pton(AF_INET, str, &a) != 1) return false;
  uint32_t ip = ntohl(a.s_addr);
  if (!unicastIp(ip)) return false;
  *out = ip;
  return true;
}

static bool parseDhcpRange(const char *spec, uint32_t *startOut, uint32_t *endOut) {
  if (!spec || !startOut || !endOut) return false;
  const char *dash = strchr(spec, '-');
  if (!dash || dash == spec || !dash[1] || strchr(dash + 1, '-')) return false;
  size_t ln = (size_t)(dash - spec), rn = strlen(dash + 1);
  if (ln >= 16 || rn >= 16) return false;
  char left[16], right[16];
  memcpy(left, spec, ln); left[ln] = 0; memcpy(right, dash + 1, rn + 1);
  uint32_t start = 0, end = 0;
  if (!parseIpv4Addr(left, &start) || !parseIpv4Addr(right, &end)) return false;
  if ((start & 0xffffff00u) != (end & 0xffffff00u) || start > end) return false;
  if ((start & 0xffu) < 2u || (end & 0xffu) > 254u) return false; // Reserve .0, .1 (AP server), .255.
  *startOut = start; *endOut = end;
  return true;
}

// Derived local-admin secondary BSSID for Multiple BSSID / OWE Transition Mode.
static void apDeriveExtraBssid(const uint8_t primary[6], uint8_t out[6]) {
  memcpy(out, primary, 6);
  out[0] |= 0x02u;
  out[5] ^= 0x01u;
}

static uint8_t apOpClassForChannel(unsigned ch) {
  if (band24(ch)) return ch == 14 ? 82 : 81;
  if (ch >= 36 && ch <= 48) return 115;
  if (ch >= 149 && ch <= 161) return 124;
  return 125;
}

// True when the eFuse power indices for channel/width are all valid.
static bool apRatePowersValid(const uint8_t efuse[512], unsigned channel, unsigned width) {
  int cck = band24(channel) ? txPower(efuse, channel, POWER_CCK) : 0;
  int ofdm = txPower(efuse, channel, POWER_OFDM);
  int ht = txPower(efuse, channel, width >= 40 ? POWER_HT40 : POWER_HT20);
  int vht = (width == 80) ? txPower(efuse, channel, POWER_VHT80) : 0;
  return cck >= 0 && ofdm >= 0 && ht >= 0 && vht >= 0;
}

// Allowed non-DFS channels for AP Automatic Channel Selection (never DFS 52-64 / 100-144).
static unsigned apAcsAllowedChannels(bool is5g, unsigned width, int secondaryDir,
                                     unsigned excludeChannel, const uint8_t efuse[512],
                                     unsigned out[8]) {
  static const unsigned ch2[] = {1, 6, 11};
  static const unsigned ch5[] = {36, 40, 44, 48, 149, 153, 157, 161};
  const unsigned *list = is5g ? ch5 : ch2;
  unsigned total = is5g ? (unsigned)COUNT(ch5) : (unsigned)COUNT(ch2);
  unsigned count = 0;
  for (unsigned i = 0; i < total && count < 8; i++) {
    unsigned ch = list[i], center = 0, side = 0;
    if (!apChannel(ch) || ch == excludeChannel) continue;
    if (width == 80 && band24(ch)) continue;
    if (width > 20 && !capturePlanEx(ch, width, secondaryDir, &center, &side)) continue;
    if (efuse && !apRatePowersValid(efuse, ch, width)) continue;
    out[count++] = ch;
  }
  return count;
}

// Deterministic interference score for ACS (lower = cleaner).
static uint64_t apAcsScore(const struct ApAcsStats *st) {
  if (!st) return UINT64_MAX;
  uint64_t fa = st->faDelta > 10000u ? 10000u : st->faDelta;
  uint64_t cca = st->ccaDelta > 10000u ? 10000u : st->ccaDelta;
  uint64_t rssiPen = (st->hasRssi && st->maxRssiDbm > -95) ? (uint64_t)(st->maxRssiDbm + 95) * 100u : 0u;
  uint64_t noisePen = st->noiseDbm > -100 ? (uint64_t)(st->noiseDbm + 100) * 50u : 0u;
  return (uint64_t)st->busyPct * 1000u + fa * 2u + cca +
         (uint64_t)st->bssCount * 2000u + rssiPen + noisePen;
}

// Pick the cleanest non-DFS channel (and cleanest 40/80 MHz block when width > 20).
static bool apAcsPickBest(const struct ApAcsStats *stats, unsigned count,
                          unsigned width, int secondaryDir, unsigned *outChannel) {
  if (!stats || !count || !outChannel) return false;
  bool found = false;
  uint64_t bestBlock = UINT64_MAX, bestPrimary = UINT64_MAX;
  unsigned chosen = 0;
  for (unsigned i = 0; i < count; i++) {
    unsigned ch = stats[i].channel, center = ch, side = 0;
    if (!apChannel(ch)) continue;
    if (width == 80 && band24(ch)) continue;
    if (width > 20 && !capturePlanEx(ch, width, secondaryDir, &center, &side)) continue;
    uint64_t blockScore = stats[i].score;
    if (width > 20) {
      uint64_t sum = 0, worst = 0;
      unsigned members = 0;
      for (unsigned j = 0; j < count; j++) {
        unsigned jc = stats[j].channel, jcenter = jc, jside = 0;
        if (!apChannel(jc) || !capturePlanEx(jc, width, secondaryDir, &jcenter, &jside)) continue;
        if (jcenter != center) continue;
        if (stats[j].score > worst) worst = stats[j].score;
        sum += stats[j].score;
        members++;
      }
      if (!members) continue;
      blockScore = worst + (sum / members) / 2u;
    }
    if (!found || blockScore < bestBlock ||
        (blockScore == bestBlock && stats[i].score < bestPrimary)) {
      found = true;
      bestBlock = blockScore;
      bestPrimary = stats[i].score;
      chosen = ch;
    }
  }
  if (found) *outChannel = chosen;
  return found;
}

static size_t apOweTransitionIe(uint8_t *out, size_t cap, const uint8_t peerBssid[6],
                                const uint8_t *peerSsid, size_t peerSsidLen) {
  if (!out || !peerBssid || !peerSsid || !peerSsidLen || peerSsidLen > 32) return 0;
  size_t total = 13 + peerSsidLen;
  if (cap < total) return 0;
  out[0] = WLAN_EID_VENDOR_SPECIFIC;
  out[1] = (uint8_t)(11 + peerSsidLen);
  out[2] = 0x50; out[3] = 0x6f; out[4] = 0x9a; out[5] = OWE_OUI_TYPE; // 0x1c
  memcpy(out + 6, peerBssid, 6);
  out[12] = (uint8_t)peerSsidLen;
  memcpy(out + 13, peerSsid, peerSsidLen);
  return total;
}

// IEEE 802.11 Multiple BSSID IE (IE 71) matching hostapd_eid_mbssid_elem for 2 BSSes.
static size_t apMultipleBssidIe(uint8_t *out, size_t cap,
                                const uint8_t *extraSsid, size_t extraSsidLen,
                                bool extraOpen, const uint8_t *extraRsn, size_t extraRsnLen,
                                bool isProbeResp) {
  if (!out || !extraSsid || !extraSsidLen || extraSsidLen > 32) return 0;
  if (!extraOpen && (!extraRsn || !extraRsnLen || extraRsnLen > 128)) return 0;
  size_t idxIeLen = isProbeResp ? 3u : 5u;
  size_t subLen = 4u + (2u + extraSsidLen) + idxIeLen + (extraOpen ? 0u : extraRsnLen);
  size_t total = 3u + 2u + subLen;
  if (subLen > 255 || total > 257 || cap < total) return 0;
  size_t p = 0;
  out[p++] = WLAN_EID_MULTIPLE_BSSID;
  out[p++] = (uint8_t)(total - 2u);
  out[p++] = 1; // MaxBSSID Indicator = 1 (2^1 = 2 BSSIDs)
  out[p++] = WLAN_MBSSID_SUBELEMENT_NONTRANSMITTED_BSSID_PROFILE;
  out[p++] = (uint8_t)subLen;
  out[p++] = WLAN_EID_NONTRANSMITTED_BSSID_CAPA;
  out[p++] = 2;
  WPA_PUT_LE16(out + p, extraOpen ? 0x0001u : 0x0011u); p += 2;
  out[p++] = WLAN_EID_SSID;
  out[p++] = (uint8_t)extraSsidLen;
  memcpy(out + p, extraSsid, extraSsidLen); p += extraSsidLen;
  out[p++] = WLAN_EID_MULTIPLE_BSSID_INDEX;
  if (isProbeResp) {
    out[p++] = 1; out[p++] = 1;
  } else {
    out[p++] = 3; out[p++] = 1; out[p++] = 1; out[p++] = 0;
  }
  if (!extraOpen) {
    memcpy(out + p, extraRsn, extraRsnLen);
    p += extraRsnLen;
  }
  return p;
}

static bool apValidAnqpDomain(const char *dom) {
  if (!dom || !dom[0]) return false;
  size_t len = strlen(dom);
  if (len > 127 || dom[0] == '.' || dom[len - 1] == '.') return false;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)dom[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.';
    if (!ok) return false;
    if (c == '.' && i > 0 && dom[i - 1] == '.') return false;
  }
  return true;
}

static size_t apTpcReportIe(uint8_t out[4], int8_t txPowerDbm) {
  int clamped = txPowerDbm < 0 ? 0 : txPowerDbm > 20 ? 20 : txPowerDbm;
  out[0] = WLAN_EID_TPC_REPORT;
  out[1] = 2;
  out[2] = (uint8_t)clamped;
  out[3] = 0; // Link Margin
  return 4;
}

static void apDrrInit(struct ApDrr *d, uint32_t quantum) {
  if (!d) return;
  memset(d, 0, sizeof(*d));
  d->quantum = quantum ? quantum : AP_DRR_DEFAULT_QUANTUM;
}

// Shreedhar-Varghese Deficit Round-Robin across active client slots.
static int apDrrPickNext(struct ApDrr *d, const bool active[AP_MAX_STAS],
                         const size_t headLen[AP_MAX_STAS], unsigned slots) {
  if (!d || !active || !headLen || !slots || slots > AP_MAX_STAS) return -1;
  bool any = false;
  for (unsigned i = 0; i < slots; i++) {
    if (active[i] && headLen[i]) any = true;
    else d->deficit[i] = 0;
  }
  if (!any) return -1;
  uint32_t q = d->quantum ? d->quantum : AP_DRR_DEFAULT_QUANTUM;
  for (unsigned iter = 0; iter < slots * 64u; iter++) {
    unsigned idx = d->cursor % slots;
    if (!active[idx] || !headLen[idx]) {
      d->deficit[idx] = 0;
      d->cursor = (idx + 1u) % slots;
      continue;
    }
    if (d->deficit[idx] < (int32_t)headLen[idx]) {
      if ((uint64_t)d->deficit[idx] + q <= INT32_MAX) d->deficit[idx] += (int32_t)q;
    }
    if (d->deficit[idx] >= (int32_t)headLen[idx]) {
      d->deficit[idx] -= (int32_t)headLen[idx];
      // Stay on this slot only if remaining deficit can plausibly send another packet.
      if (d->deficit[idx] <= 0) d->cursor = (idx + 1u) % slots;
      return (int)idx;
    }
    d->cursor = (idx + 1u) % slots;
  }
  return -1;
}

// 3-address and (when allowWds) 4-address (ToDS=1|FromDS=1) data header length.
static size_t apDataHeaderLength(const uint8_t *frame, size_t length, bool allowWds) {
  if (!frame || length < 24 || (frame[0] != 8 && frame[0] != 0x88) ||
      (frame[1] & 4) || (frame[22] & 15)) return 0;
  if ((frame[1] & 3) != 3) return dataHeaderLength(frame, length);
  if (!allowWds) return 0;
  if (frame[0] == 8) return ((frame[1] & 0x80) || length < 30) ? 0 : 30;
  size_t header = (frame[1] & 0x80) ? 36 : 32;
  return length < header ? 0 : header;
}

// CCMP AAD/nonce builder supporting 3-addr (22/24B AAD) and 4-addr WDS (28/30B AAD).
static size_t apCcmpHeader(const uint8_t *frame, size_t length, uint64_t pn,
                           bool allowWds, uint8_t aad[30], uint8_t nonce[13]) {
  if (!allowWds || !frame || length < 24 || (frame[1] & 3) != 3)
    return ccmpHeader(frame, length, pn, aad, nonce);
  size_t hdr = apDataHeaderLength(frame, length, true);
  if (!hdr) return 0;
  bool qos = frame[0] == 0x88;
  aad[0] = frame[0] & 0x8f;
  aad[1] = (frame[1] & (qos ? 0x47 : 0xc7)) | 0x40;
  memcpy(aad + 2, frame + 4, 18); // A1, A2, A3
  aad[20] = aad[21] = 0;          // Masked SC
  memcpy(aad + 22, frame + 24, 6); // A4 (SA)
  nonce[0] = qos ? (frame[30] & 15) : 0;
  if (qos) { aad[28] = nonce[0]; aad[29] = 0; }
  memcpy(nonce + 1, frame + 10, 6); // A2 (TA)
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8 * i));
  return qos ? 30 : 28;
}

// Parse --csa SECONDS:CHANNEL (AP announces Channel Switch IE 37 after SECONDS on a managed channel).
static bool parseCsaSpec(const char *spec, unsigned *seconds, unsigned *channel) {
  if (!spec || !seconds || !channel) return false;
  const char *colon = strchr(spec, ':');
  if (!colon || colon == spec || !colon[1] || strchr(colon + 1, ':')) return false;
  size_t ln = (size_t)(colon - spec), rn = strlen(colon + 1);
  if (ln >= 12 || rn >= 12) return false;
  char left[12], right[12];
  memcpy(left, spec, ln); left[ln] = 0; memcpy(right, colon + 1, rn + 1);
  for (const char *p = left; *p; p++) if (*p < '0' || *p > '9') return false;
  for (const char *p = right; *p; p++) if (*p < '0' || *p > '9') return false;
  unsigned long s = strtoul(left, NULL, 10), c = strtoul(right, NULL, 10);
  if (s < 1 || s > 86400 || c > 200 || !apChannel((unsigned)c)) return false;
  *seconds = (unsigned)s; *channel = (unsigned)c;
  return true;
}

// AP Channel Switch Announcement state (--csa SECONDS:CHANNEL).
struct ApCsaState {
  bool active;           // countdown running: beacons carry IE 37 with periodsLeft
  unsigned targetChannel;
  unsigned periodsLeft;  // Channel Switch Count in the last beacon / CSA action frame
};

enum { AP_CSA_IE_ID = 37, AP_CSA_MODE = 0, AP_CSA_PERIODS = 10, AP_CSA_PERIOD_MS = 102 };

// Channel Switch Announcement IE (ID 37, len 3): mode, new channel, switch count.
static size_t apCsaIe(uint8_t out[5], unsigned channel, unsigned count) {
  out[0] = AP_CSA_IE_ID; out[1] = 3; out[2] = AP_CSA_MODE;
  out[3] = (uint8_t)channel;
  out[4] = (uint8_t)(count > 255 ? 255 : count);
  return 5;
}

// Advance the CSA countdown by one beacon period. Returns true once stations have seen
// count 1 and the AP must retune now.
static bool apCsaAdvance(struct ApCsaState *csa) {
  if (!csa || !csa->active) return false;
  if (csa->periodsLeft > 1) { csa->periodsLeft--; return false; }
  csa->active = false; csa->periodsLeft = 0;
  return true;
}

struct ApSta {
  bool inUse, authenticated, associated, authorized, open;
  bool qos, ht, htSgi, ht40, vht, vht80, vhtSgi, sleeping;
  bool saeUsed, saeConfirmed, camDirty;
  bool pmfActive; // STA negotiated 802.11w management frame protection
  bool oweDerived;
  bool ftInitial;
  int ftAkm;
  bool wpsActive;
  bool keyRun, keyAvailable; // 802.1X EAPOL authenticator variables
  uint8_t eapMsk[64];
  size_t eapMskLen;
  uint8_t wpsEapId;
  uint64_t wpsAtMs;
  uint8_t bssIndex; // 0 = primary BSS, 1 = extra virtual BSS or hidden OWE BSS
  uint8_t owePub[32], owePmk[32], owePmkid[16];
  uint64_t mgmtTxPn, mgmtRxPn; // CCMP-protected robust management frame PN counters
  uint16_t saQueryMid;
  uint64_t saQueryAtMs; // AP-initiated SA Query transaction ID / rate limit
  bool saQueryPending, saQueryTimedOut;
  struct sae_data sae;
  uint8_t saePmkid[16];
  uint8_t mac[6], rsn[257], rsnxe[18];
  size_t rsnLength, rsnxeLength;
  uint16_t aid; // 1..AP_MAX_STAS
  uint8_t dataRate; // OFDM 4..11 or 0 (basic); HT clients use MCS7 with HW fallback
  struct wpa_state_machine *sm;
  uint8_t ptk[16], prevPtk[16];
  unsigned pairwise; // 0=none, 1=staged, 2=active
  bool prevPtkValid;
  uint64_t prevPtkAt;
  uint64_t txPn, rxPn[17], prevRxPn[17];
  uint16_t txSeq[8];
  uint8_t queued[2048];
  size_t queuedLength;
  bool queuedEncrypted;
  uint64_t authAt, lastRxMs;
  struct ApLease lease;
  bool leaseAnnounced;
  bool rlInit;
  uint64_t rlTokens, rlLastMs, rlDropped;
  bool announced, shareAdded, disconnectPending;
  uint16_t disconnectReason;
  struct ApPsFrame psQueue[AP_PS_QUEUE_LEN];
  unsigned psHead, psCount;
};

struct ApSession;
static size_t apStaEapolFrame(struct ApSession *s, struct ApSta *sta, uint8_t buffer[4096]);
struct ApAuthCtx {
  struct ApSession *s;
  uint8_t bssIndex;
};

struct ApSession {
  struct Beacon ap;
  struct wpa_authenticator *auth, *extraAuth;
  struct ApAuthCtx authCtx[2];
  struct ApSta stas[AP_MAX_STAS];
  uint8_t psk[32], gtk[16], igtk[2][16];
  uint8_t extraGtk[16], extraIgtk[2][16];
  char passphrase[64];
  bool wpa3EntMode;
  void *eapTlsCtx;
  struct ApEapConfig eapServer;
  struct ApEapSta {
    bool active, success, failure, trigger4WayPending;
    uint64_t startedAtMs, lastRxMs, nextRetransMs;
    void *wrap;
  } eapStas[AP_MAX_STAS];
  bool hasPassphrase, open, oweMode, wdsMode, pmfEnabled, extraPmfEnabled;
  bool hwCryptoActive, hwCryptoRetired, hwRxOffPending, gtkCamDirty;
  uint32_t camClearMask;
  uint8_t extraRsn[257];
  size_t extraRsnLen;
  uint8_t oweTransBssid[6], oweTransSsid[32], oweTransSsidLen;
  uint8_t oweTransRsn[257];
  size_t oweTransRsnLen;
  uint8_t extraBssid[6], extraSsid[32], extraSsidLen;
  bool ftMode;
  uint8_t ftMdid[MOBILITY_DOMAIN_ID_LEN];
  uint8_t ftR0khId[FT_R0KH_ID_MAX_LEN];
  size_t ftR0khIdLen;
  struct ApFtEntry ftTable[AP_MAX_STAS];
  bool wpsRegistrar, wpsPbc, wpsPeerActive, wpsCompleted, wpsLocked, wpsBeaconDirty;
  uint8_t wpsUuid[WPS_UUID_LEN];
  uint8_t wpsIe[256];
  size_t wpsIeLen;
  char wpsPin[9];
  struct WpsPeer wpsPeer;
  char anqpDomain[128];
  struct ApNeighbor neighbors[AP_MAX_NEIGHBORS];
  unsigned neighborCount;
  bool igtkSet[2], extraIgtkSet[2];
  unsigned igtkActive, extraIgtkActive; // slot (0 -> keyid 4, 1 -> keyid 5) of the newest BIP IGTK
  bool igtkActiveSet, extraIgtkActiveSet;
  uint64_t igtkIpn[2], extraIgtkIpn[2];
  struct ApCsaState csa;
  bool csaDone;
  unsigned groupIndex, installed, extraGroupIndex, extraInstalled, messages;
  uint64_t groupTxPn, extraGroupTxPn;
  uint8_t lastTimCtrl, lastTimPvb[3];
  bool timDirty;
  int failure;
};

// Standard WMM Parameter Element (26 B: ID 221, len 24) for AP Beacon/ProbeResp/AssocResp.
static const uint8_t apWmmParamIe[26] = {
  221, 24, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x00, 0x00,
  0x03, 0xa4, 0x00, 0x00, // BE
  0x27, 0xa4, 0x00, 0x00, // BK
  0x42, 0x43, 0x5e, 0x00, // VI
  0x62, 0x32, 0x2f, 0x00  // VO
};

static size_t apAppendHtWmmIes(uint8_t *frame, size_t offset, size_t capacity,
                               const struct Beacon *ap) {
  if (!ap || !frame || offset > capacity || capacity - offset < 28 + 24 + 26) return offset;
  bool wide40 = ap->ht40 || apCfg.width >= 40;
  bool wide80 = ap->vht80 || (apCfg.width == 80 && !band24(ap->channel));
  bool cloneIes = apCfg.cloneActive && apCfg.cloneUseSecurity;
  if (cloneIes && apCfg.cloneHtCapLen == sizeof(apCfg.cloneHtCap)) {
    if (capacity - offset < apCfg.cloneHtCapLen) return offset;
    memcpy(frame + offset, apCfg.cloneHtCap, apCfg.cloneHtCapLen); offset += apCfg.cloneHtCapLen;
  } else if (!cloneIes && ap->hasHt && capacity - offset >= 28) {
    // HT Capabilities: 20/40 MHz, Short GI 20/40, SMPS disabled (0x0c), 1SS MCS0..7.
    uint16_t cap = wide40 ? 0x006e : 0x002c; // SUP_WIDTH_20_40(0x02) + SGI20(0x20) + SGI40(0x40) + SMPS(0x0c)
    uint8_t htCap[28] = {45, 26, (uint8_t)(cap & 0xff), (uint8_t)(cap >> 8), 0x1f, 0xff};
    htCap[15] = wide40 ? 150 : 72; htCap[17] = 1;
    memcpy(frame + offset, htCap, sizeof(htCap)); offset += sizeof(htCap);
  }
  if (cloneIes && apCfg.cloneHtOpLen == sizeof(apCfg.cloneHtOp)) {
    if (capacity - offset < apCfg.cloneHtOpLen) return offset;
    memcpy(frame + offset, apCfg.cloneHtOp, apCfg.cloneHtOpLen); offset += apCfg.cloneHtOpLen;
  } else if (!cloneIes && ap->hasHt && capacity - offset >= 24) {
    // HT Operation: primary channel, secondary channel offset & STA channel width.
    uint8_t htOp[24] = {61, 22, ap->channel};
    if (wide40) {
      unsigned center = 0, side = 0;
      if (capturePlanEx(ap->channel, 40, apCfg.secondaryDir, &center, &side)) {
        // side==2 => secondary above (HT40+, offset=1|4=5); side==1 => secondary below (HT40-, offset=3|4=7)
        htOp[3] = (side == 2) ? 5 : 7;
      }
    }
    memcpy(frame + offset, htOp, sizeof(htOp)); offset += sizeof(htOp);
  }
  if (cloneIes && apCfg.cloneVhtCapLen == sizeof(apCfg.cloneVhtCap)) {
    if (capacity - offset < apCfg.cloneVhtCapLen) return offset;
    memcpy(frame + offset, apCfg.cloneVhtCap, apCfg.cloneVhtCapLen); offset += apCfg.cloneVhtCapLen;
  } else if (!cloneIes && (ap->vht || wide80) && !band24(ap->channel) && capacity - offset >= 14 + 7) {
    // VHT Capabilities (IE 191, 12B): SGI-80 (0x20), MAX_AMPDU_EXP=3 (64KB), 1SS MCS0..9 (433 Mbps).
    uint8_t vhtCap[14] = {191, 12, 0x20, 0x00, 0x80, 0x01, 0xfe, 0xff, 0xb1, 0x01, 0xfe, 0xff, 0xb1, 0x01};
    memcpy(frame + offset, vhtCap, sizeof(vhtCap)); offset += sizeof(vhtCap);
  }
  if (cloneIes && apCfg.cloneVhtOpLen == sizeof(apCfg.cloneVhtOp)) {
    if (capacity - offset < apCfg.cloneVhtOpLen) return offset;
    memcpy(frame + offset, apCfg.cloneVhtOp, apCfg.cloneVhtOpLen); offset += apCfg.cloneVhtOpLen;
  } else if (!cloneIes && (ap->vht || wide80) && !band24(ap->channel) && capacity - offset >= 7) {
    // VHT Operation (IE 192, 5B): width=1 (80MHz) or 0 (20/40MHz), center freq seg0, basic MCS 1SS.
    unsigned center80 = 0, sub80 = 0;
    bool ok80 = wide80 && capturePlan(ap->channel, 80, &center80, &sub80);
    uint8_t vhtOp[7] = {192, 5, ok80 ? 1 : 0, ok80 ? (uint8_t)center80 : 0, 0, 0xfc, 0xff};
    memcpy(frame + offset, vhtOp, sizeof(vhtOp)); offset += sizeof(vhtOp);
  }
  if (!ap->open && (apCfg.wpa3Mode || apCfg.transitionMode) && capacity - offset >= 3) {
    static const uint8_t rsnxe[3] = {244, 1, 0x20}; // WLAN_EID_RSNX, SAE H2E supported.
    memcpy(frame + offset, rsnxe, sizeof(rsnxe)); offset += sizeof(rsnxe);
  }
  if (ap->hasWmm && capacity - offset >= sizeof(apWmmParamIe)) {
    memcpy(frame + offset, apWmmParamIe, sizeof(apWmmParamIe)); offset += sizeof(apWmmParamIe);
  }
  if (apP2pIeLen && apP2pIeLen <= capacity - offset) {
    memcpy(frame + offset, apP2pIe, apP2pIeLen); offset += apP2pIeLen;
  }
  if (!band24(ap->channel) && capacity - offset >= 4) {
    uint8_t tpc[4];
    size_t tpcLen = apTpcReportIe(tpc, AP_DEFAULT_TPC_DBM);
    memcpy(frame + offset, tpc, tpcLen); offset += tpcLen;
  }
  return offset;
}

static bool apHasOweTransBss(const struct ApSession *s) {
  return s && s->open && s->oweTransSsidLen != 0;
}

static bool apHasBss1(const struct ApSession *s) {
  return s && (s->extraSsidLen != 0 || apHasOweTransBss(s));
}

static const uint8_t *apBss1Bssid(const struct ApSession *s) {
  return apHasOweTransBss(s) ? s->oweTransBssid : s->extraBssid;
}

static bool apBssIsOpen(const struct ApSession *s, uint8_t bssIndex) {
  if (!s) return false;
  if (bssIndex == 1 && apHasOweTransBss(s)) return false;
  return s->open;
}

static bool apBssIsOwe(const struct ApSession *s, uint8_t bssIndex) {
  if (!s) return false;
  if (bssIndex == 1 && apHasOweTransBss(s)) return true;
  return s->oweMode;
}

static void apBeaconOptsFromSession(const struct ApSession *s, bool isProbeResp,
                                    struct ApBeaconOpts *out) {
  memset(out, 0, sizeof(*out));
  if (!s) return;
  out->isProbeResp = isProbeResp;
  if (s->oweTransSsidLen) {
    out->hasOweTrans = true;
    memcpy(out->oweTransBssid, s->oweTransBssid, 6);
    memcpy(out->oweTransSsid, s->oweTransSsid, s->oweTransSsidLen);
    out->oweTransSsidLen = s->oweTransSsidLen;
    if (apHasOweTransBss(s) && s->oweTransRsnLen) {
      memcpy(out->oweRsn, s->oweTransRsn, s->oweTransRsnLen);
      out->oweRsnLen = s->oweTransRsnLen;
    }
  }
  if (s->extraSsidLen) {
    out->hasExtraBss = true;
    memcpy(out->extraBssid, s->extraBssid, 6);
    memcpy(out->extraSsid, s->extraSsid, s->extraSsidLen);
    out->extraSsidLen = s->extraSsidLen;
    out->extraOpen = s->open;
    if (!s->open) {
      if (s->extraRsnLen) {
        out->extraRsn = s->extraRsn;
        out->extraRsnLen = s->extraRsnLen;
      } else if (!s->ftMode && s->ap.rsnLength) {
        out->extraRsn = s->ap.rsn;
        out->extraRsnLen = s->ap.rsnLength;
      }
    }
  }
  if (!band24(s->ap.channel)) {
    out->hasTpc = true;
    out->tpcPowerDbm = AP_DEFAULT_TPC_DBM;
  }
  if (s->ftMode) {
    out->hasFt = true;
    memcpy(out->ftMdid, s->ftMdid, MOBILITY_DOMAIN_ID_LEN);
    out->ftCapab = 0; // Over-the-Air FT only
  }
  if (s->wpsRegistrar && s->wpsIeLen) {
    out->hasWps = true;
    out->wpsIe = s->wpsIe;
    out->wpsIeLen = s->wpsIeLen;
  }
  if (s->anqpDomain[0]) {
    out->hasAnqp = true;
  }
}

// AP beacon body (no FCS/descriptor) with dynamic 3-byte TIM PVB covering AID 1..16.
// Optionally appends OWE Transition IE, Multiple BSSID IE 71, and CSA IE 37.
static size_t apBeaconTimExOpts(uint8_t frame[512], const struct Beacon *ap,
                                uint8_t dtimCtrl, const uint8_t pvb[3], size_t *timOffsetOut,
                                const struct ApCsaState *csa, const struct ApBeaconOpts *opts) {
  if (!ap || (!ap->open && (!ap->privacy || !ap->rsnLength)) || !ap->ssidLength ||
      !apChannel(ap->channel) || !ap->rateCount || ap->rateCount > 8) return 0;
  memset(frame, 0, 512); frame[0] = 0x80;
  memset(frame + 4, 0xff, 6);
  memcpy(frame + 10, ap->bssid, 6); memcpy(frame + 16, ap->bssid, 6);
  uint16_t capability = ap->open ? 0x01 : 0x11; // ESS [+ privacy].
  if (apCfg.cloneActive && apCfg.cloneUseSecurity) capability = apCfg.cloneCapability;
  WPA_PUT_LE16(frame + 32, 100); WPA_PUT_LE16(frame + 34, capability);
  size_t offset = 36;
  frame[offset++] = 0; frame[offset++] = ap->ssidLength;
  memcpy(frame + offset, ap->ssid, ap->ssidLength); offset += ap->ssidLength;
  frame[offset++] = 1; frame[offset++] = ap->rateCount;
  memcpy(frame + offset, ap->rates, ap->rateCount); offset += ap->rateCount;
  frame[offset++] = 3; frame[offset++] = 1; frame[offset++] = ap->channel;
  if (timOffsetOut) *timOffsetOut = offset;
  // 8-byte TIM IE (len=6): DTIM count 0, period 1, bitmap control, 3-byte PVB (AID 1..23).
  uint8_t tim[8] = {5, 6, 0, 1, dtimCtrl, pvb ? pvb[0] : 0, pvb ? pvb[1] : 0, pvb ? pvb[2] : 0};
  memcpy(frame + offset, tim, sizeof(tim)); offset += sizeof(tim);
  if (band24(ap->channel)) { frame[offset++] = 42; frame[offset++] = 1; frame[offset++] = 0; }
  if (apCfg.cloneActive && apCfg.cloneUseSecurity && apCfg.cloneRsnLen) {
    if (offset + apCfg.cloneRsnLen > 512) return 0;
    memcpy(frame + offset, apCfg.cloneRsn, apCfg.cloneRsnLen); offset += apCfg.cloneRsnLen;
  } else if (!ap->open && ap->rsnLength) {
    if (offset + ap->rsnLength > 512) return 0;
    memcpy(frame + offset, ap->rsn, ap->rsnLength); offset += ap->rsnLength;
  }
  if (apCfg.cloneActive && apCfg.cloneUseSecurity && apCfg.cloneWpaIeLen) {
    if (offset + apCfg.cloneWpaIeLen > 512) return 0;
    memcpy(frame + offset, apCfg.cloneWpaIe, apCfg.cloneWpaIeLen); offset += apCfg.cloneWpaIeLen;
  }
  offset = apAppendHtWmmIes(frame, offset, 512, ap);
  if (opts && opts->hasFt) {
    size_t mdLen = ftAppendMdie(frame + offset, 512 - offset, opts->ftMdid, opts->ftCapab);
    if (!mdLen) return 0;
    offset += mdLen;
  }
  if (opts && opts->hasAnqp) {
    if (offset + 7 > 512) return 0;
    // Interworking IE (107): private network (0), internet=1 (0x10).
    frame[offset++] = WLAN_EID_INTERWORKING;
    frame[offset++] = 1;
    frame[offset++] = 0x10;
    // Advertisement Protocol IE (108): info=0x00, ANQP protocol ID=0.
    frame[offset++] = WLAN_EID_ADV_PROTO;
    frame[offset++] = 2;
    frame[offset++] = 0x00;
    frame[offset++] = ANQP_ACCESS_NETWORK_QUERY;
  }
  if (opts && opts->hasWps && opts->wpsIe && opts->wpsIeLen) {
    if (offset + opts->wpsIeLen > 512) return 0;
    memcpy(frame + offset, opts->wpsIe, opts->wpsIeLen);
    offset += opts->wpsIeLen;
  }
  if (opts && opts->hasOweTrans) {
    size_t oweLen = apOweTransitionIe(frame + offset, 512 - offset, opts->oweTransBssid,
                                      opts->oweTransSsid, opts->oweTransSsidLen);
    if (!oweLen) return 0;
    offset += oweLen;
  }
  if (opts && opts->hasExtraBss) {
    size_t mbLen = apMultipleBssidIe(frame + offset, 512 - offset, opts->extraSsid,
                                     opts->extraSsidLen, opts->extraOpen,
                                     opts->extraRsn, opts->extraRsnLen, opts->isProbeResp);
    if (!mbLen) return 0;
    offset += mbLen;
  }
  if (csa && csa->active && offset + 5 <= 512) {
    uint8_t ie[5];
    apCsaIe(ie, csa->targetChannel, csa->periodsLeft);
    memcpy(frame + offset, ie, 5); offset += 5;
  }
  return offset;
}

static size_t apBeaconTimEx(uint8_t frame[512], const struct Beacon *ap,
                            uint8_t dtimCtrl, const uint8_t pvb[3], size_t *timOffsetOut,
                            const struct ApCsaState *csa) {
  return apBeaconTimExOpts(frame, ap, dtimCtrl, pvb, timOffsetOut, csa, NULL);
}

static size_t apBeaconTim(uint8_t frame[512], const struct Beacon *ap,
                          uint8_t dtimCtrl, const uint8_t pvb[3], size_t *timOffsetOut) {
  return apBeaconTimEx(frame, ap, dtimCtrl, pvb, timOffsetOut, NULL);
}

static size_t apBeacon(uint8_t frame[512], const struct Beacon *ap) {
  static const uint8_t zero[3] = {0};
  return apBeaconTim(frame, ap, 0, zero, NULL);
}

static struct ApSta *apFindSta(struct ApSession *s, const uint8_t mac[6]) {
  if (!s || !mac) return NULL;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && !memcmp(s->stas[i].mac, mac, 6)) return &s->stas[i];
  return NULL;
}

static const uint8_t *apStaBssid(const struct ApSession *s, const struct ApSta *sta) {
  if (s && sta && sta->bssIndex == 1 && apHasBss1(s)) return apBss1Bssid(s);
  return s ? s->ap.bssid : NULL;
}

static bool apRateLimitAllow(struct ApSta *sta, unsigned kbps, size_t bytes, uint64_t nowMs) {
  if (!kbps) return true;
  if (!sta || !bytes || nowMs == UINT64_MAX) return false;
  uint64_t bytesPerSec = (uint64_t)kbps * 125u; // kbps -> bytes/sec
  uint64_t burstBytes = bytesPerSec > 4096u ? bytesPerSec : 4096u;
  uint64_t cap = burstBytes * 1000u; // byte-milliseconds
  if (!sta->rlInit) {
    sta->rlInit = true;
    sta->rlLastMs = nowMs;
    sta->rlTokens = cap;
  } else if (nowMs >= sta->rlLastMs) {
    uint64_t dt = nowMs - sta->rlLastMs;
    if (dt > 10000u) dt = 10000u;
    uint64_t add = dt * bytesPerSec;
    sta->rlTokens = (cap - sta->rlTokens < add) ? cap : sta->rlTokens + add;
    sta->rlLastMs = nowMs;
  }
  uint64_t cost = (uint64_t)bytes * 1000u;
  if (cost > cap || sta->rlTokens < cost) {
    sta->rlDropped++;
    return false;
  }
  sta->rlTokens -= cost;
  return true;
}

static void apInitStaLease(struct ApSession *s, struct ApSta *sta, unsigned slot) {
  forced_memzero(&sta->lease, sizeof(sta->lease));
  uint32_t start = apCfg.dhcpStart ? apCfg.dhcpStart : 0xc0a84d02u;
  uint32_t end = apCfg.dhcpEnd ? apCfg.dhcpEnd : (start + AP_MAX_STAS - 1u);
  uint32_t server = (start & 0xffffff00u) | 1u;
  uint32_t seconds = apCfg.dhcpLeaseSec ? apCfg.dhcpLeaseSec : 600u;
  uint32_t addr = 0;
  if (s) {
    for (uint32_t cand = start; cand <= end; cand++) {
      bool taken = false;
      for (unsigned i = 0; i < AP_MAX_STAS; i++) {
        if (s->stas[i].inUse && &s->stas[i] != sta && s->stas[i].lease.config.address == cand) {
          taken = true; break;
        }
      }
      if (!taken) { addr = cand; break; }
    }
  } else if (slot <= end - start) {
    addr = start + slot;
  }
  sta->lease.config = (struct DhcpLease){
    .server = server,
    .address = addr,
    .mask = 0xffffff00u,
    .dns = apCfg.dhcpDns,
    .seconds = seconds
  };
  sta->leaseAnnounced = false;
}

static void apWpsStop(struct ApSession *s) {
  if (!s) return;
  if (s->wpsPeerActive) {
    wpsPeerDeinit(&s->wpsPeer);
    s->wpsPeerActive = false;
  }
}

static void apWpsDisableRegistrar(struct ApSession *s, bool locked) {
  if (!s) return;
  apWpsStop(s);
  forced_memzero(s->wpsPin, sizeof(s->wpsPin));
  if (locked) s->wpsLocked = true;
  if (s->wpsRegistrar) {
    uint8_t bands = band24(s->ap.channel) ? WPS_RF_24GHZ : WPS_RF_50GHZ;
    if (wpsBuildApIe(WPS_STATE_CONFIGURED, false, 0, 0, s->wpsUuid, bands, "t2u-ap",
                     s->wpsIe, sizeof(s->wpsIe), &s->wpsIeLen) != 0) {
      forced_memzero(s->wpsIe, sizeof(s->wpsIe));
      s->wpsIeLen = 0;
    }
    s->wpsBeaconDirty = true;
  }
}

static void apFtClearSta(struct ApSession *s, const uint8_t mac[6]) {
  if (!s || !mac) return;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->ftTable[i].valid && !memcmp(s->ftTable[i].staMac, mac, 6))
      forced_memzero(&s->ftTable[i], sizeof(s->ftTable[i]));
}

static void apResetSta(struct ApSession *s, struct ApSta *sta) {
  if (!sta) return;
  if (s && s->wpsPeerActive && !memcmp(sta->mac, s->wpsPeer.peerMac, 6)) apWpsStop(s);
  if (s) apFtClearSta(s, sta->mac);
  if (s && sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
    s->camClearMask |= (1u << (sta->aid - 1));
  if (s && s->wpa3EntMode && sta->aid >= 1 && sta->aid <= AP_MAX_STAS) {
    struct ApEapSta *es = &s->eapStas[sta->aid - 1];
    if (es->wrap) t2uEapServerDestroy(es->wrap);
    forced_memzero(es, sizeof(*es));
  }
  if (sta->sm) wpa_auth_sta_deinit(sta->sm);
  sae_clear_data(&sta->sae);
  forced_memzero(sta, sizeof(*sta));
  if (s) s->timDirty = true;
}

static struct ApSta *apAllocSta(struct ApSession *s, const uint8_t mac[6], uint64_t now) {
  if (!s || !mac || !unicastMac(mac) || !memcmp(mac, s->ap.bssid, 6) ||
      (apHasBss1(s) && !memcmp(mac, apBss1Bssid(s), 6))) return NULL;
  struct ApSta *existing = apFindSta(s, mac);
  if (existing) return existing;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (!s->stas[i].inUse) {
      struct ApSta *sta = &s->stas[i];
      memset(sta, 0, sizeof(*sta));
      sta->inUse = true;
      sta->aid = (uint16_t)(i + 1);
      memcpy(sta->mac, mac, 6);
      sta->authAt = now;
      sta->lastRxMs = now;
      apInitStaLease(s, sta, i);
      return sta;
    }
  }
  return NULL;
}

static bool apAnySleepingBss(const struct ApSession *s, int bssFilter) {
  if (!s) return false;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (s->stas[i].inUse && s->stas[i].authorized && s->stas[i].sleeping &&
        (bssFilter < 0 || s->stas[i].bssIndex == (uint8_t)bssFilter))
      return true;
  }
  return false;
}

static bool apAnySleeping(const struct ApSession *s) {
  return apAnySleepingBss(s, -1);
}

static unsigned apBssAuthCount(const struct ApSession *s, uint8_t bssIndex) {
  if (!s) return 0;
  unsigned count = 0;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && s->stas[i].authorized && s->stas[i].bssIndex == bssIndex &&
        (apBssIsOpen(s, bssIndex) || s->stas[i].pairwise == 2))
      count++;
  return count;
}

static bool apCanBridgeSta(const struct ApSta *src, const struct ApSta *dst) {
  return src && dst && src != dst && src->authorized && dst->authorized &&
         src->bssIndex == dst->bssIndex && dst->pairwise == 2;
}

static void apBuildTimBitmap(const struct ApSession *s, bool hasMcast,
                             uint8_t *dtimCtrl, uint8_t pvb[3]) {
  *dtimCtrl = hasMcast ? 1u : 0u;
  memset(pvb, 0, 3);
  if (!s) return;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    const struct ApSta *sta = &s->stas[i];
    if (sta->inUse && sta->sleeping && sta->psCount && sta->aid >= 1 && sta->aid <= 23)
      pvb[sta->aid / 8] |= (uint8_t)(1u << (sta->aid % 8));
  }
}

static bool apPsQueueFrame(struct ApSession *s, struct ApSta *sta,
                           const uint8_t source[6], const uint8_t *payload, size_t length) {
  if (!s || !sta || !source || !payload || !length || length > sizeof(sta->psQueue[0].data))
    return false;
  unsigned idx;
  if (sta->psCount >= AP_PS_QUEUE_LEN) {
    idx = sta->psHead;
    sta->psHead = (sta->psHead + 1) % AP_PS_QUEUE_LEN;
    sta->psCount--;
  } else {
    idx = (sta->psHead + sta->psCount) % AP_PS_QUEUE_LEN;
  }
  memcpy(sta->psQueue[idx].source, source, 6);
  memcpy(sta->psQueue[idx].data, payload, length);
  sta->psQueue[idx].length = length;
  sta->psCount++;
  s->timDirty = true;
  return true;
}

static bool apPsDequeueFrame(struct ApSession *s, struct ApSta *sta, struct ApPsFrame *out) {
  if (!s || !sta || !sta->psCount || !out) return false;
  *out = sta->psQueue[sta->psHead];
  forced_memzero(&sta->psQueue[sta->psHead], sizeof(sta->psQueue[sta->psHead]));
  sta->psHead = (sta->psHead + 1) % AP_PS_QUEUE_LEN;
  sta->psCount--;
  if (!sta->psCount) s->timDirty = true;
  return true;
}

static int apSessionFail(struct ApSession *s) {
  s->failure = LIBUSB_ERROR_IO;
  return -1;
}

static struct wpa_authenticator *apStaAuth(const struct ApSession *s, const struct ApSta *sta) {
  if (s && sta && sta->bssIndex == 1 && s->extraAuth) return s->extraAuth;
  return s ? s->auth : NULL;
}

static bool apHwCryptoAllowed(const struct ApSession *s) {
  return s && hwCryptoCfg.enabled && !s->open && !s->pmfEnabled && !s->hwCryptoRetired;
}

static void apRetireHwCrypto(struct ApSession *s) {
  if (!s || !s->hwCryptoActive) return;
  // Queued TX and RX still belong to the old CAM key, so PNs could repeat or poison replay state.
  // ponytail: software CCMP after the first rekey; drain chip FIFOs before reloading CAM if speed matters.
  s->hwCryptoActive = false;
  s->hwCryptoRetired = s->hwRxOffPending = true;
}

static int apSessionKey(void *ctx, int vlan, enum wpa_alg algorithm,
                        const uint8_t *address, int index, uint8_t *key,
                        size_t length, enum key_flag flags) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  bool extra = c->bssIndex == 1;
  if (algorithm == WPA_ALG_NONE) {
    if (vlan || length || key || !address || index || flags != KEY_FLAG_PAIRWISE)
      return apSessionFail(s);
    struct ApSta *sta = apFindSta(s, address);
    if (!sta) return 0;
    forced_memzero(sta->ptk, sizeof(sta->ptk));
    forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
    sta->prevPtkValid = false;
    sta->pairwise = 0;
    sta->authorized = false;
    sta->mgmtTxPn = 0;
    sta->mgmtRxPn = 0;
    sta->camDirty = true;
    if (sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
      s->camClearMask |= (1u << (sta->aid - 1));
    forced_memzero(sta->queued, sizeof(sta->queued));
    sta->queuedLength = 0;
    return 0;
  }
  if (algorithm == WPA_ALG_BIP_CMAC_128) {
    if (s->failure || vlan || length != 16 || !key || (index != 4 && index != 5))
      return apSessionFail(s);
    unsigned slot = (unsigned)(index - 4);
    if (extra) {
      memcpy(s->extraIgtk[slot], key, 16);
      s->extraIgtkIpn[slot] = 0;
      s->extraIgtkSet[slot] = true;
      s->extraIgtkActive = slot;
      s->extraIgtkActiveSet = true;
    } else {
      memcpy(s->igtk[slot], key, 16);
      s->igtkIpn[slot] = 0;
      s->igtkSet[slot] = true;
      s->igtkActive = slot;
      s->igtkActiveSet = true;
    }
    return 0;
  }
  if (s->failure || vlan || algorithm != WPA_ALG_CCMP || length != 16 || !key)
    return apSessionFail(s);
  if (address && !is_broadcast_ether_addr(address)) {
    struct ApSta *sta = apFindSta(s, address);
    if (!sta || index) return -1;
    if (flags == KEY_FLAG_PAIRWISE_NEXT) {
      if (sta->pairwise == 2 && memcmp(sta->ptk, key, 16)) {
        memcpy(sta->prevPtk, sta->ptk, 16);
        memcpy(sta->prevRxPn, sta->rxPn, sizeof(sta->rxPn));
        sta->prevPtkAt = monotonicMs();
        sta->prevPtkValid = true;
      }
      memcpy(sta->ptk, key, 16);
      sta->pairwise = 1;
      return 0;
    }
    if (flags == KEY_FLAG_PAIRWISE_RX_TX) {
      bool sameKey = (sta->pairwise == 2 && !memcmp(sta->ptk, key, 16));
      bool isRekey = (sta->pairwise == 2 && memcmp(sta->ptk, key, 16)) ||
                     (sta->pairwise == 1 && sta->prevPtkValid);
      if (sta->pairwise == 2 && memcmp(sta->ptk, key, 16)) {
        memcpy(sta->prevPtk, sta->ptk, 16);
        memcpy(sta->prevRxPn, sta->rxPn, sizeof(sta->rxPn));
        sta->prevPtkAt = monotonicMs();
        sta->prevPtkValid = true;
        sta->txPn = 0;
        memset(sta->rxPn, 0, sizeof(sta->rxPn));
      } else if ((sta->pairwise == 1 && sta->prevPtkValid) || !sta->pairwise) {
        sta->txPn = 0;
        memset(sta->rxPn, 0, sizeof(sta->rxPn));
      }
      memcpy(sta->ptk, key, 16);
      sta->pairwise = 2;
      if (!sameKey) {
        sta->mgmtTxPn = 0;
        sta->mgmtRxPn = 0;
        if (isRekey && sta->bssIndex == 0) apRetireHwCrypto(s);
        if (!s->hwCryptoRetired) sta->camDirty = true;
      }
      return 0;
    }
    return -1;
  } else {
    if ((index != 1 && index != 2) || flags != KEY_FLAG_GROUP_TX_DEFAULT)
      return apSessionFail(s);
    if (extra) {
      if (s->extraInstalled && s->extraGroupIndex == (unsigned)index && !memcmp(s->extraGtk, key, 16)) return 0;
      memcpy(s->extraGtk, key, 16);
      s->extraGroupIndex = (unsigned)index;
      s->extraGroupTxPn = 0;
      s->extraInstalled++;
      return 0;
    }
    if (s->installed && s->groupIndex == (unsigned)index && !memcmp(s->gtk, key, 16)) return 0;
    bool isGtkRekey = s->installed > 0;
    memcpy(s->gtk, key, 16);
    s->groupIndex = (unsigned)index;
    s->groupTxPn = 0;
    s->installed++;
    if (isGtkRekey) apRetireHwCrypto(s);
    if (!s->hwCryptoRetired) s->gtkCamDirty = true;
    return 0;
  }
}

static const uint8_t *apSessionPsk(void *ctx, const uint8_t *address,
                                   const uint8_t *p2p, const uint8_t *previous,
                                   size_t *length, int *vlan) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s; (void)p2p;
  if (length) *length = 32;
  if (vlan) *vlan = 0;
  if (previous || !address) return NULL;
  struct ApSta *sta = apFindSta(s, address);
  if (!sta || sta->bssIndex != c->bssIndex || s->wpa3EntMode) return NULL;
  if (apBssIsOwe(s, c->bssIndex)) return sta->oweDerived ? sta->owePmk : NULL;
  return s->psk;
}

static int apSessionQueue(void *ctx, const uint8_t *address, const uint8_t *data,
                          size_t length, int encrypted) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  struct ApSta *sta = apFindSta(s, address);
  if (!sta || !data || !length || length > sizeof(sta->queued) || s->failure) return -1;
  memcpy(sta->queued, data, length);
  sta->queuedLength = length;
  sta->queuedEncrypted = encrypted != 0;
  s->messages++;
  return 0;
}

static void apSessionEapol(void *ctx, const uint8_t *address,
                           wpa_eapol_variable variable, int value) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  struct ApSta *sta = apFindSta(s, address);
  if (!sta) return;
  if (variable == WPA_EAPOL_authorized) sta->authorized = value != 0 && !s->failure;
  if (s->wpa3EntMode) {
    if (variable == WPA_EAPOL_portValid) sta->authorized = value != 0 && !s->failure;
    if (variable == WPA_EAPOL_keyRun) sta->keyRun = value != 0;
    if (variable == WPA_EAPOL_keyAvailable) sta->keyAvailable = value != 0;
    if (sta->authorized) sta->keyAvailable = false;
  }
}

static int apSessionForEachSta(void *ctx, int (*cb)(struct wpa_state_machine *sm, void *cb_ctx),
                               void *cb_ctx) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (!s->stas[i].inUse || !s->stas[i].sm || s->stas[i].bssIndex != c->bssIndex) continue;
    int r = cb(s->stas[i].sm, cb_ctx);
    if (r) return r;
  }
  return 0;
}

static int apSessionGetSeqnum(void *ctx, const uint8_t *addr, int idx, uint8_t *seq) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  uint64_t pn = 0;
  if (!addr || is_broadcast_ether_addr(addr)) {
    // wpa_auth requests GN (GTK, 1or2) and GN_igtk (IGTK, 4or5) sequence numbers here.
    if (c->bssIndex == 1) {
      if (idx == 4 || idx == 5) pn = s->extraIgtkIpn[idx - 4];
      else if ((unsigned)idx == s->extraGroupIndex) pn = s->extraGroupTxPn;
    } else {
      if (idx == 4 || idx == 5) pn = s->igtkIpn[idx - 4];
      else if ((unsigned)idx == s->groupIndex) pn = s->groupTxPn;
    }
  } else {
    struct ApSta *sta = apFindSta(s, addr);
    if (sta) pn = sta->txPn;
  }
  for (unsigned i = 0; i < 6; i++) seq[i] = (uint8_t)(pn >> (8 * i));
  return 0;
}

static void apSessionDisconnect(void *ctx, const uint8_t *addr, uint16_t reason) {
  struct ApAuthCtx *c = ctx;
  struct ApSession *s = c->s;
  struct ApSta *sta = apFindSta(s, addr);
  if (!sta) return;
  sta->authorized = false;
  sta->disconnectPending = true;
  sta->disconnectReason = reason ? reason : 2;
}

// AP-side IEEE 802.11w CCMP protection for unicast robust management frames (AP -> PMF STA).
// Input is the plaintext 24B header + body (no FCS); output is a TX buffer with 40B descriptor.
// Byte layout is identical to ccmpMgmtDecrypt's expectations on the station side.
static size_t apMgmtProtect(struct ApSta *sta, const uint8_t *mgmtNoFcs, size_t mgmtLen,
                            uint8_t buffer[4096], unsigned channel, unsigned queue) {
  if (!sta || !sta->pmfActive || sta->pairwise != 2 || !mgmtNoFcs || mgmtLen < 26 ||
      mgmtLen > 3900 || sta->mgmtTxPn >= UINT64_C(0xffffffffffff)) return 0;
  uint64_t pn = ++sta->mgmtTxPn;
  memset(buffer, 0, 80);
  uint8_t *frame = buffer + 40;
  memcpy(frame, mgmtNoFcs, 24);
  frame[1] = (uint8_t)((frame[1] & 0xc7) | 0x40); // Protected bit.
  uint8_t *iv = frame + 24;
  iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[2] = 0; iv[3] = 0x20; // Pairwise keyid 0 + ExtIV.
  for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
  uint8_t aad[22], nonce[13];
  aad[0] = frame[0];
  aad[1] = (uint8_t)((frame[1] & 0xc7) | 0x40);
  memcpy(aad + 2, frame + 4, 18); // A1, A2, A3
  aad[20] = frame[22] & 0x0f; aad[21] = 0;
  nonce[0] = 0x10; // Management frame flag (IEEE 802.11-2020 12.5.3.3.4).
  memcpy(nonce + 1, frame + 10, 6); // A2 (TA)
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8 * i));
  size_t bodyLen = mgmtLen - 24;
  if (ccm(true, sta->ptk, nonce, aad, sizeof(aad), mgmtNoFcs + 24, bodyLen, iv + 8, iv + 8 + bodyLen))
    return 0;
  txDescriptor(buffer, 24 + 16 + bodyLen, channel, queue);
  return 40 + 24 + 16 + bodyLen;
}

// Decrypt a CCMP-protected robust management frame from a PMF-active STA (frame retains 4B FCS).
// Writes plaintext 24B header (Protected cleared) + body + 4B dummy FCS into out; returns total
// length including FCS, or 0 when unprotected, forged or a replay (mgmtRxPn is monotonic).
static size_t apMgmtUnprotect(struct ApSta *sta, const uint8_t *frame, size_t length,
                              uint8_t out[4096]) {
  if (!sta || !sta->pmfActive || sta->pairwise != 2 || !frame || length < 46 || length > 4096 ||
      (frame[0] & 0x0c) != 0 || !(frame[1] & 0x40)) return 0;
  const uint8_t *iv = frame + 24;
  if (iv[2] || iv[3] != 0x20) return 0;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  if (pn <= sta->mgmtRxPn) return 0;
  size_t bodyLen = length - 24 - 20;
  if (!bodyLen || 24 + bodyLen + 4 > 4096) return 0;
  uint8_t aad[22], nonce[13], tag[8];
  aad[0] = frame[0];
  aad[1] = (uint8_t)((frame[1] & 0xc7) | 0x40);
  memcpy(aad + 2, frame + 4, 18);
  aad[20] = frame[22] & 0x0f; aad[21] = 0;
  nonce[0] = 0x10;
  memcpy(nonce + 1, frame + 10, 6);
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8 * i));
  memcpy(tag, frame + length - 12, 8);
  memcpy(out, frame, 24);
  out[1] &= (uint8_t)~0x40;
  if (ccm(false, sta->ptk, nonce, aad, sizeof(aad), iv + 8, bodyLen, out + 24, tag)) return 0;
  sta->mgmtRxPn = pn;
  WPA_PUT_LE32(out + 24 + bodyLen, (uint32_t)crc32(0, out, (uInt)(24 + bodyLen)));
  return 24 + bodyLen + 4;
}

// IEEE 802.11w BIP-CMAC-128 for a group-addressed robust management frame (AP -> broadcast).
// Appends the 18B MMIE (EID 76, keyid 4/5, 6B IPN, 8B MIC) to frame (lenNoFcs) and consumes
// one IPN from the active IGTK slot. Layout matches the station's bipVerify().
static size_t apBipProtectBss(struct ApSession *s, uint8_t bssIndex,
                              uint8_t *frame, size_t lenNoFcs, size_t capacity) {
  if (!s || !frame || lenNoFcs < 26 || capacity < 18 || lenNoFcs > capacity - 18) return 0;
  bool extra = bssIndex == 1 && apHasBss1(s);
  bool activeSet = extra ? s->extraIgtkActiveSet : s->igtkActiveSet;
  unsigned slot = extra ? s->extraIgtkActive : s->igtkActive;
  if (!activeSet || slot > 1) return 0;
  bool *setArr = extra ? s->extraIgtkSet : s->igtkSet;
  uint64_t *ipnArr = extra ? s->extraIgtkIpn : s->igtkIpn;
  const uint8_t *key = extra ? s->extraIgtk[slot] : s->igtk[slot];
  if (!setArr[slot] || ipnArr[slot] >= UINT64_C(0xffffffffffff)) return 0;
  uint64_t ipn = ipnArr[slot] + 1;
  uint8_t *mmie = frame + lenNoFcs;
  mmie[0] = 76; mmie[1] = 16; // WLAN_EID_MMIE
  WPA_PUT_LE16(mmie + 2, (uint16_t)(4u + slot));
  for (unsigned i = 0; i < 6; i++) mmie[4 + i] = (uint8_t)(ipn >> (8 * i));
  memset(mmie + 10, 0, 8);
  uint8_t aad[20];
  aad[0] = frame[0];
  aad[1] = (uint8_t)(frame[1] & 0xc7);
  memcpy(aad + 2, frame + 4, 18);
  const uint8_t *addr[2] = {aad, frame + 24};
  size_t len[2] = {sizeof(aad), (lenNoFcs - 24) + 18};
  uint8_t mac[16];
  int macErr = omac1_aes_128_vector(key, 2, addr, len, mac);
  if (!macErr) memcpy(mmie + 10, mac, 8);
  forced_memzero(mac, sizeof(mac));
  if (macErr) return 0;
  ipnArr[slot] = ipn;
  return lenNoFcs + 18;
}

static size_t apBipProtect(struct ApSession *s, uint8_t *frame, size_t lenNoFcs, size_t capacity) {
  return apBipProtectBss(s, 0, frame, lenNoFcs, capacity);
}

// Plaintext Deauth (0xc0) / Disassoc (0xa0) body, 24B header + 2B reason, no FCS.
static size_t apDisconnectRaw(uint8_t *raw, const uint8_t peer[6], const uint8_t bssid[6],
                              uint8_t subtype, uint16_t reason) {
  memset(raw, 0, 26);
  raw[0] = subtype;
  memcpy(raw + 4, peer, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  WPA_PUT_LE16(raw + 24, reason ? reason : 3);
  return 26;
}

// Deauth frame to one station. PMF-active stations get a CCMP-protected frame (needs an active
// PTK); returns the TX buffer length with 40B descriptor, or 0 when it cannot be protected.
static size_t apDeauthToSta(struct ApSession *s, struct ApSta *sta, uint16_t reason,
                            uint8_t buffer[4096]) {
  uint8_t raw[26];
  const uint8_t *bssid = apStaBssid(s, sta);
  size_t rawLen = apDisconnectRaw(raw, sta->mac, bssid, 0xc0, reason);
  if (sta->pmfActive && sta->pairwise == 2)
    return apMgmtProtect(sta, raw, rawLen, buffer, s->ap.channel, 18);
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, rawLen);
  txDescriptor(buffer, rawLen, s->ap.channel, 18);
  return 40 + rawLen;
}

// Broadcast Deauth protected with BIP-CMAC-128 when PMF is enabled (plaintext otherwise).
__attribute__((unused))
static size_t apBroadcastDeauth(struct ApSession *s, uint16_t reason, uint8_t buffer[4096]) {
  uint8_t raw[64];
  memset(raw, 0, sizeof(raw));
  raw[0] = 0xc0;
  memset(raw + 4, 0xff, 6);
  memcpy(raw + 10, s->ap.bssid, 6);
  memcpy(raw + 16, s->ap.bssid, 6);
  WPA_PUT_LE16(raw + 24, reason ? reason : 3);
  size_t rawLen = 26;
  if (s->pmfEnabled) {
    rawLen = apBipProtect(s, raw, rawLen, sizeof(raw));
    if (!rawLen) return 0;
  }
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, rawLen);
  txDescriptor(buffer, rawLen, s->ap.channel, 18);
  return 40 + rawLen;
}

// CCMP-protected SA Query Request (Category 8, Action 0, 2B transaction ID) to a PMF STA.
static size_t apSaQueryRequest(struct ApSession *s, struct ApSta *sta, uint16_t mid,
                               uint8_t buffer[4096]) {
  uint8_t raw[28] = {0};
  const uint8_t *bssid = apStaBssid(s, sta);
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  raw[24] = 8; raw[25] = 0;
  WPA_PUT_LE16(raw + 26, mid);
  return apMgmtProtect(sta, raw, sizeof(raw), buffer, s->ap.channel, 18);
}

// CCMP-protected SA Query Response (Category 8, Action 1) echoing reqPlain[26..27].
static size_t apSaQueryResponse(struct ApSession *s, struct ApSta *sta, const uint8_t *reqPlain,
                                uint8_t buffer[4096]) {
  uint8_t raw[28] = {0};
  const uint8_t *bssid = apStaBssid(s, sta);
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  raw[24] = 8; raw[25] = 1;
  raw[26] = reqPlain[26]; raw[27] = reqPlain[27];
  return apMgmtProtect(sta, raw, sizeof(raw), buffer, s->ap.channel, 18);
}

enum { AP_SA_QUERY_TIMEOUT_MS = 1000 };

static size_t apMaybeStartSaQuery(struct ApSession *s, struct ApSta *sta,
                                  uint64_t now, uint8_t txBuffer[4096]) {
  if (!s || !sta || !sta->pmfActive || sta->pairwise != 2 || !txBuffer || now == UINT64_MAX)
    return 0;
  if (sta->saQueryPending || sta->saQueryTimedOut) return 0;
  if (sta->saQueryAtMs && now >= sta->saQueryAtMs && now - sta->saQueryAtMs < AP_SA_QUERY_TIMEOUT_MS)
    return 0;
  sta->saQueryMid++;
  size_t n = apSaQueryRequest(s, sta, sta->saQueryMid, txBuffer);
  if (n) {
    sta->saQueryAtMs = now;
    sta->saQueryPending = true;
  }
  return n;
}

static bool apSaQueryHandleResponse(struct ApSta *sta, const uint8_t *dec, size_t decLen) {
  if (!sta || !dec || decLen < 28 || dec[0] != 0xd0 || dec[24] != 8 || dec[25] != 1)
    return false;
  if (!sta->saQueryPending || WPA_GET_LE16(dec + 26) != sta->saQueryMid)
    return false;
  sta->saQueryPending = false;
  sta->saQueryTimedOut = false;
  return true;
}

static bool apSaQueryTimedOut(const struct ApSta *sta, uint64_t now) {
  return sta && sta->saQueryPending && now != UINT64_MAX &&
         now >= sta->saQueryAtMs && now - sta->saQueryAtMs >= AP_SA_QUERY_TIMEOUT_MS;
}

static size_t apWriteNeighborIe(uint8_t *out, size_t cap, const struct ApNeighbor *n) {
  if (!out || !n || cap < 15) return 0;
  out[0] = WLAN_EID_NEIGHBOR_REPORT;
  out[1] = 13;
  memcpy(out + 2, n->bssid, 6);
  WPA_PUT_LE32(out + 8, n->bssidInfo);
  out[12] = n->opClass;
  out[13] = n->channel;
  out[14] = n->phyType;
  return 15;
}

// AP 802.11k Neighbor Report Response (Category 5, Action 5) answering Request (Action 4).
// Echoes Dialog Token (byte 26), includes self + configured neighbors, CCMP-protects for PMF STAs.
static size_t apNeighborReportResponse(struct ApSession *s, struct ApSta *sta,
                                       const uint8_t *reqPlain, size_t reqLenNoFcs,
                                       uint8_t buffer[4096]) {
  if (!s || !sta || !sta->inUse || !reqPlain || !buffer || reqLenNoFcs < 27 ||
      reqPlain[0] != 0xd0 || reqPlain[24] != WLAN_ACTION_RADIO_MEASUREMENT ||
      reqPlain[25] != WLAN_RRM_NEIGHBOR_REPORT_REQUEST) return 0;
  const uint8_t *bssid = apStaBssid(s, sta);
  uint8_t raw[256];
  memset(raw, 0, sizeof(raw));
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  raw[24] = WLAN_ACTION_RADIO_MEASUREMENT;
  raw[25] = WLAN_RRM_NEIGHBOR_REPORT_RESPONSE;
  raw[26] = reqPlain[26]; // Dialog Token
  size_t off = 27;
  struct ApNeighbor self = {0};
  memcpy(self.bssid, bssid, 6);
  self.bssidInfo = 0x0000003fu; // Reachable, security/key scope, Spectrum/QoS/APSD/RM
  self.opClass = apOpClassForChannel(s->ap.channel);
  self.channel = s->ap.channel;
  self.phyType = s->ap.vht ? 9 : 7;
  off += apWriteNeighborIe(raw + off, sizeof(raw) - off, &self);
  for (unsigned i = 0; i < s->neighborCount && i < AP_MAX_NEIGHBORS; i++) {
    if (!memcmp(s->neighbors[i].bssid, bssid, 6)) continue;
    size_t n = apWriteNeighborIe(raw + off, sizeof(raw) - off, &s->neighbors[i]);
    if (!n) break;
    off += n;
  }
  if (sta->pmfActive) return apMgmtProtect(sta, raw, off, buffer, s->ap.channel, 18);
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, off);
  txDescriptor(buffer, off, s->ap.channel, 18);
  return 40 + off;
}

// AP 802.11v BSS Transition Management Request (Category 10, Action 7).
// CCMP-protected when the target station negotiated PMF.
__attribute__((unused))
static size_t apBtmRequestFrame(struct ApSession *s, struct ApSta *sta,
                                uint8_t dialogToken, uint8_t mode,
                                uint16_t disassocTimer, uint8_t validityInterval,
                                const struct ApNeighbor *candidates, unsigned candCount,
                                uint8_t buffer[4096]) {
  if (!s || !sta || !sta->inUse || !sta->authorized || !buffer) return 0;
  const uint8_t *bssid = apStaBssid(s, sta);
  uint8_t raw[256];
  memset(raw, 0, sizeof(raw));
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  raw[24] = WLAN_ACTION_WNM;
  raw[25] = WNM_BSS_TRANS_MGMT_REQ;
  raw[26] = dialogToken;
  if (candidates && candCount) mode |= WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED;
  raw[27] = mode;
  WPA_PUT_LE16(raw + 28, disassocTimer);
  raw[30] = validityInterval;
  size_t off = 31;
  if (candidates) {
    for (unsigned i = 0; i < candCount && i < AP_MAX_NEIGHBORS; i++) {
      size_t n = apWriteNeighborIe(raw + off, sizeof(raw) - off, &candidates[i]);
      if (!n) break;
      off += n;
    }
  }
  if (sta->pmfActive) return apMgmtProtect(sta, raw, off, buffer, s->ap.channel, 18);
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, off);
  txDescriptor(buffer, off, s->ap.channel, 18);
  return 40 + off;
}

enum ApDisconnectResult {
  AP_DISCONNECT_IGNORE = 0,    // not a client disconnect for this BSS / forged / replayed
  AP_DISCONNECT_RESET = 1,     // valid disconnect: caller resets the station
  AP_DISCONNECT_SA_QUERY = 2   // unprotected frame from PMF STA: ignored, SA Query queued
};

// Process a client Deauth (0xc0) / Disassoc (0xa0) MPDU (frame retains its 4B FCS).
// A PMF-active station must send a CCMP-protected frame: unprotected ones are ignored per
// IEEE 802.11w and answered with a rate-limited SA Query Request (saQueryBuf/saQueryLen).
static enum ApDisconnectResult apClientDisconnect(struct ApSession *s, struct ApSta *sta,
                                                  const uint8_t *frame, size_t length,
                                                  uint16_t *reasonOut,
                                                  uint8_t *saQueryBuf, size_t *saQueryLen) {
  if (saQueryLen) *saQueryLen = 0;
  if (!s || !sta || !frame || length < 30 || length > 4096) return AP_DISCONNECT_IGNORE;
  if (frame[0] != 0xa0 && frame[0] != 0xc0) return AP_DISCONNECT_IGNORE;
  const uint8_t *bssid = apStaBssid(s, sta);
  if ((frame[1] & 0x87) || (frame[22] & 15) || memcmp(frame + 4, bssid, 6) ||
      memcmp(frame + 16, bssid, 6)) return AP_DISCONNECT_IGNORE;
  bool protectedFrame = (frame[1] & 0x40) != 0;
  uint16_t reason = WPA_GET_LE16(frame + 24);
  if (sta->pmfActive) {
    if (!protectedFrame) {
      if (saQueryBuf && saQueryLen && sta->pairwise == 2) {
        uint64_t now = monotonicMs();
        if (now != UINT64_MAX &&
            (!sta->saQueryAtMs || (now >= sta->saQueryAtMs && now - sta->saQueryAtMs >= 1000))) {
          sta->saQueryMid++;
          size_t n = apSaQueryRequest(s, sta, sta->saQueryMid, saQueryBuf);
          if (n) { *saQueryLen = n; sta->saQueryAtMs = now; }
        }
      }
      return AP_DISCONNECT_SA_QUERY;
    }
    if (sta->pairwise != 2) return AP_DISCONNECT_IGNORE;
    uint8_t dec[4096];
    size_t decLen = apMgmtUnprotect(sta, frame, length, dec);
    if (decLen < 30 || dec[0] != frame[0]) { forced_memzero(dec, sizeof(dec)); return AP_DISCONNECT_IGNORE; }
    reason = WPA_GET_LE16(dec + 24);
    forced_memzero(dec, sizeof(dec));
  } else if (protectedFrame) {
    return AP_DISCONNECT_IGNORE; // Non-PMF station sending a protected disconnect: drop.
  }
  if (reasonOut) *reasonOut = reason ? reason : 3;
  return AP_DISCONNECT_RESET;
}

// Channel Switch Announcement action frame (Category 0 Spectrum Management is a robust
// action category; Action 4), 24B header + 7B body, no FCS: IE 37 (len 3), Mode, New Channel, Count.
static size_t apCsaActionRaw(uint8_t raw[31], const uint8_t peer[6], const uint8_t bssid[6],
                             unsigned channel, unsigned count) {
  memset(raw, 0, 31);
  raw[0] = 0xd0;
  memcpy(raw + 4, peer, 6);
  memcpy(raw + 10, bssid, 6);
  memcpy(raw + 16, bssid, 6);
  raw[24] = 0; // WLAN_CATEGORY_SPECTRUM_MGMT
  raw[25] = 4; // WLAN_ACTION_SPCT_CHL_SWITCH
  raw[26] = AP_CSA_IE_ID;
  raw[27] = 3;
  raw[28] = AP_CSA_MODE;
  raw[29] = (uint8_t)channel;
  raw[30] = (uint8_t)(count > 255 ? 255 : count);
  return 31;
}

// CSA action frame to one associated station: CCMP-protected when the STA negotiated PMF.
static size_t apCsaActionFrame(struct ApSession *s, struct ApSta *sta, unsigned channel,
                               unsigned count, uint8_t buffer[4096]) {
  if (!s || !sta || !buffer) return 0;
  uint8_t raw[31];
  size_t rawLen = apCsaActionRaw(raw, sta->mac, apStaBssid(s, sta), channel, count);
  if (sta->pmfActive) return apMgmtProtect(sta, raw, rawLen, buffer, s->ap.channel, 18);
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, rawLen);
  txDescriptor(buffer, rawLen, s->ap.channel, 18);
  return 40 + rawLen;
}

// Group-addressed CSA action frame: BIP-CMAC-128 protected when PMF is enabled.
static size_t apCsaBroadcastFrame(struct ApSession *s, const uint8_t bssid[6], unsigned channel,
                                  unsigned count, uint8_t buffer[4096]) {
  uint8_t raw[64], bcast[6];
  memset(bcast, 0xff, 6);
  size_t rawLen = apCsaActionRaw(raw, bcast, bssid, channel, count);
  bool isBss1 = apHasBss1(s) && bssid && !memcmp(bssid, apBss1Bssid(s), 6);
  bool pmf = isBss1 ? s->extraPmfEnabled : s->pmfEnabled;
  if (pmf) {
    if (!(isBss1 ? s->extraIgtkActiveSet : s->igtkActiveSet)) return 0;
    rawLen = apBipProtectBss(s, isBss1 ? 1 : 0, raw, rawLen, sizeof(raw));
    if (!rawLen) return 0;
  }
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, rawLen);
  txDescriptor(buffer, rawLen, s->ap.channel, 18);
  return 40 + rawLen;
}

static int apDeriveFtDomain(struct ApSession *s) {
  if (!s) return -1;
  uint8_t digest[32];
  const uint8_t *parts[2] = {s->ap.bssid, s->ap.ssid};
  size_t lens[2] = {6, s->ap.ssidLength};
  if (sha256_vector(2, parts, lens, digest) < 0) return -1;
  memcpy(s->ftMdid, digest, MOBILITY_DOMAIN_ID_LEN);
  forced_memzero(digest, sizeof(digest));
  int n = snprintf((char *)s->ftR0khId, sizeof(s->ftR0khId),
                   "t2u-%02x%02x%02x%02x%02x%02x",
                   s->ap.bssid[0], s->ap.bssid[1], s->ap.bssid[2],
                   s->ap.bssid[3], s->ap.bssid[4], s->ap.bssid[5]);
  if (n <= 0 || (size_t)n > FT_R0KH_ID_MAX_LEN) return -1;
  s->ftR0khIdLen = (size_t)n;
  return 0;
}

static struct ApFtEntry *apFtFindEntry(struct ApSession *s, const uint8_t mac[6]) {
  if (!s || !mac) return NULL;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->ftTable[i].valid && !memcmp(s->ftTable[i].staMac, mac, 6))
      return &s->ftTable[i];
  return NULL;
}

static struct ApFtEntry *apFtAllocEntry(struct ApSession *s, const uint8_t mac[6], uint64_t now) {
  struct ApFtEntry *e = apFtFindEntry(s, mac);
  if (e) { forced_memzero(e, sizeof(*e)); return e; }
  unsigned slot = 0;
  uint64_t oldest = UINT64_MAX;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (!s->ftTable[i].valid) { slot = i; break; }
    if (s->ftTable[i].authAtMs < oldest) { oldest = s->ftTable[i].authAtMs; slot = i; }
  }
  e = &s->ftTable[slot];
  forced_memzero(e, sizeof(*e));
  e->authAtMs = now;
  return e;
}

static int apFtStoreInitial(struct ApSession *s, struct ApSta *sta, int akm,
                            const uint8_t *xxkey, size_t xxkeyLen, bool pmfReq, uint64_t now) {
  if (!s || !s->ftMode || !sta || !xxkey || !xxkeyLen ||
      (akm != WPA_KEY_MGMT_FT_PSK && akm != WPA_KEY_MGMT_FT_SAE))
    return -1;
  struct ApFtEntry *e = apFtAllocEntry(s, sta->mac, now);
  e->akm = akm;
  e->pmfRequested = pmfReq;
  memcpy(e->staMac, sta->mac, 6);
  e->pmkR0Len = 32;
  e->pmkR1Len = 32;
  if (wpa_derive_pmk_r0(xxkey, xxkeyLen, s->ap.ssid, s->ap.ssidLength,
                        s->ftMdid, s->ftR0khId, s->ftR0khIdLen,
                        sta->mac, e->pmkR0, e->pmkR0Name, akm) < 0 ||
      wpa_derive_pmk_r1(e->pmkR0, e->pmkR0Len, e->pmkR0Name,
                        s->ap.bssid, sta->mac, e->pmkR1, e->pmkR1Name) < 0) {
    forced_memzero(e, sizeof(*e));
    return -1;
  }
  e->authAtMs = now;
  e->valid = true;
  return 0;
}

static size_t apBuildFtIe(uint8_t *out, size_t cap, uint8_t elemCount, bool rsnxeUsed,
                          const uint8_t *mic, const uint8_t anonce[WPA_NONCE_LEN],
                          const uint8_t snonce[WPA_NONCE_LEN],
                          const uint8_t r1khId[FT_R1KH_ID_LEN],
                          const uint8_t *r0khId, size_t r0khIdLen,
                          const uint8_t *gtkSub, size_t gtkSubLen,
                          const uint8_t *igtkSub, size_t igtkSubLen) {
  size_t body = 2u + 16u + 32u + 32u +
                (r1khId ? 2u + FT_R1KH_ID_LEN : 0u) +
                ((r0khId && r0khIdLen) ? 2u + r0khIdLen : 0u) +
                ((gtkSub && gtkSubLen) ? 2u + gtkSubLen : 0u) +
                ((igtkSub && igtkSubLen) ? 2u + igtkSubLen : 0u);
  if (!out || body > 255u || cap < 2u + body) return 0;
  uint8_t *p = out;
  *p++ = WLAN_EID_FAST_BSS_TRANSITION;
  *p++ = (uint8_t)body;
  *p++ = rsnxeUsed ? FTE_MIC_CTRL_RSNXE_USED : 0;
  *p++ = elemCount;
  if (mic) memcpy(p, mic, 16);
  else memset(p, 0, 16);
  p += 16;
  if (anonce) memcpy(p, anonce, 32); else memset(p, 0, 32);
  p += 32;
  if (snonce) memcpy(p, snonce, 32); else memset(p, 0, 32);
  p += 32;
  if (r1khId) {
    *p++ = FTIE_SUBELEM_R1KH_ID;
    *p++ = FT_R1KH_ID_LEN;
    memcpy(p, r1khId, FT_R1KH_ID_LEN);
    p += FT_R1KH_ID_LEN;
  }
  if (r0khId && r0khIdLen) {
    *p++ = FTIE_SUBELEM_R0KH_ID;
    *p++ = (uint8_t)r0khIdLen;
    memcpy(p, r0khId, r0khIdLen);
    p += r0khIdLen;
  }
  if (gtkSub && gtkSubLen) {
    *p++ = FTIE_SUBELEM_GTK;
    *p++ = (uint8_t)gtkSubLen;
    memcpy(p, gtkSub, gtkSubLen);
    p += gtkSubLen;
  }
  if (igtkSub && igtkSubLen) {
    *p++ = FTIE_SUBELEM_IGTK;
    *p++ = (uint8_t)igtkSubLen;
    memcpy(p, igtkSub, igtkSubLen);
    p += igtkSubLen;
  }
  return (size_t)(p - out);
}

// Append MDIE + initial FTIE (via wpa_sm_write_assoc_resp_ies when available so
// sm->assoc_resp_ftie matches EAPOL M2/M3) to an AssocResp TX buffer.
static size_t apAppendInitialFtIes(uint8_t buffer[512], size_t txLen,
                                   const struct ApSession *s, struct ApSta *sta) {
  if (!buffer || !s || !s->ftMode || txLen < 70 || txLen > 512) return txLen;
  size_t frameLen = txLen - 40;
  uint8_t *frame = buffer + 40;
  if (sta && sta->sm) {
    u8 *end = wpa_sm_write_assoc_resp_ies(sta->sm, frame + frameLen, 512 - 40 - frameLen,
                                          WLAN_AUTH_OPEN, NULL, 0, 1, false, 0);
    if (!end) return 0;
    frameLen = (size_t)(end - frame);
  } else {
    size_t mdLen = ftAppendMdie(frame + frameLen, 512 - 40 - frameLen, s->ftMdid, 0);
    if (!mdLen) return 0;
    frameLen += mdLen;
    size_t ftLen = apBuildFtIe(frame + frameLen, 512 - 40 - frameLen, 0, false,
                               NULL, NULL, NULL, s->ap.bssid, s->ftR0khId, s->ftR0khIdLen,
                               NULL, 0, NULL, 0);
    if (!ftLen) return 0;
    frameLen += ftLen;
  }
  txDescriptor(buffer, frameLen, s->ap.channel, 18);
  return 40 + frameLen;
}

static int apFtCheckNoDupIes(const uint8_t *ies, size_t iesLen) {
  bool seenMdie = false, seenFtie = false;
  for (size_t p = 0; p < iesLen;) {
    if (iesLen - p < 2) return -1;
    uint8_t id = ies[p], n = ies[p + 1];
    if (n > iesLen - p - 2) return -1;
    if (id == WLAN_EID_MOBILITY_DOMAIN) {
      if (seenMdie || n != FT_MDIE_BODY_LEN) return -1;
      seenMdie = true;
    } else if (id == WLAN_EID_FAST_BSS_TRANSITION) {
      if (seenFtie || n < sizeof(struct rsn_ftie)) return -1;
      seenFtie = true;
    }
    p += (size_t)n + 2;
  }
  return (seenMdie || seenFtie) ? 1 : 0;
}

static size_t apFtBuildAuthResp(const struct ApSession *s, const uint8_t peer[6],
                                uint16_t status, const uint8_t *ies, size_t iesLen,
                                uint8_t txBuffer[512]) {
  if (!s || !peer || !txBuffer || 30 + iesLen > 512 - 40) return 0;
  memset(txBuffer, 0, 512);
  uint8_t *f = txBuffer + 40;
  f[0] = 0xb0;
  memcpy(f + 4, peer, 6);
  memcpy(f + 10, s->ap.bssid, 6);
  memcpy(f + 16, s->ap.bssid, 6);
  WPA_PUT_LE16(f + 24, WLAN_AUTH_FT);
  WPA_PUT_LE16(f + 26, 2);
  WPA_PUT_LE16(f + 28, status);
  if (ies && iesLen) memcpy(f + 30, ies, iesLen);
  txDescriptor(txBuffer, 30 + iesLen, s->ap.channel, 18);
  return 40 + 30 + iesLen;
}

// Over-the-Air IEEE 802.11r FT Authentication Request (alg=2, seq=1 -> seq=2).
static bool apOpenAuthBlocked(const struct ApSta *sta);
static size_t apHandleFtAuth(struct ApSession *s, const uint8_t *frame, size_t lenNoFcs,
                             uint8_t txBuffer[512]) {
  if (!s || !frame || !txBuffer || lenNoFcs < 30 || frame[0] != 0xb0) return 0;
  if (memcmp(frame + 4, s->ap.bssid, 6) || memcmp(frame + 16, s->ap.bssid, 6)) return 0;
  if (WPA_GET_LE16(frame + 24) != WLAN_AUTH_FT || WPA_GET_LE16(frame + 26) != 1 ||
      WPA_GET_LE16(frame + 28) != 0) return 0;
  const uint8_t *peer = frame + 10;
  if (!unicastMac(peer) || !memcmp(peer, s->ap.bssid, 6)) return 0;
  if (!s->ftMode || s->open || s->oweMode || !s->auth)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_AKMP, NULL, 0, txBuffer);
  const uint8_t *ies = frame + 30;
  size_t iesLen = lenNoFcs - 30;
  if (apFtCheckNoDupIes(ies, iesLen) != 1)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_FTE, NULL, 0, txBuffer);
  struct FtParsedIes parsed;
  // Try FT-PSK first if allowed, otherwise FT-SAE (wpa_ft_parse_ies only needs key_mgmt for MIC len).
  int tryAkm = apCfg.wpa3Mode ? WPA_KEY_MGMT_FT_SAE : WPA_KEY_MGMT_FT_PSK;
  if (ftParseFtie(ies, iesLen, tryAkm, &parsed) != 1 || !parsed.rsnLen)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_FTE, NULL, 0, txBuffer);
  if (!parsed.mdie.present || memcmp(parsed.mdie.mdid, s->ftMdid, MOBILITY_DOMAIN_ID_LEN) != 0)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_MDE, NULL, 0, txBuffer);
  if (!parsed.hasFtie || parsed.r0khIdLen != s->ftR0khIdLen ||
      os_memcmp_const(parsed.r0khId, s->ftR0khId, s->ftR0khIdLen) != 0)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_FTE, NULL, 0, txBuffer);
  struct wpa_ie_data rsnData;
  if (wpa_parse_wpa_ie_rsn(parsed.rsn, parsed.rsnLen, &rsnData) != 0 ||
      (rsnData.key_mgmt != WPA_KEY_MGMT_FT_PSK && rsnData.key_mgmt != WPA_KEY_MGMT_FT_SAE))
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_AKMP, NULL, 0, txBuffer);
  if (rsnData.key_mgmt == WPA_KEY_MGMT_FT_PSK && apCfg.wpa3Mode)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_AKMP, NULL, 0, txBuffer);
  if (rsnData.key_mgmt == WPA_KEY_MGMT_FT_SAE && !apCfg.wpa3Mode && !apCfg.transitionMode)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_AKMP, NULL, 0, txBuffer);
  if (rsnData.group_cipher != WPA_CIPHER_CCMP)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_GROUP_CIPHER, NULL, 0, txBuffer);
  if (rsnData.pairwise_cipher != WPA_CIPHER_CCMP)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_PAIRWISE_CIPHER, NULL, 0, txBuffer);
  if (rsnData.mgmt_group_cipher != WPA_CIPHER_AES_128_CMAC)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_CIPHER_OUT_OF_POLICY, NULL, 0, txBuffer);
  if ((rsnData.key_mgmt == WPA_KEY_MGMT_FT_SAE ||
       (s->pmfEnabled && secCfg.pmfMode == PMF_REQUIRED)) &&
      !(rsnData.capabilities & WPA_CAPABILITY_MFPC))
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION, NULL, 0, txBuffer);
  if (rsnData.num_pmkid != 1 || !rsnData.pmkid)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_PMKID, NULL, 0, txBuffer);
  struct ApFtEntry *e = apFtFindEntry(s, peer);
  if (!e || !e->valid || e->akm != rsnData.key_mgmt ||
      os_memcmp_const(rsnData.pmkid, e->pmkR0Name, WPA_PMK_NAME_LEN) != 0)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_INVALID_PMKID, NULL, 0, txBuffer);
  uint64_t now = monotonicMs();
  if (e->authPending && apOpenAuthBlocked(apFindSta(s, peer)) &&
      now != UINT64_MAX && now >= e->authAtMs && now - e->authAtMs < AP_AUTH_TIMEOUT_MS)
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY, NULL, 0, txBuffer);
  uint8_t anonce[WPA_NONCE_LEN], ptkName[WPA_PMK_NAME_LEN];
  struct wpa_ptk ptk;
  if (os_get_random(anonce, sizeof(anonce)) != 0 ||
      wpa_pmk_r1_to_ptk(e->pmkR1, e->pmkR1Len, parsed.snonce, anonce,
                        peer, s->ap.bssid, e->pmkR1Name,
                        &ptk, ptkName, e->akm, WPA_CIPHER_CCMP, 0) < 0) {
    forced_memzero(anonce, sizeof(anonce));
    forced_memzero(&ptk, sizeof(ptk));
    return apFtBuildAuthResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, NULL, 0, txBuffer);
  }
  memcpy(e->anonce, anonce, WPA_NONCE_LEN);
  memcpy(e->snonce, parsed.snonce, WPA_NONCE_LEN);
  memcpy(&e->ptk, &ptk, sizeof(ptk));
  e->pmfRequested = s->pmfEnabled && (rsnData.capabilities & WPA_CAPABILITY_MFPC) != 0;
  e->authPending = true;
  e->ptkValid = true;
  e->authAtMs = monotonicMs();
  forced_memzero(anonce, sizeof(anonce));
  forced_memzero(&ptk, sizeof(ptk));
  unsigned mfp = (e->akm == WPA_KEY_MGMT_FT_SAE || (s->pmfEnabled && secCfg.pmfMode == PMF_REQUIRED))
                   ? 2u : (e->pmfRequested ? 1u : 0u);
  bool apRsnxe = !s->open && (apCfg.wpa3Mode || apCfg.transitionMode);
  uint8_t respIes[256];
  size_t off = 0;
  uint8_t rsnBuf[64];
  size_t rsnLen = ftBuildRsnIe(e->akm, mfp, e->pmkR0Name, false, rsnBuf, NULL, NULL);
  if (!rsnLen || rsnLen > sizeof(respIes) - off) return 0;
  memcpy(respIes + off, rsnBuf, rsnLen); off += rsnLen;
  if (apRsnxe) {
    if (off + 3 > sizeof(respIes)) return 0;
    static const uint8_t rsnxe[3] = {WLAN_EID_RSNX, 1, 0x20};
    memcpy(respIes + off, rsnxe, sizeof(rsnxe)); off += sizeof(rsnxe);
  }
  size_t mdLen = ftAppendMdie(respIes + off, sizeof(respIes) - off, s->ftMdid, 0);
  if (!mdLen) return 0;
  off += mdLen;
  size_t ftLen = apBuildFtIe(respIes + off, sizeof(respIes) - off, 0, false,
                             NULL, e->anonce, e->snonce, s->ap.bssid,
                             s->ftR0khId, s->ftR0khIdLen, NULL, 0, NULL, 0);
  if (!ftLen) return 0;
  off += ftLen;
  return apFtBuildAuthResp(s, peer, WLAN_STATUS_SUCCESS, respIes, off, txBuffer);
}

static size_t apFtBuildReassocResp(const struct ApSession *s, const uint8_t peer[6],
                                   uint16_t status, uint16_t aid,
                                   const uint8_t *extraIes, size_t extraIesLen,
                                   uint8_t txBuffer[512]) {
  if (!s || !peer || !txBuffer || (!status && (!aid || aid > 2007))) return 0;
  memset(txBuffer, 0, 512);
  uint8_t *f = txBuffer + 40;
  f[0] = 0x30; // Reassociation Response
  memcpy(f + 4, peer, 6);
  memcpy(f + 10, s->ap.bssid, 6);
  memcpy(f + 16, s->ap.bssid, 6);
  WPA_PUT_LE16(f + 24, 0x11);
  WPA_PUT_LE16(f + 26, status);
  WPA_PUT_LE16(f + 28, status ? 0 : (uint16_t)(aid | 0xc000));
  size_t off = 30;
  unsigned first = s->ap.rateCount > 8 ? 8 : s->ap.rateCount;
  f[off++] = 1; f[off++] = (uint8_t)first;
  memcpy(f + off, s->ap.rates, first); off += first;
  if (extraIes && extraIesLen) {
    if (off + extraIesLen > 512 - 40) return 0;
    memcpy(f + off, extraIes, extraIesLen);
    off += extraIesLen;
  }
  txDescriptor(txBuffer, off, s->ap.channel, 18);
  return 40 + off;
}

// Over-the-Air IEEE 802.11r FT Reassociation Request (subtype 0x20 -> 0x30).
// Verifies FTIE MIC, installs PTK directly, and wraps GTK (+ IGTK when PMF active) with KEK.
static size_t apHandleFtReassoc(struct ApSession *s, const uint8_t *frame, size_t lenNoFcs,
                                const struct ieee802_11_elems *elems, uint8_t txBuffer[512]) {
  if (!s || !frame || !txBuffer || lenNoFcs < 34 || frame[0] != 0x20) return 0;
  const uint8_t *peer = frame + 10;
  if (!s->ftMode || s->open || s->oweMode || !s->auth || !unicastMac(peer))
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_INVALID_AKMP, 0, NULL, 0, txBuffer);
  uint64_t now = monotonicMs();
  struct ApFtEntry *e = apFtFindEntry(s, peer);
  if (!e || !e->valid || !e->authPending || !e->ptkValid || now == UINT64_MAX ||
      now < e->authAtMs || now - e->authAtMs >= AP_AUTH_TIMEOUT_MS)
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_INVALID_FTE, 0, NULL, 0, txBuffer);
  const uint8_t *ies = frame + 34;
  size_t iesLen = lenNoFcs - 34;
  if (apFtCheckNoDupIes(ies, iesLen) != 1)
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_INVALID_FTE, 0, NULL, 0, txBuffer);
  struct wpa_ft_ies parse;
  if (wpa_ft_parse_ies(ies, iesLen, &parse, e->akm, false) < 0)
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_INVALID_FTE, 0, NULL, 0, txBuffer);
  uint16_t errStatus = 0;
  if (!parse.mdie || parse.mdie_len != FT_MDIE_BODY_LEN ||
      memcmp(parse.mdie, s->ftMdid, MOBILITY_DOMAIN_ID_LEN) != 0)
    errStatus = WLAN_STATUS_INVALID_MDE;
  else if (!parse.ftie || !parse.fte_anonce || !parse.fte_snonce ||
           !parse.fte_mic || parse.fte_mic_len != 16 ||
           !parse.r0kh_id || parse.r0kh_id_len != s->ftR0khIdLen ||
           !parse.r1kh_id || !parse.rsn)
    errStatus = WLAN_STATUS_INVALID_FTE;
  else if (os_memcmp_const(parse.fte_anonce, e->anonce, WPA_NONCE_LEN) != 0 ||
           os_memcmp_const(parse.fte_snonce, e->snonce, WPA_NONCE_LEN) != 0 ||
           os_memcmp_const(parse.r0kh_id, s->ftR0khId, s->ftR0khIdLen) != 0 ||
           os_memcmp_const(parse.r1kh_id, s->ap.bssid, FT_R1KH_ID_LEN) != 0)
    errStatus = WLAN_STATUS_INVALID_FTE;
  else if (!parse.rsn_pmkid ||
           os_memcmp_const(parse.rsn_pmkid, e->pmkR1Name, WPA_PMK_NAME_LEN) != 0)
    errStatus = WLAN_STATUS_INVALID_PMKID;
  else if (parse.fte_elem_count != (size_t)(3u + (parse.rsnxe ? 1u : 0u)))
    errStatus = WLAN_STATUS_INVALID_FTE;
  else {
    struct wpa_ie_data rsnData;
    if (parse.rsn_len < 18 || wpa_parse_wpa_ie_rsn(parse.rsn - 2, parse.rsn_len + 2, &rsnData) != 0 ||
        rsnData.key_mgmt != e->akm)
      errStatus = WLAN_STATUS_INVALID_AKMP;
    else if (rsnData.group_cipher != WPA_CIPHER_CCMP)
      errStatus = WLAN_STATUS_INVALID_GROUP_CIPHER;
    else if (rsnData.pairwise_cipher != WPA_CIPHER_CCMP)
      errStatus = WLAN_STATUS_INVALID_PAIRWISE_CIPHER;
    else if (rsnData.mgmt_group_cipher != WPA_CIPHER_AES_128_CMAC)
      errStatus = WLAN_STATUS_CIPHER_OUT_OF_POLICY;
    else if ((e->akm == WPA_KEY_MGMT_FT_SAE ||
              (s->pmfEnabled && secCfg.pmfMode == PMF_REQUIRED)) &&
             !(rsnData.capabilities & WPA_CAPABILITY_MFPC))
      errStatus = WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION;
    else if (rsnData.num_pmkid != 1 || !rsnData.pmkid ||
             os_memcmp_const(rsnData.pmkid, e->pmkR1Name, WPA_PMK_NAME_LEN) != 0)
      errStatus = WLAN_STATUS_INVALID_PMKID;
    else {
      uint8_t calcMic[16];
      if (wpa_ft_mic(e->akm, e->ptk.kck, e->ptk.kck_len, peer, s->ap.bssid, 5,
                     parse.mdie - 2, parse.mdie_len + 2,
                     parse.ftie - 2, parse.ftie_len + 2,
                     parse.rsn - 2, parse.rsn_len + 2,
                     NULL, 0,
                     parse.rsnxe ? parse.rsnxe - 2 : NULL,
                     parse.rsnxe ? parse.rsnxe_len + 2 : 0,
                     NULL, calcMic) < 0 ||
          os_memcmp_const(calcMic, parse.fte_mic, 16) != 0)
        errStatus = WLAN_STATUS_INVALID_FTE;
      forced_memzero(calcMic, sizeof(calcMic));
    }
  }
  bool reqRsnxeUsed = parse.fte_rsnxe_used;
  (void)reqRsnxeUsed;
  wpa_ft_parse_ies_free(&parse);
  if (errStatus)
    return apFtBuildReassocResp(s, peer, errStatus, 0, NULL, 0, txBuffer);

  // Wrap GTK (and IGTK when PMF active) with KEK before mutating station state.
  bool pmfActive = s->pmfEnabled && (e->pmfRequested || e->akm == WPA_KEY_MGMT_FT_SAE);
  uint8_t gtkSub[35], igtkSub[33];
  size_t gtkSubLen = 0, igtkSubLen = 0;
  if (!s->installed || (s->groupIndex != 1 && s->groupIndex != 2))
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, 0, NULL, 0, txBuffer);
  WPA_PUT_LE16(gtkSub, (uint16_t)(s->groupIndex & 3u));
  gtkSub[2] = 16;
  for (unsigned i = 0; i < 6; i++) gtkSub[3 + i] = (uint8_t)(s->groupTxPn >> (8 * i));
  gtkSub[9] = 0; gtkSub[10] = 0;
  if (aes_wrap(e->ptk.kek, e->ptk.kek_len, 2, s->gtk, gtkSub + 11) != 0) {
    forced_memzero(gtkSub, sizeof(gtkSub));
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, 0, NULL, 0, txBuffer);
  }
  gtkSubLen = sizeof(gtkSub);
  if (pmfActive) {
    if (!s->igtkActiveSet || s->igtkActive > 1 || !s->igtkSet[s->igtkActive]) {
      forced_memzero(gtkSub, sizeof(gtkSub));
      return apFtBuildReassocResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, 0, NULL, 0, txBuffer);
    }
    unsigned slot = s->igtkActive;
    WPA_PUT_LE16(igtkSub, (uint16_t)(4u + slot));
    for (unsigned i = 0; i < 6; i++) igtkSub[2 + i] = (uint8_t)(s->igtkIpn[slot] >> (8 * i));
    igtkSub[8] = 16;
    if (aes_wrap(e->ptk.kek, e->ptk.kek_len, 2, s->igtk[slot], igtkSub + 9) != 0) {
      forced_memzero(gtkSub, sizeof(gtkSub));
      forced_memzero(igtkSub, sizeof(igtkSub));
      return apFtBuildReassocResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, 0, NULL, 0, txBuffer);
    }
    igtkSubLen = sizeof(igtkSub);
  }

  bool apRsnxe = !s->open && (apCfg.wpa3Mode || apCfg.transitionMode);
  uint8_t respIes[320];
  size_t off = 0;
  uint8_t rsnBuf[96], rsnxeBuf[3];
  size_t rsnLen = s->ap.rsnLength, rsnxeLen = 0;
  if (!rsnLen || rsnLen + 20 > sizeof(rsnBuf)) {
    forced_memzero(gtkSub, sizeof(gtkSub)); forced_memzero(igtkSub, sizeof(igtkSub));
    return 0;
  }
  memcpy(rsnBuf, s->ap.rsn, rsnLen);
  if (wpa_insert_pmkid(rsnBuf, &rsnLen, e->pmkR1Name, true) < 0) {
    forced_memzero(gtkSub, sizeof(gtkSub)); forced_memzero(igtkSub, sizeof(igtkSub));
    return 0;
  }
  if (apRsnxe) {
    rsnxeBuf[0] = WLAN_EID_RSNX;
    rsnxeBuf[1] = 1;
    rsnxeBuf[2] = 0x20;
    rsnxeLen = sizeof(rsnxeBuf);
  }
  if (!rsnLen || off + rsnLen > sizeof(respIes)) {
    forced_memzero(gtkSub, sizeof(gtkSub)); forced_memzero(igtkSub, sizeof(igtkSub));
    return 0;
  }
  uint8_t *respRsn = respIes + off;
  memcpy(respRsn, rsnBuf, rsnLen); off += rsnLen;
  uint8_t *respRsnxe = NULL;
  if (rsnxeLen) {
    if (off + rsnxeLen > sizeof(respIes)) {
      forced_memzero(gtkSub, sizeof(gtkSub)); forced_memzero(igtkSub, sizeof(igtkSub));
      return 0;
    }
    respRsnxe = respIes + off;
    memcpy(respRsnxe, rsnxeBuf, rsnxeLen); off += rsnxeLen;
  }
  uint8_t *respMdie = respIes + off;
  size_t mdLen = ftAppendMdie(respMdie, sizeof(respIes) - off, s->ftMdid, 0);
  if (!mdLen) {
    forced_memzero(gtkSub, sizeof(gtkSub)); forced_memzero(igtkSub, sizeof(igtkSub));
    return 0;
  }
  off += mdLen;
  uint8_t elemCount = (uint8_t)(3u + (rsnxeLen ? 1u : 0u));
  uint8_t *respFtie = respIes + off;
  bool outRsnxeUsed = rsnxeLen != 0;
  size_t ftLen = apBuildFtIe(respFtie, sizeof(respIes) - off, elemCount, outRsnxeUsed,
                             NULL, e->anonce, e->snonce, s->ap.bssid,
                             s->ftR0khId, s->ftR0khIdLen,
                             gtkSubLen ? gtkSub : NULL, gtkSubLen,
                             igtkSubLen ? igtkSub : NULL, igtkSubLen);
  forced_memzero(gtkSub, sizeof(gtkSub));
  forced_memzero(igtkSub, sizeof(igtkSub));
  if (!ftLen) return 0;
  off += ftLen;
  uint8_t mic[16];
  if (wpa_ft_mic(e->akm, e->ptk.kck, e->ptk.kck_len, peer, s->ap.bssid, 6,
                 respMdie, mdLen, respFtie, ftLen, respRsn, rsnLen,
                 NULL, 0, respRsnxe, rsnxeLen, NULL, mic) < 0)
    return 0;
  memcpy(respFtie + 4, mic, 16);
  forced_memzero(mic, sizeof(mic));

  struct ApSta *sta = apAllocSta(s, peer, now);
  if (!sta) return apFtBuildReassocResp(s, peer, 17, 0, NULL, 0, txBuffer);
  if (sta->sm) { wpa_auth_sta_deinit(sta->sm); sta->sm = NULL; }
  // Attach an authenticator SM in PTKINITDONE with the FT PTK so wpa_auth's GTK
  // rekey SM (for_each_sta -> wpa_group_update_sta) includes FT-reassociated STAs.
  // Calling wpa_auth_sta_associated() without sm->ft_completed would start a new
  // 4-way handshake and clobber the FT PTK, so initialize the rekey-ready fields
  // directly (mirrors wpa_auth_sta_associated's ft_completed branch).
  struct wpa_authenticator *ftAuth = apStaAuth(s, sta);
  struct wpa_state_machine *ftSm = ftAuth ? wpa_auth_sta_init(ftAuth, peer, NULL) : NULL;
  if (!ftSm) {
    apResetSta(s, sta);
    return apFtBuildReassocResp(s, peer, WLAN_STATUS_UNSPECIFIED_FAILURE, 0, NULL, 0, txBuffer);
  }
  ftSm->PTK = e->ptk;
  ftSm->PTK_valid = true;
  ftSm->pairwise_set = true;
  ftSm->Pair = true;
  ftSm->pairwise = WPA_CIPHER_CCMP;
  ftSm->wpa = WPA_VERSION_WPA2;
  ftSm->wpa_key_mgmt = e->akm;
  ftSm->pmk_len = PMK_LEN;
  ftSm->hash_alg = e->ptk.hash_alg;
  ftSm->mgmt_frame_prot = pmfActive;
  ftSm->wpa_ptk_state = WPA_PTK_PTKINITDONE;
  ftSm->wpa_ptk_group_state = WPA_PTK_GROUP_IDLE;
  ftSm->has_GTK = true;
  ftSm->started = 1;
#ifdef CONFIG_IEEE80211R_AP
  ftSm->ft_completed = 1;
#endif
  sta->sm = ftSm;
  forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
  sta->prevPtkValid = false;
  sta->bssIndex = 0;
  sta->open = false;
  sta->ftInitial = false;
  sta->ftAkm = e->akm;
  sta->wpsActive = false;
  sta->authenticated = true;
  sta->associated = true;
  sta->authorized = true;
  sta->pairwise = 2;
  if (s->hwCryptoActive) apRetireHwCrypto(s);
  memcpy(sta->ptk, e->ptk.tk, 16);
  sta->txPn = 0;
  memset(sta->rxPn, 0, sizeof(sta->rxPn));
  memset(sta->prevRxPn, 0, sizeof(sta->prevRxPn));
  sta->mgmtTxPn = 0;
  sta->mgmtRxPn = 0;
  sta->saQueryAtMs = 0;
  sta->saQueryMid = 0;
  sta->saQueryPending = false;
  sta->saQueryTimedOut = false;
  sta->camDirty = !s->hwCryptoRetired;
  sta->pmfActive = pmfActive;
  sta->authAt = now;
  sta->lastRxMs = now;
  sta->queuedLength = 0;
  sta->queuedEncrypted = false;
  sta->disconnectPending = false;
  sta->sleeping = false;
  sta->psCount = 0;
  sta->psHead = 0;
  s->timDirty = true;
  if (elems) {
    sta->dataRate = apDataRate(elems);
    sta->qos = elems->wmm != NULL || elems->ht_capabilities != NULL;
    sta->ht = elems->ht_capabilities != NULL && elems->ht_capabilities[3] == 0xff;
    sta->htSgi = sta->ht && (WPA_GET_LE16(elems->ht_capabilities) & 0x20) != 0;
    sta->ht40 = sta->ht && (s->ap.ht40 || apCfg.width >= 40) &&
                (WPA_GET_LE16(elems->ht_capabilities) & 0x02) != 0;
    sta->vht = !band24(s->ap.channel) && elems->vht_capabilities != NULL &&
               (WPA_GET_LE16(elems->vht_capabilities + 4) & 3u) != 3u;
    sta->vht80 = sta->vht && (s->ap.vht80 || apCfg.width == 80);
    sta->vhtSgi = sta->vht && (WPA_GET_LE32(elems->vht_capabilities) & 0x20u) != 0;
  }
  e->authPending = false;
  e->ptkValid = false;
  forced_memzero(&e->ptk, sizeof(e->ptk));
  forced_memzero(e->anonce, sizeof(e->anonce));
  forced_memzero(e->snonce, sizeof(e->snonce));
  return apFtBuildReassocResp(s, peer, WLAN_STATUS_SUCCESS, sta->aid, respIes, off, txBuffer);
}

// Wrap a plaintext EAPOL-Packet (88 8e) into an 802.11 Data TX frame (40B descriptor).
static size_t apWpsBuildEapolTx(const struct ApSession *s, const uint8_t peer[6],
                                const uint8_t *eapol, size_t eapolLen, uint8_t buffer[4096]) {
  if (!s || !peer || !eapol || !buffer || eapolLen < 4 || eapolLen > 2048) return 0;
  memset(buffer, 0, 80 + eapolLen);
  uint8_t *frame = buffer + 40;
  frame[0] = 0x08; frame[1] = 0x02;
  memcpy(frame + 4, peer, 6);
  memcpy(frame + 10, s->ap.bssid, 6);
  memcpy(frame + 16, s->ap.bssid, 6);
  static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
  memcpy(frame + 24, snap, sizeof(snap));
  memcpy(frame + 32, eapol, eapolLen);
  txDescriptor(buffer, 32 + eapolLen, s->ap.channel, 0);
  return 72 + eapolLen;
}

static size_t apWpsBuildEapFailure(const struct ApSession *s, const uint8_t peer[6],
                                   uint8_t eapId, uint8_t txBuffer[4096]) {
  uint8_t eapol[8] = {2, 0, 0, 4, 4, eapId, 0, 4};
  return apWpsBuildEapolTx(s, peer, eapol, sizeof(eapol), txBuffer);
}

static size_t apWpsSendIdentityReq(struct ApSession *s, struct ApSta *sta, uint8_t txBuffer[4096]) {
  if (!s || !sta || !s->wpsRegistrar || s->wpsLocked || !sta->wpsActive) return 0;
  uint8_t eapol[64];
  size_t eLen = 0;
  sta->wpsEapId = s->wpsPeerActive ? (uint8_t)(s->wpsPeer.eapId + 1u) : 1u;
  if (s->wpsPeerActive) s->wpsPeer.eapId = sta->wpsEapId;
  if (wpsWrapEapolWscIdentity(WSC_EAP_CODE_REQUEST, sta->wpsEapId, NULL, 0,
                              eapol, sizeof(eapol), &eLen) != 0)
    return 0;
  return apWpsBuildEapolTx(s, sta->mac, eapol, eLen, txBuffer);
}

// Handle incoming EAPOL-Start or EAP-WSC frames for an enrolling STA on an AP WPS Registrar.
// Returns TX frame length in txBuffer (0 if none/done/dropped).
static size_t apWpsHandleEapol(struct ApSession *s, struct ApSta *sta,
                               const uint8_t *frame, size_t lenWithFcs,
                               uint8_t txBuffer[4096]) {
  if (!s || !s->wpsRegistrar || s->wpsLocked || !sta || !sta->wpsActive || !frame || lenWithFcs < 36) return 0;
  const uint8_t *eapol = NULL;
  size_t eapolLen = directionalEapol(frame, lenWithFcs, s->ap.bssid, sta->mac, true, &eapol);
  if (eapolLen < 4 || eapolLen > 2048) return 0;
  uint64_t now = monotonicMs();
  // EAPOL-Start: begin/re-trigger EAP-Request/Identity.
  if (eapol[0] >= 1 && eapol[0] <= 3 && eapol[1] == 1) {
    if (s->wpsPeerActive && memcmp(s->wpsPeer.peerMac, sta->mac, 6) != 0) return 0;
    if (!s->wpsPeerActive) {
      if (!s->hasPassphrase || (!s->wpsPbc && !wpsPinValid(s->wpsPin))) return 0;
      char ssidStr[33];
      memcpy(ssidStr, s->ap.ssid, s->ap.ssidLength);
      ssidStr[s->ap.ssidLength] = '\0';
      if (wpsRegistrarInit(&s->wpsPeer, s->ap.bssid, ssidStr,
                           (const uint8_t *)s->passphrase, strlen(s->passphrase),
                           s->wpsPbc, s->wpsPbc ? NULL : s->wpsPin) != 0)
        return 0;
      memcpy(s->wpsPeer.peerMac, sta->mac, 6);
      s->wpsPeerActive = true;
      sta->wpsAtMs = now;
    }
    return apWpsSendIdentityReq(s, sta, txBuffer);
  }
  struct EapWscFrame wf;
  if (wpsUnwrapEapolWsc(eapol, eapolLen, &wf) != 0 || wf.eapCode != WSC_EAP_CODE_RESPONSE)
    return 0;
  if (wf.isIdentity) {
    if (wf.payloadLen != WSC_ID_ENROLLEE_LEN ||
        memcmp(wf.payload, WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN) != 0)
      return 0;
    if (sta->wpsEapId && wf.eapId != sta->wpsEapId) return 0;
    if (s->wpsPeerActive && memcmp(s->wpsPeer.peerMac, sta->mac, 6) != 0) return 0;
    if (!s->wpsPeerActive) {
      if (!s->hasPassphrase || (!s->wpsPbc && !wpsPinValid(s->wpsPin))) return 0;
      char ssidStr[33];
      memcpy(ssidStr, s->ap.ssid, s->ap.ssidLength);
      ssidStr[s->ap.ssidLength] = '\0';
      if (wpsRegistrarInit(&s->wpsPeer, s->ap.bssid, ssidStr,
                           (const uint8_t *)s->passphrase, strlen(s->passphrase),
                           s->wpsPbc, s->wpsPbc ? NULL : s->wpsPin) != 0)
        return 0;
      memcpy(s->wpsPeer.peerMac, sta->mac, 6);
      s->wpsPeerActive = true;
      sta->wpsAtMs = now;
    }
    s->wpsPeer.eapId = wf.eapId;
    sta->wpsEapId = wf.eapId;
  } else {
    if (!s->wpsPeerActive || memcmp(s->wpsPeer.peerMac, sta->mac, 6) != 0) return 0;
    if (wf.eapId != s->wpsPeer.eapId) return 0;
  }
  sta->lastRxMs = now;
  int pr = wpsProcessFrame(&s->wpsPeer, eapol, eapolLen);
  if (pr != 0 || s->wpsPeer.failed) {
    apWpsDisableRegistrar(s, true);
    sta->wpsActive = false;
    return apWpsBuildEapFailure(s, sta->mac, wf.eapId, txBuffer);
  }
  if (s->wpsPeer.done) {
    s->wpsCompleted = true;
    apWpsDisableRegistrar(s, true);
    sta->wpsActive = false;
    return apWpsBuildEapFailure(s, sta->mac, wf.eapId, txBuffer);
  }
  uint8_t outEapol[2048];
  size_t outLen = 0;
  if (wpsNextFrame(&s->wpsPeer, outEapol, sizeof(outEapol), &outLen) != 1) {
    apWpsDisableRegistrar(s, true);
    sta->wpsActive = false;
    return apWpsBuildEapFailure(s, sta->mac, wf.eapId, txBuffer);
  }
  sta->wpsEapId = s->wpsPeer.eapId;
  size_t txLen = apWpsBuildEapolTx(s, sta->mac, outEapol, outLen, txBuffer);
  forced_memzero(outEapol, outLen);
  if (s->wpsPeer.failed) {
    apWpsDisableRegistrar(s, true);
    sta->wpsActive = false;
  }
  return txLen;
}

// Answer Public Action GAS Initial Request (Cat 4, Action 10) for ANQP IDs 257/258/263/268.
static size_t apAnqpHandleGasReq(const struct ApSession *s, const uint8_t *frame, size_t lenNoFcs,
                                 uint8_t txBuffer[4096]) {
  if (!s || !s->anqpDomain[0] || !frame || !txBuffer || lenNoFcs < 33) return 0;
  if (frame[0] != 0xd0 || (frame[1] & 0x44) || (WPA_GET_LE16(frame + 22) & 0x0f)) return 0;
  const uint8_t *targetBssid = s->ap.bssid;
  if (memcmp(frame + 4, s->ap.bssid, 6) || memcmp(frame + 16, s->ap.bssid, 6)) {
    if (!apHasOweTransBss(s) ||
        memcmp(frame + 4, s->oweTransBssid, 6) ||
        memcmp(frame + 16, s->oweTransBssid, 6))
      return 0;
    targetBssid = s->oweTransBssid;
  }
  const uint8_t *peer = frame + 10;
  if (!unicastMac(peer) || !memcmp(peer, s->ap.bssid, 6) || !memcmp(peer, targetBssid, 6)) return 0;
  if (frame[24] != WLAN_ACTION_PUBLIC || frame[25] != WLAN_PA_GAS_INITIAL_REQ) return 0;
  uint8_t dialogToken = frame[26];
  if (frame[27] != WLAN_EID_ADV_PROTO || frame[28] != 2 || frame[30] != ANQP_ACCESS_NETWORK_QUERY)
    return 0;
  uint16_t queryReqLen = WPA_GET_LE16(frame + 31);
  if (queryReqLen > lenNoFcs - 33) return 0;
  const uint8_t *q = frame + 33;
  bool wantCap = false, wantVenue = false, wantNai = false, wantDomain = false;
  for (size_t off = 0; off < queryReqLen;) {
    if (queryReqLen - off < 4) return 0;
    uint16_t id = WPA_GET_LE16(q + off);
    uint16_t elen = WPA_GET_LE16(q + off + 2);
    off += 4;
    if (elen > queryReqLen - off) return 0;
    if (id == ANQP_QUERY_LIST) {
      if (elen % 2u) return 0;
      for (size_t j = 0; j < elen; j += 2) {
        uint16_t reqId = WPA_GET_LE16(q + off + j);
        if (reqId == ANQP_CAPABILITY_LIST) wantCap = true;
        else if (reqId == ANQP_VENUE_NAME) wantVenue = true;
        else if (reqId == ANQP_NAI_REALM) wantNai = true;
        else if (reqId == ANQP_DOMAIN_NAME) wantDomain = true;
      }
    }
    off += elen;
  }
  size_t domLen = strlen(s->anqpDomain);
  if (!domLen || domLen > 127) return 0;
  uint8_t raw[1024];
  memset(raw, 0, sizeof(raw));
  raw[0] = 0xd0;
  memcpy(raw + 4, peer, 6);
  memcpy(raw + 10, targetBssid, 6);
  memcpy(raw + 16, targetBssid, 6);
  raw[24] = WLAN_ACTION_PUBLIC;
  raw[25] = WLAN_PA_GAS_INITIAL_RESP;
  raw[26] = dialogToken;
  WPA_PUT_LE16(raw + 27, WLAN_STATUS_SUCCESS);
  WPA_PUT_LE16(raw + 29, 0); // Comeback Delay = 0 (immediate response)
  raw[31] = WLAN_EID_ADV_PROTO;
  raw[32] = 2;
  raw[33] = 0x00;
  raw[34] = ANQP_ACCESS_NETWORK_QUERY;
  size_t p = 37;
  if (wantCap && p + 12 <= sizeof(raw)) {
    WPA_PUT_LE16(raw + p, ANQP_CAPABILITY_LIST); p += 2;
    WPA_PUT_LE16(raw + p, 8); p += 2;
    WPA_PUT_LE16(raw + p, ANQP_CAPABILITY_LIST); p += 2;
    WPA_PUT_LE16(raw + p, ANQP_VENUE_NAME); p += 2;
    WPA_PUT_LE16(raw + p, ANQP_NAI_REALM); p += 2;
    WPA_PUT_LE16(raw + p, ANQP_DOMAIN_NAME); p += 2;
  }
  if (wantVenue && p + 4 + 2 + 1 + 3 + domLen <= sizeof(raw)) {
    uint16_t vLen = (uint16_t)(2 + 1 + 3 + domLen);
    WPA_PUT_LE16(raw + p, ANQP_VENUE_NAME); p += 2;
    WPA_PUT_LE16(raw + p, vLen); p += 2;
    raw[p++] = 0; raw[p++] = 0; // Unspecified venue group/type
    raw[p++] = (uint8_t)(3 + domLen);
    memcpy(raw + p, "eng", 3); p += 3;
    memcpy(raw + p, s->anqpDomain, domLen); p += domLen;
  }
  if (wantNai && p + 4 + 2 + 2 + 1 + 1 + domLen + 1 <= sizeof(raw)) {
    uint16_t dataLen = (uint16_t)(1 + 1 + domLen + 1);
    uint16_t nLen = (uint16_t)(2 + 2 + dataLen);
    WPA_PUT_LE16(raw + p, ANQP_NAI_REALM); p += 2;
    WPA_PUT_LE16(raw + p, nLen); p += 2;
    WPA_PUT_LE16(raw + p, 1); p += 2; // 1 NAI Realm tuple
    WPA_PUT_LE16(raw + p, dataLen); p += 2;
    raw[p++] = 0; // UTF-8 / non-RFC4282-expanded
    raw[p++] = (uint8_t)domLen;
    memcpy(raw + p, s->anqpDomain, domLen); p += domLen;
    raw[p++] = 0; // 0 EAP methods listed
  }
  if (wantDomain && p + 4 + 1 + domLen <= sizeof(raw)) {
    WPA_PUT_LE16(raw + p, ANQP_DOMAIN_NAME); p += 2;
    WPA_PUT_LE16(raw + p, (uint16_t)(1 + domLen)); p += 2;
    raw[p++] = (uint8_t)domLen;
    memcpy(raw + p, s->anqpDomain, domLen); p += domLen;
  }
  WPA_PUT_LE16(raw + 35, (uint16_t)(p - 37));
  memset(txBuffer, 0, 80);
  memcpy(txBuffer + 40, raw, p);
  txDescriptor(txBuffer, p, s->ap.channel, 18);
  return 40 + p;
}

static void stopApSession(struct ApSession *s) {
  if (!s) return;
  apWpsStop(s);
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (s->eapStas[i].wrap) t2uEapServerDestroy(s->eapStas[i].wrap);
    if (s->stas[i].sm) wpa_auth_sta_deinit(s->stas[i].sm);
    sae_clear_data(&s->stas[i].sae);
  }
  if (s->eapTlsCtx) { tls_deinit(s->eapTlsCtx); s->eapTlsCtx = NULL; }
  if (s->extraAuth) wpa_deinit(s->extraAuth);
  if (s->auth) wpa_deinit(s->auth);
  forced_memzero(s, sizeof(*s));
}

#include "t2u_ap_eap.h"

static int startApSession(struct ApSession *s, const struct Beacon *ap, const uint8_t pmk[32]) {
  if (!s || !ap || (!ap->open && !apCfg.oweMode && !apCfg.wpa3EntMode && !pmk) || s->auth)
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.openMode && (apCfg.wpa3Mode || apCfg.transitionMode || apCfg.oweMode || apCfg.wpa3EntMode))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.oweMode && (apCfg.wpa3Mode || apCfg.transitionMode || apCfg.wpa3EntMode))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.extraSsid[0] && (hwCryptoCfg.enabled || apCfg.oweTransitionSsid[0]))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.oweTransitionSsid[0] && (hwCryptoCfg.enabled || apCfg.extraSsid[0]))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.ftMode && (apCfg.openMode || apCfg.oweMode || ap->open))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.wpsRegistrar && (apCfg.openMode || apCfg.oweMode || apCfg.wpa3Mode || ap->open ||
                             secCfg.wpa1Mode || !secCfg.hasPassphrase))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.anqpDomain[0] && !apValidAnqpDomain(apCfg.anqpDomain))
    return LIBUSB_ERROR_INVALID_PARAM;
  memset(s, 0, sizeof(*s));
  s->ap = *ap;
  s->ap.hasHt = true;
  s->ap.hasHtOperation = true;
  s->ap.hasWmm = true;
  if (apCfg.width >= 40) s->ap.ht40 = true;
  if (apCfg.width == 80 && !band24(ap->channel)) { s->ap.vht = true; s->ap.vht80 = true; }
  s->open = ap->open && !apCfg.oweMode;
  s->oweMode = apCfg.oweMode;
  s->wdsMode = apCfg.wdsMode;
  s->ftMode = apCfg.ftMode;
  s->wpsRegistrar = apCfg.wpsRegistrar;
  if (apCfg.anqpDomain[0])
    snprintf(s->anqpDomain, sizeof(s->anqpDomain), "%s", apCfg.anqpDomain);
  if (s->oweMode) { s->ap.open = false; s->ap.privacy = true; }
  if (apCfg.oweTransitionSsid[0]) {
    size_t tl = strlen(apCfg.oweTransitionSsid);
    if (tl > 32 || (tl == s->ap.ssidLength && !memcmp(apCfg.oweTransitionSsid, s->ap.ssid, tl)))
      return LIBUSB_ERROR_INVALID_PARAM;
    apDeriveExtraBssid(s->ap.bssid, s->oweTransBssid);
    memcpy(s->oweTransSsid, apCfg.oweTransitionSsid, tl);
    s->oweTransSsidLen = (uint8_t)tl;
  }
  if (apCfg.extraSsid[0]) {
    size_t el = strlen(apCfg.extraSsid);
    if (el > 32 || (el == s->ap.ssidLength && !memcmp(apCfg.extraSsid, s->ap.ssid, el)))
      return LIBUSB_ERROR_INVALID_PARAM;
    apDeriveExtraBssid(s->ap.bssid, s->extraBssid);
    memcpy(s->extraSsid, apCfg.extraSsid, el);
    s->extraSsidLen = (uint8_t)el;
  }
  if (secCfg.hasPassphrase) {
    snprintf(s->passphrase, sizeof(s->passphrase), "%s", secCfg.passphrase);
    s->hasPassphrase = true;
  }
  if (s->ftMode && apDeriveFtDomain(s) != 0) { stopApSession(s); return LIBUSB_ERROR_IO; }
  if (s->wpsRegistrar) {
    s->wpsPbc = !wpsDppCfg.wpsPinSet;
    if (!s->wpsPbc) {
      if (!wpsPinValid(wpsDppCfg.wpsPin)) {
        wpsDppWipeConfig(&wpsDppCfg);
        stopApSession(s);
        return LIBUSB_ERROR_INVALID_PARAM;
      }
      memcpy(s->wpsPin, wpsDppCfg.wpsPin, 9);
    }
    wpsDppWipeConfig(&wpsDppCfg);
    if (os_get_random(s->wpsUuid, sizeof(s->wpsUuid)) != 0) { stopApSession(s); return LIBUSB_ERROR_IO; }
    uint16_t pwId = s->wpsPbc ? DEV_PW_PUSHBUTTON : DEV_PW_DEFAULT;
    uint16_t methods = s->wpsPbc ? WPS_CONFIG_PUSHBUTTON : (WPS_CONFIG_LABEL | WPS_CONFIG_DISPLAY);
    uint8_t bands = band24(s->ap.channel) ? WPS_RF_24GHZ : WPS_RF_50GHZ;
    if (wpsBuildApIe(WPS_STATE_CONFIGURED, true, pwId, methods, s->wpsUuid, bands, "t2u-ap",
                     s->wpsIe, sizeof(s->wpsIe), &s->wpsIeLen) != 0) {
      stopApSession(s); return LIBUSB_ERROR_IO;
    }
  }
  static const struct wpa_auth_callbacks callbacks = {
    .set_key = apSessionKey,
    .get_psk = apSessionPsk,
    .send_eapol = apSessionQueue,
    .set_eapol = apSessionEapol,
    .for_each_sta = apSessionForEachSta,
    .get_seqnum = apSessionGetSeqnum,
    .disconnect = apSessionDisconnect
  };
  static const struct wpa_auth_callbacks entCallbacks = {
    .set_key = apSessionKey,
    .get_psk = apSessionPsk,
    .send_eapol = apSessionQueue,
    .set_eapol = apSessionEapol,
    .get_eapol = apEapGetEapol,
    .get_msk = apEapGetMsk,
    .for_each_sta = apSessionForEachSta,
    .get_seqnum = apSessionGetSeqnum,
    .disconnect = apSessionDisconnect
  };
  const struct wpa_auth_callbacks *activeCallbacks = apCfg.wpa3EntMode ? &entCallbacks : &callbacks;
  s->authCtx[0] = (struct ApAuthCtx){.s = s, .bssIndex = 0};
  s->authCtx[1] = (struct ApAuthCtx){.s = s, .bssIndex = 1};
  struct ApBeaconOpts bopts;
  if (s->open) {
    if (apHasOweTransBss(s)) {
      struct wpa_auth_config oweCfg = {
        .wpa = WPA_PROTO_RSN,
        .wpa_key_mgmt = WPA_KEY_MGMT_OWE,
        .wpa_pairwise = WPA_CIPHER_CCMP,
        .rsn_pairwise = WPA_CIPHER_CCMP,
        .wpa_group = WPA_CIPHER_CCMP,
        .group_mgmt_cipher = WPA_CIPHER_AES_128_CMAC,
        .ieee80211w = MGMT_FRAME_PROTECTION_REQUIRED,
        .wpa_group_rekey = 3600,
        .wpa_strict_rekey = 1,
        .eapol_version = 2,
        .wpa_group_update_count = 4,
        .wpa_pairwise_update_count = 4
      };
      s->extraPmfEnabled = true;
      s->extraAuth = wpa_init(s->oweTransBssid, &oweCfg, activeCallbacks, &s->authCtx[1]);
      if (!s->extraAuth) { stopApSession(s); return LIBUSB_ERROR_NO_MEM; }
      size_t oweIeLen = 0;
      const uint8_t *oweIe = wpa_auth_get_wpa_ie(s->extraAuth, &oweIeLen);
      if (!oweIe || !oweIeLen || oweIeLen > sizeof(s->oweTransRsn) ||
          wpa_init_keys(s->extraAuth) || s->failure) {
        stopApSession(s); return LIBUSB_ERROR_IO;
      }
      memcpy(s->oweTransRsn, oweIe, oweIeLen);
      s->oweTransRsnLen = oweIeLen;
    }
    apBeaconOptsFromSession(s, false, &bopts);
    uint8_t beacon[512];
    static const uint8_t zero[3] = {0};
    if (!apBeaconTimExOpts(beacon, &s->ap, 0, zero, NULL, NULL, &bopts)) {
      stopApSession(s); return LIBUSB_ERROR_IO;
    }
    return 0;
  }
  if (pmk) memcpy(s->psk, pmk, 32);
  int keyMgmt = WPA_KEY_MGMT_PSK;
  enum mfp_options mfpOpt = NO_MGMT_FRAME_PROTECTION;
  bool explicitPmf = secCfg.pmfExplicit && secCfg.pmfMode != PMF_OFF;
  if (apCfg.wpa3EntMode) {
    if (ap->open || apCfg.openMode || apCfg.oweMode || apCfg.wpa3Mode || apCfg.transitionMode ||
        apCfg.ftMode || apCfg.wpsRegistrar || apCfg.extraSsid[0] || apCfg.oweTransitionSsid[0] ||
        secCfg.wpa1Mode || secCfg.wepMode || secCfg.eapMode != EAP_MODE_NONE ||
        (secCfg.pmfExplicit && secCfg.pmfMode != PMF_REQUIRED)) {
      stopApSession(s); return LIBUSB_ERROR_INVALID_PARAM;
    }
    keyMgmt = WPA_KEY_MGMT_IEEE8021X_SHA256;
    mfpOpt = MGMT_FRAME_PROTECTION_REQUIRED;
  } else if (apCfg.oweMode) {
    keyMgmt = WPA_KEY_MGMT_OWE;
    mfpOpt = MGMT_FRAME_PROTECTION_REQUIRED;
  } else if (apCfg.wpa3Mode) {
    keyMgmt = WPA_KEY_MGMT_SAE;
    mfpOpt = MGMT_FRAME_PROTECTION_REQUIRED;
  } else if (apCfg.transitionMode) {
    keyMgmt = WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_SAE;
    mfpOpt = (secCfg.pmfExplicit && secCfg.pmfMode == PMF_REQUIRED)
               ? MGMT_FRAME_PROTECTION_REQUIRED : MGMT_FRAME_PROTECTION_OPTIONAL;
  } else if (explicitPmf) {
    // --pmf optional|required on a WPA2-PSK AP: MFPC (optional) or MFPC|MFPR (required) + BIP-CMAC-128.
    if (secCfg.pmfMode == PMF_REQUIRED) {
      keyMgmt = WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_PSK_SHA256;
      mfpOpt = MGMT_FRAME_PROTECTION_REQUIRED;
    } else {
      mfpOpt = MGMT_FRAME_PROTECTION_OPTIONAL;
    }
  }
  s->pmfEnabled = mfpOpt != NO_MGMT_FRAME_PROTECTION;
  int ftKeyMgmt = 0;
  if (s->ftMode) {
    if (!apCfg.wpa3Mode) ftKeyMgmt |= WPA_KEY_MGMT_FT_PSK;
    if (apCfg.wpa3Mode || apCfg.transitionMode) ftKeyMgmt |= WPA_KEY_MGMT_FT_SAE;
  }
  struct wpa_auth_config config = {
    .wpa = WPA_PROTO_RSN,
    .wpa_key_mgmt = keyMgmt | ftKeyMgmt,
    .wpa_pairwise = WPA_CIPHER_CCMP,
    .rsn_pairwise = WPA_CIPHER_CCMP,
    .wpa_group = WPA_CIPHER_CCMP,
    .group_mgmt_cipher = s->pmfEnabled ? WPA_CIPHER_AES_128_CMAC : 0,
    .ieee80211w = mfpOpt,
    .sae_require_mfp = 1,
    .sae_pwe = SAE_PWE_BOTH,
    .wpa_group_rekey = 3600,
    .wpa_strict_rekey = 1,
    .eapol_version = 2,
    .wpa_group_update_count = 4,
    .wpa_pairwise_update_count = 4,
    .ssid_len = s->ap.ssidLength,
    .r0_key_holder_len = s->ftMode ? s->ftR0khIdLen : 0,
    .r0_key_lifetime = 86400,
    .reassociation_deadline = 1000,
    .ft_psk_generate_local = s->ftMode ? 1 : 0
  };
  memcpy(config.ssid, s->ap.ssid, s->ap.ssidLength);
  if (s->ftMode) {
    memcpy(config.mobility_domain, s->ftMdid, MOBILITY_DOMAIN_ID_LEN);
    memcpy(config.r0_key_holder, s->ftR0khId, s->ftR0khIdLen);
    memcpy(config.r1_key_holder, s->ap.bssid, FT_R1KH_ID_LEN);
  }
  s->auth = wpa_init(ap->bssid, &config, activeCallbacks, &s->authCtx[0]);
  if (!s->auth) { stopApSession(s); return LIBUSB_ERROR_NO_MEM; }
  if (apCfg.wpa3EntMode) {
    s->wpa3EntMode = true;
    s->pmfEnabled = true;
    s->eapServer = apCfg.eapServer;
    s->ap.open = false;
    s->ap.privacy = true;
    if (!s->eapServer.enabled || !t2uEapServerRegisterMethods()) {
      stopApSession(s); return LIBUSB_ERROR_OTHER;
    }
    s->eapTlsCtx = apEapInitTlsCtx(&s->eapServer);
    if (!s->eapTlsCtx) { stopApSession(s); return LIBUSB_ERROR_INVALID_PARAM; }
  }
  if (s->extraSsidLen) {
    struct wpa_auth_config extraCfg = config;
    extraCfg.wpa_key_mgmt = keyMgmt;
    extraCfg.ft_psk_generate_local = 0;
    s->extraPmfEnabled = s->pmfEnabled;
    s->extraAuth = wpa_init(s->extraBssid, &extraCfg, activeCallbacks, &s->authCtx[1]);
    if (!s->extraAuth) { stopApSession(s); return LIBUSB_ERROR_NO_MEM; }
    size_t extraIeLen = 0;
    const uint8_t *extraIe = wpa_auth_get_wpa_ie(s->extraAuth, &extraIeLen);
    if (!extraIe || extraIeLen < 2 || extraIe[0] != WLAN_EID_RSN ||
        (size_t)extraIe[1] + 2u > extraIeLen || (size_t)extraIe[1] + 2u > sizeof(s->extraRsn)) {
      stopApSession(s); return LIBUSB_ERROR_IO;
    }
    size_t extraRsnLen = (size_t)extraIe[1] + 2u;
    memcpy(s->extraRsn, extraIe, extraRsnLen);
    s->extraRsnLen = extraRsnLen;
  }
  size_t length;
  const uint8_t *ie = wpa_auth_get_wpa_ie(s->auth, &length);
  uint8_t beacon[512];
  if (!ie || length < 2 || ie[0] != WLAN_EID_RSN ||
      (size_t)ie[1] + 2u > length || (size_t)ie[1] + 2u > sizeof(s->ap.rsn)) {
    stopApSession(s); return LIBUSB_ERROR_IO;
  }
  // Keep only the RSNE TLV in s->ap.rsn; apAppendHtWmmIes() and apBeaconTimExOpts()
  // emit RSNXE and MDIE once without duplicating wpa_auth's trailing IEs.
  size_t rsnLen = (size_t)ie[1] + 2u;
  memcpy(s->ap.rsn, ie, rsnLen);
  s->ap.rsnLength = (uint16_t)rsnLen;
  apBeaconOptsFromSession(s, false, &bopts);
  static const uint8_t zero[3] = {0};
  if (!apBeaconTimExOpts(beacon, &s->ap, 0, zero, NULL, NULL, &bopts) ||
      wpa_init_keys(s->auth) || (s->extraAuth && wpa_init_keys(s->extraAuth)) || s->failure) {
    stopApSession(s); return LIBUSB_ERROR_IO;
  }
  return 0;
}

// Multi-BSSID / OWE-Transition / FT-Auth / WPS-Assoc aware management request parser.
// Return values: 0=unrelated, 1=open auth, 2=assoc, 3=reassoc, 4=SAE auth, 5=FT auth, -1=invalid.
static int apManagementRequestEx(const struct Beacon *ap, const struct ApBeaconOpts *opts,
                                 const uint8_t *frame, size_t size,
                                 struct ieee802_11_elems *elems, uint8_t *outBssIndex) {
  if (outBssIndex) *outBssIndex = 0;
  if (!ap || !frame || !elems || size < 24)
    return apManagementRequest(ap, frame, size, elems);
  if (frame[0] == 0xb0 && size >= 30 &&
      !memcmp(frame + 4, ap->bssid, 6) && !memcmp(frame + 16, ap->bssid, 6) &&
      !(frame[1] & 0xc7) && !(frame[22] & 15) && unicastMac(frame + 10) &&
      memcmp(frame + 10, ap->bssid, 6) && WPA_GET_LE16(frame + 24) == WLAN_AUTH_FT) {
    memset(elems, 0, sizeof(*elems));
    return (WPA_GET_LE16(frame + 26) == 1 && WPA_GET_LE16(frame + 28) == 0) ? 5 : -1;
  }
  if (opts && opts->hasOweTrans && opts->oweRsnLen &&
      !memcmp(frame + 4, opts->oweTransBssid, 6) && !memcmp(frame + 16, opts->oweTransBssid, 6)) {
    struct Beacon virt = *ap;
    memcpy(virt.bssid, opts->oweTransBssid, 6);
    memcpy(virt.ssid, opts->oweTransSsid, opts->oweTransSsidLen);
    virt.ssidLength = opts->oweTransSsidLen;
    virt.open = false;
    virt.privacy = true;
    int r = apManagementRequest(&virt, frame, size, elems);
    if (r > 0 && outBssIndex) *outBssIndex = 1;
    return r;
  }
  if (opts && opts->hasExtraBss &&
      !memcmp(frame + 4, opts->extraBssid, 6) && !memcmp(frame + 16, opts->extraBssid, 6)) {
    struct Beacon virt = *ap;
    memcpy(virt.bssid, opts->extraBssid, 6);
    memcpy(virt.ssid, opts->extraSsid, opts->extraSsidLen);
    virt.ssidLength = opts->extraSsidLen;
    virt.open = opts->extraOpen;
    int r = apManagementRequest(&virt, frame, size, elems);
    if (r > 0 && outBssIndex) *outBssIndex = 1;
    return r;
  }
  int r = apManagementRequest(ap, frame, size, elems);
  if (r == -1 && opts && opts->hasWps && !ap->open && (frame[0] == 0 || frame[0] == 0x20)) {
    struct Beacon virt = *ap;
    virt.open = true;
    int wr = apManagementRequest(&virt, frame, size, elems);
    size_t ieOff = (frame[0] == 0x20) ? 34u : 28u;
    if ((wr == 2 || wr == 3) && !elems->rsn_ie && size > ieOff) {
      struct WpsBeaconInfo wi;
      if (wpsParseBeaconIe(frame + ieOff, size - ieOff, &wi) == 0 && wi.present)
        return wr;
    }
    memset(elems, 0, sizeof(*elems));
  }
  return r;
}

// Management reply with optional virtual BSSID override and AP OWE DH Parameter IE (Ext 255/32).
static size_t apManagementReplyEx(uint8_t buffer[512], const struct Beacon *ap,
                                  const uint8_t bssidOverride[6], const uint8_t peer[6],
                                  bool association, uint16_t status, uint16_t aid,
                                  const uint8_t oweDhPub[32]) {
  size_t len = apManagementReply(buffer, ap, peer, association, status, aid);
  if (!len) return 0;
  uint8_t *frame = buffer + 40;
  size_t frameLen = len - 40;
  if (bssidOverride) {
    memcpy(frame + 10, bssidOverride, 6);
    memcpy(frame + 16, bssidOverride, 6);
  }
  if (association && !status && oweDhPub) {
    size_t dhLen = oweBuildDhIe(oweDhPub, frame + frameLen, 512 - 40 - frameLen);
    if (!dhLen) return 0;
    frameLen += dhLen;
    txDescriptor(buffer, frameLen, ap->channel, 18);
    len = frameLen + 40;
  }
  return len;
}

// Protect authorized PMF stations from unauthenticated Open Auth resets.
static bool apOpenAuthBlocked(const struct ApSta *sta) {
  return sta && sta->authorized && sta->pmfActive && !sta->saQueryTimedOut;
}

// AP-side WPA3-SAE Group 19 (H&P + H2E) authentication handler.
// Returns reply frame length (in txBuffer with 40B TX desc) or 0 if ignored.
static size_t apHandleSaeAuth(struct ApSession *s, const uint8_t *frame, size_t lenNoFcs,
                              uint8_t bssIndex, uint8_t txBuffer[512]) {
  if (!s || s->open || !s->auth || !s->hasPassphrase ||
      (!apCfg.wpa3Mode && !apCfg.transitionMode) ||
      (bssIndex && (bssIndex != 1 || !s->extraSsidLen)) ||
      !frame || lenNoFcs < 30 || frame[0] != 0xb0) return 0;
  bool extra = (bssIndex == 1 && s->extraSsidLen);
  const uint8_t *bssid = extra ? s->extraBssid : s->ap.bssid;
  const uint8_t *ssid = extra ? s->extraSsid : s->ap.ssid;
  size_t ssidLen = extra ? s->extraSsidLen : s->ap.ssidLength;
  struct wpa_authenticator *bssAuth = (extra && s->extraAuth) ? s->extraAuth : s->auth;
  uint16_t alg = WPA_GET_LE16(frame + 24);
  uint16_t seq = WPA_GET_LE16(frame + 26);
  uint16_t status = WPA_GET_LE16(frame + 28);
  if (alg != 3 || (seq != 1 && seq != 2)) return 0;
  struct ApSta *existing = apFindSta(s, frame + 10);
  if (apOpenAuthBlocked(existing)) return 0;
  uint64_t now = monotonicMs();
  struct ApSta *sta = (seq == 1) ? apAllocSta(s, frame + 10, now) : existing;
  if (!sta) return 0;
  struct wpabuf *resp = wpabuf_alloc(512);
  if (!resp) return 0;
  uint16_t outStatus = 0;
  size_t outLen = 0;
  if (seq == 1) {
    bool h2e = (status == 126); // WLAN_STATUS_SAE_HASH_TO_ELEMENT
    sae_clear_data(&sta->sae);
    int allowedGroups[] = {19, 0};
    const u8 *token = NULL; size_t tokenLen = 0;
    u16 res = sae_parse_commit(&sta->sae, frame + 30, lenNoFcs - 30,
                               &token, &tokenLen, allowedGroups, h2e ? 1 : 0, NULL);
    if (res == 0) {
      int prep = -1;
      if (h2e) {
        struct sae_pt *pt = sae_derive_pt(allowedGroups, ssid, ssidLen,
                                          (const u8 *)s->passphrase, strlen(s->passphrase), NULL, 0);
        if (pt) {
          prep = sae_prepare_commit_pt(&sta->sae, pt, bssid, sta->mac, NULL, NULL);
          sae_deinit_pt(pt);
        }
      } else {
        prep = sae_prepare_commit(bssid, sta->mac,
                                  (const u8 *)s->passphrase, strlen(s->passphrase), &sta->sae);
      }
      if (!prep && !sae_process_commit(&sta->sae)) {
        outStatus = h2e ? 126 : 0;
        sae_write_commit(&sta->sae, resp, NULL, NULL, 0);
        sta->saeUsed = true; sta->saeConfirmed = false;
        if (!sta->authorized) sta->bssIndex = extra ? 1 : 0;
      } else {
        outStatus = 1; // Unspecified failure
      }
    } else {
      outStatus = res;
    }
    size_t bodyLen = wpabuf_len(resp);
    if (30 + bodyLen <= 470) {
      memset(txBuffer, 0, 512);
      uint8_t *f = txBuffer + 40;
      f[0] = 0xb0;
      memcpy(f + 4, sta->mac, 6);
      memcpy(f + 10, bssid, 6);
      memcpy(f + 16, bssid, 6);
      WPA_PUT_LE16(f + 24, 3);
      WPA_PUT_LE16(f + 26, 1);
      WPA_PUT_LE16(f + 28, outStatus);
      if (bodyLen) memcpy(f + 30, wpabuf_head(resp), bodyLen);
      txDescriptor(txBuffer, 30 + bodyLen, s->ap.channel, 18);
      outLen = 40 + 30 + bodyLen;
    }
  } else if (seq == 2 && sta->saeUsed && (extra ? 1 : 0) == sta->bssIndex) {
    if (sae_check_confirm(&sta->sae, frame + 30, lenNoFcs - 30, NULL) == 0) {
      sae_write_confirm(&sta->sae, resp);
      memcpy(sta->saePmkid, sta->sae.pmkid, 16);
      (void)wpa_auth_pmksa_add_sae(bssAuth, sta->mac, sta->sae.pmk, SAE_PMK_LEN,
                                   sta->sae.pmkid, WPA_KEY_MGMT_SAE, false, 0);
      sta->bssIndex = extra ? 1 : 0;
      sta->authenticated = true;
      sta->saeConfirmed = true;
      sta->authAt = now; sta->lastRxMs = now;
      outStatus = 0;
    } else {
      outStatus = 1;
    }
    size_t bodyLen = wpabuf_len(resp);
    if (30 + bodyLen <= 470) {
      memset(txBuffer, 0, 512);
      uint8_t *f = txBuffer + 40;
      f[0] = 0xb0;
      memcpy(f + 4, sta->mac, 6);
      memcpy(f + 10, bssid, 6);
      memcpy(f + 16, bssid, 6);
      WPA_PUT_LE16(f + 24, 3);
      WPA_PUT_LE16(f + 26, 2);
      WPA_PUT_LE16(f + 28, outStatus);
      if (bodyLen) memcpy(f + 30, wpabuf_head(resp), bodyLen);
      txDescriptor(txBuffer, 30 + bodyLen, s->ap.channel, 18);
      outLen = 40 + 30 + bodyLen;
    }
  }
  wpabuf_clear_free(resp);
  return outLen;
}

// Associate/reassociate a station, passing RSN IE, optional RSNXE (critical for iOS!),
// optional virtual bssIndex (0=primary, 1=extra-ssid), and handling OWE DH key derivation.
static int associateApStaEx(struct ApSession *s, const uint8_t peer[6], uint8_t bssIndex,
                            const uint8_t *rsn, size_t rsnLen,
                            const uint8_t *rsnxe, size_t rsnxeLen,
                            const struct ieee802_11_elems *elems,
                            struct ApSta **outSta) {
  bool bssOpen = apBssIsOpen(s, bssIndex);
  bool bssOwe = apBssIsOwe(s, bssIndex);
  bool bssPmf = (bssIndex == 1 && apHasOweTransBss(s)) ? true : (s ? s->pmfEnabled : false);
  bool isWpsAssoc = s && s->wpsRegistrar && !s->wpsLocked && bssIndex == 0 && !bssOpen &&
                    (!rsn || !rsnLen) && elems && elems->wps_ie && elems->wps_ie_len;
  if (!s || (!bssOpen && !isWpsAssoc && (!apStaAuth(s, &(struct ApSta){.bssIndex = bssIndex}) || !rsn || !rsnLen || rsnLen > 257)) ||
      !peer || !unicastMac(peer) || !memcmp(peer, s->ap.bssid, 6) ||
      (apHasBss1(s) && !memcmp(peer, apBss1Bssid(s), 6)) ||
      (bssIndex && (bssIndex != 1 || !apHasBss1(s))) ||
      rsnxeLen > 18 || s->failure)
    return LIBUSB_ERROR_INVALID_PARAM;
  if (bssOwe) {
    if (!elems || !elems->owe_dh || elems->owe_dh_len < 2) return LIBUSB_ERROR_INVALID_PARAM;
    if (elems->owe_dh_len != 34 || WPA_GET_LE16(elems->owe_dh) != OWE_DH_GROUP)
      return WLAN_STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED;
  }
  struct ApSta *existing = apFindSta(s, peer);
  if (existing && apOpenAuthBlocked(existing))
    return WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY;
  if (existing && existing->authenticated && existing->bssIndex != bssIndex)
    return 12;
  uint64_t now = monotonicMs();
  struct ApSta *sta = apAllocSta(s, peer, now);
  if (!sta) return LIBUSB_ERROR_NO_MEM;
  if (s->wpsPeerActive && !memcmp(s->wpsPeer.peerMac, peer, 6)) apWpsStop(s);
  sta->bssIndex = bssIndex;
  sta->ftInitial = false;
  sta->ftAkm = 0;
  sta->wpsActive = false;
  sta->associated = false; sta->authorized = false; sta->pairwise = 0;
  sta->queuedLength = 0; sta->queuedEncrypted = false;
  forced_memzero(sta->ptk, sizeof(sta->ptk));
  forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
  sta->prevPtkValid = false;
  sta->txPn = 0;
  memset(sta->rxPn, 0, sizeof(sta->rxPn));
  memset(sta->prevRxPn, 0, sizeof(sta->prevRxPn));
  sta->mgmtTxPn = 0;
  sta->mgmtRxPn = 0;
  sta->saQueryAtMs = 0;
  sta->saQueryMid = 0;
  sta->saQueryPending = false;
  sta->saQueryTimedOut = false;
  sta->camDirty = true;
  if (sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
    s->camClearMask |= (1u << (sta->aid - 1));
  if (s->wpa3EntMode) {
    struct ApEapSta *es = apEapStaFor(s, sta);
    if (es) {
      if (es->wrap) t2uEapServerDestroy(es->wrap);
      forced_memzero(es, sizeof(*es));
    }
    forced_memzero(sta->eapMsk, sizeof(sta->eapMsk)); sta->eapMskLen = 0;
  }
  if (sta->sm) {
    wpa_auth_sta_deinit(sta->sm);
    sta->sm = NULL;
    forced_memzero(sta->owePub, sizeof(sta->owePub));
    forced_memzero(sta->owePmk, sizeof(sta->owePmk));
    forced_memzero(sta->owePmkid, sizeof(sta->owePmkid));
    sta->oweDerived = false;
    sta->pairwise = 0;
    sta->authorized = false;
    sta->pmfActive = false;
    sta->queuedLength = 0;
    sta->disconnectPending = false;
    sta->sleeping = false;
    sta->psCount = 0;
    sta->psHead = 0;
    s->timDirty = true;
  }
  if (bssOpen) {
    sta->open = true;
    sta->authenticated = true;
    sta->associated = true;
    sta->authorized = true;
    sta->pairwise = 2; // Open network: authorized immediately with plaintext data.
    sta->pmfActive = false;
    sta->authAt = now; sta->lastRxMs = now;
  } else if (isWpsAssoc) {
    sta->open = false;
    sta->wpsActive = true;
    sta->authenticated = true;
    sta->associated = true;
    sta->authorized = false; // Restricted to EAPOL-WSC only until provisioned & reconnected with WPA2.
    sta->pairwise = 0;
    sta->authAt = now; sta->wpsAtMs = now; sta->lastRxMs = now;
  } else {
    struct wpa_authenticator *bssAuth = apStaAuth(s, sta);
    int ftAkm = 0;
    bool ftPmfReq = false;
    if (rsn && rsnLen >= 20) {
      struct wpa_ie_data rd;
      if (wpa_parse_wpa_ie_rsn(rsn, rsnLen, &rd) == 0 &&
          (rd.key_mgmt == WPA_KEY_MGMT_FT_PSK || rd.key_mgmt == WPA_KEY_MGMT_FT_SAE)) {
        if (!s->ftMode || bssIndex != 0) return WLAN_STATUS_INVALID_AKMP;
        if (rd.key_mgmt == WPA_KEY_MGMT_FT_PSK && apCfg.wpa3Mode) return WLAN_STATUS_INVALID_AKMP;
        if (rd.key_mgmt == WPA_KEY_MGMT_FT_SAE &&
            ((!apCfg.wpa3Mode && !apCfg.transitionMode) || !sta->saeConfirmed))
          return WLAN_STATUS_INVALID_AKMP;
        if (rd.key_mgmt == WPA_KEY_MGMT_FT_SAE && !(rd.capabilities & WPA_CAPABILITY_MFPC))
          return WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION;
        if (!elems || !elems->mdie || elems->mdie_len != FT_MDIE_BODY_LEN ||
            memcmp(elems->mdie, s->ftMdid, MOBILITY_DOMAIN_ID_LEN) != 0)
          return WLAN_STATUS_INVALID_MDE;
        ftAkm = rd.key_mgmt;
        ftPmfReq = (rd.capabilities & WPA_CAPABILITY_MFPC) != 0;
      }
    }
    sta->sm = wpa_auth_sta_init(bssAuth, peer, NULL);
    if (!sta->sm) return LIBUSB_ERROR_NO_MEM;
    if (sta->saeConfirmed) wpa_auth_add_sae_pmkid(sta->sm, sta->saePmkid);
    int frequency = (int)channelFrequency(s->ap.channel);
    const uint8_t *mdie = (elems && elems->mdie) ? elems->mdie : NULL;
    size_t mdieLen = mdie ? elems->mdie_len : 0;
    const uint8_t *oweDh = (bssOwe && elems) ? elems->owe_dh : NULL;
    size_t oweDhLen = oweDh ? elems->owe_dh_len : 0;
    int val = wpa_validate_wpa_ie(bssAuth, sta->sm, frequency, rsn, rsnLen,
                                  rsnxe, rsnxeLen, mdie, mdieLen, oweDh, oweDhLen, NULL, false);
    if (val != WPA_IE_OK || s->failure) {
      wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
      if (val == WPA_MGMT_FRAME_PROTECTION_VIOLATION) return WPA_MGMT_FRAME_PROTECTION_VIOLATION;
      if (val == WPA_INVALID_MDIE) return WLAN_STATUS_INVALID_MDE;
      if (val == WPA_INVALID_AKMP) return WLAN_STATUS_INVALID_AKMP;
      return LIBUSB_ERROR_IO;
    }
    if (bssOwe) {
      struct crypto_ecdh *ecdh = crypto_ecdh_init(OWE_DH_GROUP);
      struct wpabuf *pub = ecdh ? crypto_ecdh_get_pubkey(ecdh, 0) : NULL;
      if (pub) pub = wpabuf_zeropad(pub, 32);
      uint8_t apPub[32], pmk[32], pmkid[16];
      int ok = -1;
      if (ecdh && pub && wpabuf_len(pub) == 32) {
        memcpy(apPub, wpabuf_head(pub), 32);
        ok = oweDeriveKeys(ecdh, apPub, oweDh + 2, true, pmk, pmkid);
      }
      if (pub) wpabuf_free(pub);
      if (ecdh) crypto_ecdh_deinit(ecdh);
      if (ok) {
        forced_memzero(apPub, sizeof(apPub));
        forced_memzero(pmk, sizeof(pmk));
        forced_memzero(pmkid, sizeof(pmkid));
        wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
        return LIBUSB_ERROR_IO;
      }
      memcpy(sta->owePub, apPub, 32);
      memcpy(sta->owePmk, pmk, 32);
      memcpy(sta->owePmkid, pmkid, 16);
      sta->oweDerived = true;
      (void)wpa_auth_pmksa_add_sae(bssAuth, sta->mac, pmk, 32, pmkid, WPA_KEY_MGMT_OWE, false, 0);
      struct rsn_pmksa_cache_entry *entry = wpa_auth_pmksa_get(bssAuth, sta->mac, pmkid);
      if (entry) {
        u8 tmpPmk[PMK_LEN_MAX], tmpId[PMKID_LEN];
        size_t tmpLen = 0;
        wpa_auth_pmksa_set_to_sm(entry, sta->sm, bssAuth, tmpId, tmpPmk, &tmpLen);
        forced_memzero(tmpPmk, sizeof(tmpPmk));
        forced_memzero(tmpId, sizeof(tmpId));
      }
      forced_memzero(apPub, sizeof(apPub));
      forced_memzero(pmk, sizeof(pmk));
      forced_memzero(pmkid, sizeof(pmkid));
    }
    if (s->wpa3EntMode) wpa_auth_set_auth_alg(sta->sm, WLAN_AUTH_OPEN);
    if (wpa_auth_sta_associated(bssAuth, sta->sm) || s->failure) {
      wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
      forced_memzero(sta->owePub, sizeof(sta->owePub));
      forced_memzero(sta->owePmk, sizeof(sta->owePmk));
      forced_memzero(sta->owePmkid, sizeof(sta->owePmkid));
      sta->oweDerived = false;
      return LIBUSB_ERROR_IO;
    }
    if (ftAkm) {
      const uint8_t *xxkey = (ftAkm == WPA_KEY_MGMT_FT_SAE) ? sta->sae.pmk : s->psk;
      if (apFtStoreInitial(s, sta, ftAkm, xxkey, 32, ftPmfReq, now) != 0) {
        wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
        return LIBUSB_ERROR_IO;
      }
      sta->ftInitial = true;
      sta->ftAkm = ftAkm;
    }
    sta->open = false;
    memcpy(sta->rsn, rsn, rsnLen); sta->rsnLength = rsnLen;
    if (rsnxe && rsnxeLen) { memcpy(sta->rsnxe, rsnxe, rsnxeLen); sta->rsnxeLength = rsnxeLen; }
    else sta->rsnxeLength = 0;
    // wpa_validate_wpa_ie already rejected MFPR/MFPC/BIP mismatches; record the result.
    sta->pmfActive = bssPmf && wpa_auth_uses_mfp(sta->sm);
    sta->authenticated = true;
    sta->associated = true;
    sta->authAt = now;
    sta->lastRxMs = now;
    if (s->wpa3EntMode) apWpa3EntOnAssociated(s, sta);
  }
  if (elems) {
    sta->dataRate = apDataRate(elems);
    sta->qos = elems->wmm != NULL || elems->ht_capabilities != NULL;
    sta->ht = elems->ht_capabilities != NULL &&
              elems->ht_capabilities[3] == 0xff;
    sta->htSgi = sta->ht && (WPA_GET_LE16(elems->ht_capabilities) & 0x20) != 0;
    sta->ht40 = sta->ht && (s->ap.ht40 || apCfg.width >= 40) &&
                (WPA_GET_LE16(elems->ht_capabilities) & 0x02) != 0;
    sta->vht = !band24(s->ap.channel) && elems->vht_capabilities != NULL &&
               (WPA_GET_LE16(elems->vht_capabilities + 4) & 3u) != 3u;
    sta->vht80 = sta->vht && (s->ap.vht80 || apCfg.width == 80);
    sta->vhtSgi = sta->vht && (WPA_GET_LE32(elems->vht_capabilities) & 0x20u) != 0;
  }
  if (outSta) *outSta = sta;
  return 0;
}

static int associateApSta(struct ApSession *s, const uint8_t peer[6],
                          const uint8_t *rsn, size_t rsnLen,
                          const uint8_t *rsnxe, size_t rsnxeLen,
                          const struct ieee802_11_elems *elems,
                          struct ApSta **outSta) {
  return associateApStaEx(s, peer, 0, rsn, rsnLen, rsnxe, rsnxeLen, elems, outSta);
}

static int associateApSession(struct ApSession *s, const uint8_t peer[6],
                              const uint8_t *rsn, size_t length) {
  return associateApSta(s, peer, rsn, length, NULL, 0, NULL, NULL);
}

static size_t apEncryptEx(struct ApSession *s, const uint8_t source[6],
                          const uint8_t destination[6], const uint8_t *payload,
                          size_t length, uint8_t buffer[4096], bool moreData, bool useHiq,
                          uint8_t bssIndex) {
  if (!s || s->failure || !source || !destination || !payload || !buffer ||
      !unicastMac(source) || !length || length > 4000 ||
      (bssIndex && (bssIndex != 1 || !apHasBss1(s))))
    return 0;
  bool group = is_multicast_ether_addr(destination);
  struct ApSta *sta = NULL;
  if (!group) {
    sta = apFindSta(s, destination);
    if (!sta) return 0;
    bssIndex = sta->bssIndex;
  }
  bool bssOpen = apBssIsOpen(s, bssIndex);
  bool extraGroup = group && bssIndex == 1 && apHasBss1(s);
  unsigned grpIdx = extraGroup ? s->extraGroupIndex : s->groupIndex;
  unsigned grpInst = extraGroup ? s->extraInstalled : s->installed;
  const uint8_t *grpKey = extraGroup ? s->extraGtk : s->gtk;
  const uint8_t *grpBssid = extraGroup ? apBss1Bssid(s) : s->ap.bssid;
  if (group) {
    if (!bssOpen && (!grpInst || (grpIdx != 1 && grpIdx != 2))) return 0;
    bool anyAuth = false;
    for (unsigned i = 0; i < AP_MAX_STAS; i++)
      if (s->stas[i].inUse && s->stas[i].authorized && s->stas[i].bssIndex == bssIndex &&
          (bssOpen || s->stas[i].pairwise == 2)) { anyAuth = true; break; }
    if (!anyAuth) return 0;
  } else {
    if (!sta->authorized || (!bssOpen && sta->pairwise != 2)) return 0;
  }
  bool useQos = !group && sta && sta->qos;
  size_t header = useQos ? 26 : 24;
  memset(buffer, 0, 80);
  uint8_t *frame = buffer + 40;
  frame[0] = useQos ? 0x88 : 0x08;
  frame[1] = (bssOpen ? 0x02 : 0x42) | (moreData ? 0x20 : 0);
  uint16_t seq = 0;
  if (useQos) {
    seq = sta->txSeq[0];
    sta->txSeq[0] = (seq + 1) & 0xfff;
    WPA_PUT_LE16(frame + 22, seq << 4);
    frame[24] = 0;
  }
  memcpy(frame + 4, destination, 6);
  memcpy(frame + 10, sta ? apStaBssid(s, sta) : grpBssid, 6);
  memcpy(frame + 16, source, 6);
  size_t mpduLen = header + length;
  bool hwOffload = !bssOpen && s->hwCryptoActive &&
                   !(group ? (extraGroup || s->gtkCamDirty) : (sta->camDirty || sta->bssIndex != 0));
  if (bssOpen) {
    memcpy(frame + header, payload, length);
  } else {
    uint64_t *counter = group ? (extraGroup ? &s->extraGroupTxPn : &s->groupTxPn) : &sta->txPn;
    if (*counter >= UINT64_C(0xffffffffffff)) return 0;
    uint64_t pn = ++*counter;
    uint8_t *iv = frame + header;
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8);
    iv[3] = (uint8_t)(0x20 | (group ? (grpIdx << 6) : 0));
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
    if (hwOffload) {
      memcpy(iv + 8, payload, length);
      mpduLen = header + 8 + length;
    } else {
      uint8_t aad[24], nonce[13];
      size_t aadLength = ccmpHeader(frame, header, pn, aad, nonce);
      if (!aadLength || ccm(true, group ? grpKey : sta->ptk, nonce, aad, aadLength,
                            payload, length, iv + 8, iv + 8 + length))
        return 0;
      mpduLen = header + 16 + length;
    }
  }
  unsigned qsel = (group && useHiq) ? 17u : 0u;
  txDescriptor(buffer, mpduLen, s->ap.channel, qsel);
  if (hwOffload) WPA_PUT_LE32(buffer + 4, WPA_GET_LE32(buffer + 4) | (3u << 22));
  if (group) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) | (1u << 24));
    if (useHiq) WPA_PUT_LE32(buffer + 4, WPA_GET_LE32(buffer + 4) | (1u << 29));
  } else if (sta->vht && useQos) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(31u << 16)) | (10u << 16));
    WPA_PUT_LE32(buffer + 12, 1u << 8);
    WPA_PUT_LE32(buffer + 16, 0x1f00 | 53u); // VHT 1SS MCS9 (433 Mbps @ 80MHz SGI) with HW fallback
    uint32_t w5 = (sta->vht80 ? 2u : sta->ht40 ? 1u : 0u) << 5;
    if (sta->vhtSgi) w5 |= 1u << 4;
    WPA_PUT_LE32(buffer + 20, w5);
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  } else if (sta->ht && useQos) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    unsigned rid = band24(s->ap.channel) ? (sta->ht40 ? 1u : 3u) : 5u;
    WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(31u << 16)) | (rid << 16));
    WPA_PUT_LE32(buffer + 12, 1u << 8);
    WPA_PUT_LE32(buffer + 16, 0x1f00 | 19u); // HT MCS7 with HW fallback down to legacy
    uint32_t w5 = sta->ht40 ? (1u << 5) : 0u;
    if (sta->htSgi) w5 |= 1u << 4;
    if (w5) WPA_PUT_LE32(buffer + 20, w5);
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  } else if (sta->dataRate) {
    if (useQos) {
      WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
      WPA_PUT_LE32(buffer + 32, 0);
      WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
    }
    WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(31u << 16)) |
                             (band24(s->ap.channel) ? 6u << 16 : 7u << 16));
    WPA_PUT_LE32(buffer + 12, 1u << 8);
    WPA_PUT_LE32(buffer + 16, 0x1f00 | sta->dataRate);
  } else if (useQos) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  }
  txChecksum(buffer);
  return 40 + mpduLen;
}

static size_t apEncrypt(struct ApSession *s, const uint8_t source[6],
                        const uint8_t destination[6], const uint8_t *payload,
                        size_t length, uint8_t buffer[4096]) {
  return apEncryptEx(s, source, destination, payload, length, buffer, false, false, 0);
}

// Emit a WDS 4-address (ToDS=1|FromDS=1) frame with A1=peerRa, A2=BSSID, A3=da, A4=sa.
static size_t apEncryptWds(struct ApSession *s, const uint8_t peerRa[6],
                           const uint8_t sa[6], const uint8_t da[6],
                           const uint8_t *payload, size_t length,
                           uint8_t buffer[4096], bool moreData) {
  if (!s || !s->wdsMode || s->failure || !peerRa || !sa || !da || !payload || !buffer ||
      !unicastMac(peerRa) || !length || length > 3992) return 0;
  struct ApSta *sta = apFindSta(s, peerRa);
  if (!sta || !sta->authorized) return 0;
  bool bssOpen = apBssIsOpen(s, sta->bssIndex);
  if (!bssOpen && sta->pairwise != 2) return 0;
  bool useQos = sta->qos;
  size_t header = useQos ? 32 : 30;
  memset(buffer, 0, 88);
  uint8_t *frame = buffer + 40;
  frame[0] = useQos ? 0x88 : 0x08;
  frame[1] = (bssOpen ? 0x03 : 0x43) | (moreData ? 0x20 : 0); // ToDS=1 | FromDS=1
  memcpy(frame + 4, peerRa, 6);
  memcpy(frame + 10, apStaBssid(s, sta), 6);
  memcpy(frame + 16, da, 6);
  memcpy(frame + 24, sa, 6);
  uint16_t seq = 0;
  if (useQos) {
    seq = sta->txSeq[0];
    sta->txSeq[0] = (seq + 1) & 0xfff;
    WPA_PUT_LE16(frame + 22, seq << 4);
    frame[30] = 0;
    frame[31] = 0;
  }
  size_t mpduLen = header + length;
  bool hwOffload = !bssOpen && s->hwCryptoActive && !sta->camDirty && sta->bssIndex == 0;
  if (bssOpen) {
    memcpy(frame + header, payload, length);
  } else {
    if (sta->txPn >= UINT64_C(0xffffffffffff)) return 0;
    uint64_t pn = ++sta->txPn;
    uint8_t *iv = frame + header;
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[3] = 0x20;
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
    if (hwOffload) {
      memcpy(iv + 8, payload, length);
      mpduLen = header + 8 + length;
    } else {
      uint8_t aad[30], nonce[13];
      size_t aadLength = apCcmpHeader(frame, header, pn, true, aad, nonce);
      if (!aadLength || ccm(true, sta->ptk, nonce, aad, aadLength,
                            payload, length, iv + 8, iv + 8 + length))
        return 0;
      mpduLen = header + 16 + length;
    }
  }
  txDescriptor(buffer, mpduLen, s->ap.channel, 0);
  if (hwOffload) WPA_PUT_LE32(buffer + 4, WPA_GET_LE32(buffer + 4) | (3u << 22));
  if (useQos) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  }
  txChecksum(buffer);
  return 40 + mpduLen;
}

static size_t apStaEapolFrame(struct ApSession *s, struct ApSta *sta, uint8_t buffer[4096]) {
  if (!s || !sta || !sta->sm || s->failure || sta->queuedLength < 4 ||
      sta->queuedLength > sizeof(sta->queued))
    return 0;
  const uint8_t *bssid = apStaBssid(s, sta);
  uint8_t payload[2056] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
  memcpy(payload + 8, sta->queued, sta->queuedLength);
  if (sta->queuedEncrypted) {
    const uint8_t *key = (sta->pairwise == 2) ? sta->ptk :
                         (sta->prevPtkValid ? sta->prevPtk : NULL);
    if (!key || sta->txPn >= UINT64_C(0xffffffffffff)) return 0;
    uint64_t pn = ++sta->txPn;
    memset(buffer, 0, 80);
    uint8_t *frame = buffer + 40, *iv = frame + 24;
    frame[0] = 8; frame[1] = 0x42;
    memcpy(frame + 4, sta->mac, 6);
    memcpy(frame + 10, bssid, 6);
    memcpy(frame + 16, bssid, 6);
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[3] = 0x20;
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
    uint8_t aad[24], nonce[13];
    size_t pLen = 8 + sta->queuedLength;
    size_t aadLength = ccmpHeader(frame, 24, pn, aad, nonce);
    if (!aadLength || ccm(true, key, nonce, aad, aadLength, payload, pLen,
                          iv + 8, iv + 8 + pLen))
      return 0;
    txDescriptor(buffer, 40 + pLen, s->ap.channel, 0);
    return 80 + pLen;
  }
  memset(buffer, 0, 4096);
  uint8_t *frame = buffer + 40;
  frame[0] = 8; frame[1] = 2;
  memcpy(frame + 4, sta->mac, 6);
  memcpy(frame + 10, bssid, 6);
  memcpy(frame + 16, bssid, 6);
  memcpy(frame + 24, payload, 8 + sta->queuedLength);
  txDescriptor(buffer, 32 + sta->queuedLength, s->ap.channel, 0);
  return 72 + sta->queuedLength;
}

static size_t apEapolFrame(struct ApSession *s, uint8_t buffer[4096]) {
  if (!s) return 0;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && s->stas[i].queuedLength)
      return apStaEapolFrame(s, &s->stas[i], buffer);
  return 0;
}

static int receiveApEapol(struct ApSession *s, const uint8_t *frame, size_t length) {
  if (!s || s->failure) return s ? s->failure : 0;
  if (!frame || length < 36) return 0;
  struct ApSta *sta = apFindSta(s, frame + 10);
  if (!sta || !sta->associated) return 0;
  if (frame[1] & 0x40) return 0; // Protected EAPOL is handled after pairwise decryption.
  if (sta->authorized || sta->pairwise == 2) return 0; // Reject plaintext EAPOL once the port/keys are active.
  const uint8_t *payload;
  size_t size = directionalEapol(frame, length, apStaBssid(s, sta), sta->mac, true, &payload);
  if (size < 4 || size > 2048) return 0;
  if (s->wpa3EntMode) {
    uint8_t ebuf[2048];
    memcpy(ebuf, payload, size);
    int er = apWpa3EntHandleEapol(s, sta, ebuf, size);
    forced_memzero(ebuf, sizeof(ebuf));
    if (s->failure) return s->failure;
    if (er < 0) {
      // Per-STA EAP fault: disconnect only this client, never tear down the AP session.
      sta->disconnectPending = true;
      sta->disconnectReason = 23;
      return 1;
    }
    return er;
  }
  if (!sta->sm || !apStaAuth(s, sta)) return 0;
  uint8_t message[2048];
  memcpy(message, payload, size);
  wpa_receive(apStaAuth(s, sta), sta->sm, message, size);
  forced_memzero(message, size);
  return s->failure ? s->failure : 1;
}

// Decrypt 3-address ToDS or (when s->wdsMode) 4-address ToDS|FromDS data frames.
// Outputs effective SA (A4 for WDS, A2 otherwise) and DA (A3) when requested.
static size_t apDecryptWds(struct ApSession *s, const uint8_t *frame, size_t length,
                           bool hwDecrypted, uint8_t plain[4096],
                           struct ApSta **outSta, uint8_t outSa[6], uint8_t outDa[6],
                           bool *eapolHandled) {
  if (outSta) *outSta = NULL;
  if (eapolHandled) *eapolHandled = false;
  if (!s || s->failure || !frame || length < 36) return 0;
  struct ApSta *sta = apFindSta(s, frame + 10);
  if (!sta) return 0;
  bool bssOpen = apBssIsOpen(s, sta->bssIndex);
  if (bssOpen ? !sta->authorized : !sta->pairwise) {
    // Before pairwise keys are active, plaintext EAPOL is handled by receiveApEapol.
    return 0;
  }
  const uint8_t *bssid = apStaBssid(s, sta);
  if (memcmp(frame + 4, bssid, 6)) return 0;
  uint8_t ds = frame[1] & 3;
  bool isWds = (ds == 3);
  if (isWds && !s->wdsMode) return 0;
  if (!isWds && ds != 1) return 0;
  if (frame[1] & 4) return 0;
  size_t header = apDataHeaderLength(frame, length, s->wdsMode);
  if (!header) return 0;
  size_t qosOff = isWds ? 30 : 24;
  if (frame[0] == 0x88 && (frame[qosOff] & 0x80)) return 0; // No A-MSDU
  if (bssOpen) {
    if (frame[1] & 0x40) return 0;
    if (length <= header + 4) return 0;
    size_t size = length - header - 4;
    if (!size || size > 4096) return 0;
    memcpy(plain, frame + header, size);
    if (outSta) *outSta = sta;
    if (outSa) memcpy(outSa, isWds ? frame + 24 : frame + 10, 6);
    if (outDa) memcpy(outDa, frame + 16, 6);
    return size;
  }
  if (length < 44 || !(frame[1] & 0x40)) return 0;
  unsigned tid = frame[0] == 0x88 ? (frame[qosOff] & 15) : 16;
  if (hwDecrypted) {
    if (!s->hwCryptoActive || sta->camDirty || sta->bssIndex != 0) return 0;
    if (length <= header + 12) return 0;
    const uint8_t *iv = frame + header;
    if (iv[2] || iv[3] != 0x20) return 0;
    uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
    for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
    if (sta->pairwise != 2 || pn <= sta->rxPn[tid]) return 0;
    size_t size = length - header - 12; // HW stripped 8B MIC (BIT_APP_MIC=0).
    if (!size || size > 4096) return 0;
    sta->rxPn[tid] = pn;
    memcpy(plain, iv + 8, size);
    if (!isWds && size >= 12 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
        !memcmp(frame + 16, bssid, 6) && sta->sm) {
      if (s->wpa3EntMode) apWpa3EntHandleEapol(s, sta, plain + 8, size - 8);
      else wpa_receive(apStaAuth(s, sta), sta->sm, plain + 8, size - 8);
      if (eapolHandled) *eapolHandled = true;
      return 0;
    }
    if (!sta->authorized) return 0;
    if (outSta) *outSta = sta;
    if (outSa) memcpy(outSa, isWds ? frame + 24 : frame + 10, 6);
    if (outDa) memcpy(outDa, frame + 16, 6);
    return size;
  }
  if (length <= header + 20) return 0;
  const uint8_t *iv = frame + header;
  if (iv[2] || iv[3] != 0x20) return 0;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  size_t size = length - header - 20;
  if (size > 4096) return 0;
  uint8_t aad[30], nonce[13], tag[8];
  size_t aadLength = apCcmpHeader(frame, length, pn, s->wdsMode, aad, nonce);
  if (!aadLength) return 0;
  bool decrypted = false;
  if (sta->pairwise == 2 && pn > sta->rxPn[tid]) {
    memcpy(tag, frame + length - 12, 8);
    if (!ccm(false, sta->ptk, nonce, aad, aadLength, iv + 8, size, plain, tag)) {
      sta->rxPn[tid] = pn;
      decrypted = true;
      if (sta->prevPtkValid) {
        forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
        sta->prevPtkValid = false;
      }
    }
  }
  if (!decrypted && sta->prevPtkValid) {
    uint64_t now = monotonicMs();
    if (now != UINT64_MAX && now >= sta->prevPtkAt && now - sta->prevPtkAt < 10000) {
      if (pn > sta->prevRxPn[tid]) {
        memcpy(tag, frame + length - 12, 8);
        if (!ccm(false, sta->prevPtk, nonce, aad, aadLength, iv + 8, size, plain, tag)) {
          sta->prevRxPn[tid] = pn;
          decrypted = true;
        }
      }
    } else {
      forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
      sta->prevPtkValid = false;
    }
  }
  if (!decrypted) return 0;
  if (outSta) *outSta = sta;
  if (outSa) memcpy(outSa, isWds ? frame + 24 : frame + 10, 6);
  if (outDa) memcpy(outDa, frame + 16, 6);
  if (!isWds && size >= 12 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
      !memcmp(frame + 16, bssid, 6) && sta->sm) {
    uint8_t message[2048];
    size_t eapolLen = size - 8;
    if (eapolLen <= sizeof(message)) {
      memcpy(message, plain + 8, eapolLen);
      if (s->wpa3EntMode) apWpa3EntHandleEapol(s, sta, message, eapolLen);
      else wpa_receive(apStaAuth(s, sta), sta->sm, message, eapolLen);
      forced_memzero(message, eapolLen);
      if (eapolHandled) *eapolHandled = true;
    }
    return 0;
  }
  return sta->authorized ? size : 0;
}

static size_t apDecryptStaEx(struct ApSession *s, const uint8_t *frame, size_t length,
                             bool hwDecrypted, uint8_t plain[4096],
                             struct ApSta **outSta, bool *eapolHandled) {
  return apDecryptWds(s, frame, length, hwDecrypted, plain, outSta, NULL, NULL, eapolHandled);
}

static size_t apDecryptSta(struct ApSession *s, const uint8_t *frame, size_t length,
                           uint8_t plain[4096], struct ApSta **outSta, bool *eapolHandled) {
  return apDecryptStaEx(s, frame, length, false, plain, outSta, eapolHandled);
}

static size_t apDecrypt(struct ApSession *s, const uint8_t *frame, size_t length,
                        uint8_t plain[4096]) {
  return apDecryptSta(s, frame, length, plain, NULL, NULL);
}

static size_t apEthernet(const uint8_t peer[6], const uint8_t destination[6],
                         const uint8_t *plain, size_t length, uint8_t ethernet[1514]) {
  const uint8_t snap[6] = {0xaa, 0xaa, 3, 0, 0, 0};
  if (!unicastMac(peer) || length < 8 || length > 1508 || memcmp(plain, snap, 6)) return 0;
  bool ipv4 = plain[6] == 0x08 && plain[7] == 0x00;
  bool arp  = plain[6] == 0x08 && plain[7] == 0x06;
  bool ipv6 = plain[6] == 0x86 && plain[7] == 0xdd;
  if (!ipv4 && !arp && !ipv6) return 0;
  memcpy(ethernet, destination, 6);
  memcpy(ethernet + 6, peer, 6);
  memcpy(ethernet + 12, plain + 6, length - 6);
  return length + 6;
}

static bool apAllowedEthernetDest(struct ApSession *s, const uint8_t ethernet[14]) {
  bool ipv4 = ethernet[12] == 0x08 && ethernet[13] == 0x00;
  bool arp  = ethernet[12] == 0x08 && ethernet[13] == 0x06;
  bool ipv6 = ethernet[12] == 0x86 && ethernet[13] == 0xdd;
  if (!ipv4 && !arp && !ipv6) return false;
  if (is_broadcast_ether_addr(ethernet)) return ipv4 || arp;
  if (ipv4 && ethernet[0] == 0x01 && ethernet[1] == 0x00 && ethernet[2] == 0x5e && !(ethernet[3] & 0x80))
    return true;
  if (ipv6 && ethernet[0] == 0x33 && ethernet[1] == 0x33) return true;
  struct ApSta *sta = apFindSta(s, ethernet);
  return sta && sta->authorized && sta->pairwise == 2;
}

__attribute__((unused))
static size_t apEthernetReply(struct ApSession *s, const uint8_t *ethernet,
                              size_t length, uint8_t tx[4096]) {
  if (!s || !ethernet || length < 14 || length > 1514 || !unicastMac(ethernet + 6) ||
      !apAllowedEthernetDest(s, ethernet))
    return 0;
  uint8_t plain[1508] = {0xaa, 0xaa, 3, 0, 0, 0};
  memcpy(plain + 6, ethernet + 12, length - 12);
  return apEncrypt(s, ethernet + 6, ethernet, plain, length - 6, tx);
}

#endif // !T2U_AP_RADIO && !T2U_AP_CORE_H

#if defined(T2U_AP_RADIO) && !defined(T2U_AP_RADIO_H)
#define T2U_AP_RADIO_H

static int apShareControlClient(char cmd, const uint8_t mac[6]) {
  if (apShare.control < 0 || !apShare.requested) return 0;
  uint8_t msg[7];
  msg[0] = (uint8_t)cmd;
  memcpy(msg + 1, mac, 6);
  return send(apShare.control, msg, sizeof(msg), 0) == (ssize_t)sizeof(msg) ? 0 : -1;
}

// Passive Automatic Channel Selection: zero TX, reuses surveySnapshot() FA/CCA + beacon count.
static int apAcsSelect(libusb_device_handle *usb, const uint8_t efuse[512], bool is5g,
                       unsigned width, int secondaryDir, unsigned excludeChannel,
                       struct ApAcsStats *bestOut) {
  if (!usb || !efuse || !bestOut) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned cands[8];
  unsigned count = apAcsAllowedChannels(is5g, width, secondaryDir, excludeChannel, efuse, cands);
  if (!count) return LIBUSB_ERROR_NOT_SUPPORTED;
  TRY(writeReg(usb, 0x522, 1, 0xff)); // Keep all TX queues paused during ACS dwell.
  TRY(updateReg(usb, 0x100, 4, 0x30040, 0x40));
  TRY(writeReg(usb, 0x608, 4, 0x90003b2f));
  TRY(writeReg(usb, 0x6a0, 2, 0xffff));
  TRY(writeReg(usb, 0x6a2, 2, 0xffff));
  TRY(writeReg(usb, 0x6a4, 2, 0xffff));
  TRY(aggregateRx(usb));
  struct ApAcsStats stats[8];
  memset(stats, 0, sizeof(stats));
  uint8_t *rxBuf = NULL;
  int result = rxStart(usb);
  for (unsigned i = 0; !result && !interrupted && i < count; i++) {
    unsigned ch = cands[i], l1 = 0;
    result = setRadioChannelDir(usb, efuse, ch, width, secondaryDir, &l1);
    if (result) break;
    struct SurveySample s0 = {0}, s1 = {0};
    bool haveS0 = surveySnapshot(usb, &s0) == 0;
    uint64_t t0 = monotonicMs(), sigSum = 0;
    unsigned sigCnt = 0, bssCount = 0;
    int maxRssi = -120;
    bool hasRssi = false;
    uint8_t seenBss[64][6];
    while (!interrupted) {
      uint64_t now = monotonicMs();
      if (t0 == UINT64_MAX || now == UINT64_MAX || now < t0 || now - t0 >= 250) break;
      int received = 0;
      int r = rxRead(usb, &rxBuf, &received, -1, -1, 50);
      if (r == LIBUSB_ERROR_TIMEOUT) continue;
      if (r < 0) { result = r; break; }
      for (size_t off = 0; off + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + off, (size_t)received - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h || rx.length < 4) continue;
        struct Beacon b;
        if (!decodeBeacon(rx.frame, rx.length, &b)) {
          bool dup = false;
          for (unsigned k = 0; k < bssCount; k++)
            if (!memcmp(seenBss[k], b.bssid, 6)) { dup = true; break; }
          if (!dup && bssCount < 64) {
            memcpy(seenBss[bssCount++], b.bssid, 6);
          }
        }
        if (rx.hasSignal) {
          int dbm = rx.signalDbm < -110 ? -110 : rx.signalDbm > 17 ? 17 : rx.signalDbm;
          sigSum += (uint64_t)(dbm + 120);
          sigCnt++;
          if (!hasRssi || dbm > maxRssi) { hasRssi = true; maxRssi = dbm; }
        }
      }
    }
    if (result) break;
    uint64_t t1 = monotonicMs();
    unsigned dwellMs = (t0 != UINT64_MAX && t1 != UINT64_MAX && t1 >= t0) ? (unsigned)(t1 - t0) : 250u;
    int rssiDbm = 0, noiseDbm = -100;
    bool avgRssiOk = false;
    double faRate = 0;
    if (haveS0 && surveySnapshot(usb, &s1) == 0) {
      surveyCompute(&s0, &s1, dwellMs, sigSum, sigCnt, rssiOffsetDbm,
                    &stats[i].busyPct, &stats[i].faDelta, &stats[i].ccaDelta,
                    &rssiDbm, &avgRssiOk, &noiseDbm, &faRate);
    }
    stats[i].channel = ch;
    stats[i].bssCount = bssCount;
    stats[i].maxRssiDbm = maxRssi;
    stats[i].hasRssi = hasRssi;
    stats[i].noiseDbm = noiseDbm;
    stats[i].score = apAcsScore(&stats[i]);
  }
  result = afterCleanup(result, rxStop());
  if (result) return result;
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  unsigned chosen = 0;
  if (!apAcsPickBest(stats, count, width, secondaryDir, &chosen)) return LIBUSB_ERROR_NOT_SUPPORTED;
  *bestOut = stats[0];
  for (unsigned i = 0; i < count; i++) if (stats[i].channel == chosen) { *bestOut = stats[i]; break; }
  printf("AP ACS choice: channel=%u width=%u band=%s score=%llu busy_pct=%u fa=%u cca=%u bss=%u noise_dbm=%d\n",
         bestOut->channel, width, is5g ? "5g" : "2g",
         (unsigned long long)bestOut->score, bestOut->busyPct,
         bestOut->faDelta, bestOut->ccaDelta, bestOut->bssCount, bestOut->noiseDbm);
  if (jsonOutput) {
    printf("{\"type\":\"acs_choice\",\"channel\":%u,\"width\":%u,\"band\":\"%s\","
           "\"score\":%llu,\"busy_pct\":%u,\"fa\":%u,\"cca\":%u,\"bss_count\":%u,"
           "\"noise_dbm\":%d,\"candidates\":%u}\n",
           bestOut->channel, width, is5g ? "5g" : "2g",
           (unsigned long long)bestOut->score, bestOut->busyPct,
           bestOut->faDelta, bestOut->ccaDelta, bestOut->bssCount, bestOut->noiseDbm, count);
  }
  return 0;
}

// TXAGC byte address for a descriptor rate code (rtw88 rtw88xxa_set_tx_power_index_by_rate).
static unsigned txAgcRegForRate(unsigned rate) {
  unsigned rateIdx = rate & 0xfcu;
  if (rate >= 44) rateIdx -= 0x10; // VHT1SS MCS0..9 -> 0xc3c..0xc45
  return 0xc20 + rateIdx + (rate & 3u);
}

// Program per-rate TX power registers: 0xc20 CCK/OFDM, 0xc2c HT MCS0..7, 0xc3c..0xc45 VHT MCS0..9.
static int apProgramRates(libusb_device_handle *usb, const uint8_t efuse[512],
                          const struct Beacon *profile, unsigned channel, unsigned width) {
  if (!apRatePowersValid(efuse, channel, width)) return LIBUSB_ERROR_NOT_SUPPORTED;
  int cck = band24(channel) ? txPower(efuse, channel, POWER_CCK) : 0;
  int ofdm = txPower(efuse, channel, POWER_OFDM);
  int ht = txPower(efuse, channel, width >= 40 ? POWER_HT40 : POWER_HT20);
  int vht = (width == 80) ? txPower(efuse, channel, POWER_VHT80) : 0;
  int result = 0;
  for (unsigned rate = 0; !result && band24(channel) && rate < 4; rate++) {
    uint32_t actual, index = (uint32_t)ratePower(profile, rate, cck);
    result = writeReg(usb, 0xc20 + rate, 1, index);
    if (!result) result = readReg(usb, 0xc20 + rate, 1, &actual);
    if (!result && actual != index) result = LIBUSB_ERROR_IO;
  }
  if (!result && !band24(channel)) result = writeReg(usb, 0xc20, 4, 0);
  for (unsigned rate = 4; !result && rate < 12; rate++) {
    uint32_t actual, index = (uint32_t)ratePower(profile, rate, ofdm);
    result = writeReg(usb, 0xc20 + rate, 1, index);
    if (!result) result = readReg(usb, 0xc20 + rate, 1, &actual);
    if (!result && actual != index) result = LIBUSB_ERROR_IO;
  }
  for (unsigned mcs = 0; !result && mcs < 8; mcs++) {
    uint32_t actual, index = (uint32_t)ratePower(profile, 12 + mcs, ht);
    result = writeReg(usb, 0xc2c + mcs, 1, index);
    if (!result) result = readReg(usb, 0xc2c + mcs, 1, &actual);
    if (!result && actual != index) result = LIBUSB_ERROR_IO;
  }
  if (!result && width == 80) {
    // VHT 1SS MCS0..9 have their own bank 0xc3c..0xc45 (0xc3c..0xc43 MCS0..7, 0xc44/0xc45 MCS8/9).
    for (unsigned vmcs = 0; !result && vmcs < 10; vmcs++) {
      uint32_t actual, index = (uint32_t)ratePower(profile, 44 + vmcs, vht);
      unsigned reg = txAgcRegForRate(44 + vmcs);
      result = writeReg(usb, (uint16_t)reg, 1, index);
      if (!result) result = readReg(usb, (uint16_t)reg, 1, &actual);
      if (!result && actual != index) {
        fprintf(stderr, "AP VHT power reg 0x%04x readback 0x%x != 0x%x\n", reg, actual, index);
        result = LIBUSB_ERROR_IO;
      }
    }
    if (!result) result = writeReg(usb, 0x44c, 4, 0x10);
    if (!result) result = writeReg(usb, 0x450, 4, 0x003ff000);
  }
  if (!result && usb) (void)phyDmWriteTxPwrTraining(usb, ratePower(profile, 19, ht));
  return result;
}

// Write the full beacon (with TPC, OWE Transition, Multiple BSSID, and optional CSA IE 37)
// into the running beacon template (EP 0x05).
static int beaconWrite(libusb_device_handle *usb, struct ApSession *s, uint8_t dtimCtrl,
                       const uint8_t pvb[3]) {
  if (!s || monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint8_t buffer[552];
  size_t timOff = 0;
  struct ApBeaconOpts bopts;
  apBeaconOptsFromSession(s, false, &bopts);
  size_t length = apBeaconTimExOpts(buffer + 40, &s->ap, dtimCtrl, pvb, &timOff, &s->csa, &bopts);
  if (!length || timOff < 24 || timOff - 24 > 127) return LIBUSB_ERROR_INVALID_PARAM;
  memset(buffer, 0, 40);
  WPA_PUT_LE32(buffer, (uint32_t)length | (40u << 16) | (1u << 26));
  WPA_PUT_LE32(buffer + 4, 16u << 8);
  WPA_PUT_LE32(buffer + 36, 0x80u | ((uint32_t)(timOff - 24) & 0x7fu));
  txChecksum(buffer);
  uint32_t cr = 0, bcn = 0;
  TRY(readReg(usb, 0x101, 1, &cr));
  TRY(readReg(usb, 0x550, 1, &bcn));
  int result = updateReg(usb, 0x208, 4, 0x10000, 0x10000);
  if (!result) result = writeReg(usb, 0x101, 1, cr | 1);
  if (!result) result = writeReg(usb, 0x550, 1, (bcn & ~8u) | 16u);
  if (!result) {
    int sent = 0;
    result = libusb_bulk_transfer(usb, 0x05, buffer, (int)length + 40, &sent, 1000);
    if (!result && sent != (int)length + 40) result = LIBUSB_ERROR_IO;
    if (!result) result = pollReg(usb, 0x208, 4, 0x10000, 0x10000, 200);
  }
  result = afterCleanup(result, writeReg(usb, 0x550, 1, bcn));
  result = afterCleanup(result, writeReg(usb, 0x101, 1, cr));
  if (!result) {
    s->lastTimCtrl = dtimCtrl;
    memcpy(s->lastTimPvb, pvb, 3);
    s->timDirty = false;
    s->wpsBeaconDirty = false;
  }
  return result;
}

static int beaconUploadSession(libusb_device_handle *usb, struct ApSession *s) {
  if (!s || monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint32_t paused = 0, bcn = 0;
  TRY(readReg(usb, 0x522, 1, &paused));
  TRY(readReg(usb, 0x550, 1, &bcn));
  if (paused != 0xff || (bcn & 8)) return LIBUSB_ERROR_ACCESS;
  static const uint8_t zero[3] = {0};
  return beaconWrite(usb, s, 0, zero);
}

// Push a fresh beacon unconditionally (used by the CSA countdown every beacon period).
static int beaconRefresh(libusb_device_handle *usb, struct ApSession *s) {
  uint8_t dtimCtrl = 0, pvb[3] = {0};
  apBuildTimBitmap(s, false, &dtimCtrl, pvb);
  return beaconWrite(usb, s, dtimCtrl, pvb);
}

// Announce the pending channel switch: beacon with IE 37, then a CSA action frame to every
// authorized station (CCMP-protected for PMF stations) and a BIP-protected group copy.
static int apCsaAnnounce(libusb_device_handle *usb, struct ApSession *s, uint8_t txBuffer[4096],
                         unsigned liveChannel) {
  int result = beaconRefresh(usb, s);
  if (result) return result;
  if (s->pmfEnabled) {
    size_t n = apCsaBroadcastFrame(s, s->ap.bssid, s->csa.targetChannel, s->csa.periodsLeft, txBuffer);
    if (n) {
      result = transmitFrame(usb, 0x09, txBuffer, n);
      if (result) return result;
    }
  }
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse || !sta->authorized || (sta->pmfActive && sta->pairwise != 2)) continue;
    size_t n = apCsaActionFrame(s, sta, s->csa.targetChannel, s->csa.periodsLeft, txBuffer);
    if (!n) continue;
    result = transmitFrame(usb, 0x09, txBuffer, n);
    if (result) return result;
  }
  printf("AP CSA: switching channel %u -> %u, count=%u beacon periods\n",
         liveChannel, s->csa.targetChannel, s->csa.periodsLeft);
  if (jsonOutput)
    printf("{\"type\":\"ap_csa\",\"event\":\"announce\",\"from\":%u,\"to\":%u,\"count\":%u}\n",
           liveChannel, s->csa.targetChannel, s->csa.periodsLeft);
  return 0;
}

// Retune the running AP to s->csa.targetChannel after the CSA countdown reached zero.
// Pauses beaconing/TX, switches channel, reprograms power and restarts beacons on the same
// BSSID. Station state and keys are untouched; a station that cannot follow times out as usual.
static int apCsaRetune(libusb_device_handle *usb, const uint8_t efuse[512], struct ApSession *s,
                       unsigned *liveChannel, unsigned width, unsigned *l1Threshold,
                       struct PhyDmState *phyDm) {
  if (!s || !liveChannel || !l1Threshold || !apChannel(s->csa.targetChannel))
    return LIBUSB_ERROR_INVALID_PARAM;
  unsigned target = s->csa.targetChannel;
  if (!apRatePowersValid(efuse, target, width)) return LIBUSB_ERROR_NOT_SUPPORTED;
  unsigned center = target, side = 0;
  if (width > 20 && !capturePlanEx(target, width, apCfg.secondaryDir, &center, &side))
    return LIBUSB_ERROR_INVALID_PARAM;
  int result = beaconStop(usb);
  unsigned newL1 = *l1Threshold;
  if (!result) {
    if (width == 20) result = setChannel(usb, target, efuse);
    else result = setRadioChannelDir(usb, efuse, target, width, apCfg.secondaryDir, &newL1);
  }
  if (!result) result = calibrateChannelRadio(usb, center, width);
  if (!result) forceDfsTxNotice(target);
  if (!result) result = writeReg(usb, 0x51b, 1, band24(target) ? 20 : 9);
  if (!result) result = updateReg(usb, 0x440, 4, 0xfffff, band24(target) ? 0x15f : 0x150);
  if (!result) {
    *liveChannel = target;
    *l1Threshold = newL1;
    s->ap.channel = (uint8_t)target;
    s->ap.hasHt = true; s->ap.hasHtOperation = true; s->ap.hasWmm = true;
    s->ap.ht40 = width >= 40;
    if (width == 80 && !band24(target)) { s->ap.vht = true; s->ap.vht80 = true; }
    else { s->ap.vht = false; s->ap.vht80 = false; }
    // A 2.4 GHz channel cannot carry VHT with this AP; drop stale per-station VHT flags.
    if (band24(target)) {
      for (unsigned i = 0; i < AP_MAX_STAS; i++) {
        struct ApSta *sta = &s->stas[i];
        if (!sta->inUse) continue;
        sta->vht = false; sta->vht80 = false; sta->vhtSgi = false;
      }
    }
    result = apProgramRates(usb, efuse, &s->ap, target, width);
  }
  if (!result) result = beaconUploadSession(usb, s); // Final beacon has no IE 37.
  if (!result) result = beaconStart(usb, &s->ap);
  if (!result) result = writeReg(usb, 0x522, 1, 0); // Release all TX queues.
  if (result) return result;
  s->lastTimCtrl = 0;
  memset(s->lastTimPvb, 0, 3);
  s->timDirty = false;
  if (phyDm) phyDmInit(phyDm, efuse, target, monotonicMs());
  printf("AP CSA: switched to channel %u %s%u\n", target, width == 80 ? "VHT" : "HT", width);
  if (jsonOutput)
    printf("{\"type\":\"ap_csa\",\"event\":\"switched\",\"channel\":%u,\"width\":%u}\n", target, width);
  return 0;
}

static int beaconUpdateTim(libusb_device_handle *usb, struct ApSession *s, bool hasMcast) {
  if (!s || monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint8_t dtimCtrl = 0, pvb[3] = {0};
  apBuildTimBitmap(s, hasMcast, &dtimCtrl, pvb);
  if (!s->csa.active && dtimCtrl == s->lastTimCtrl && !memcmp(pvb, s->lastTimPvb, 3)) {
    s->timDirty = false;
    return 0;
  }
  return beaconWrite(usb, s, dtimCtrl, pvb);
}

static int apTransmitDataBss(libusb_device_handle *usb, struct ApSession *s,
                             const uint8_t source[6], const uint8_t destination[6],
                             const uint8_t *payload, size_t length, uint8_t txBuffer[4096],
                             int bssFilter) {
  if (is_multicast_ether_addr(destination)) {
    uint8_t bssStart = bssFilter >= 0 ? (uint8_t)bssFilter : 0u;
    uint8_t bssEnd = bssFilter >= 0 ? (uint8_t)(bssFilter + 1) : (apHasBss1(s) ? 2u : 1u);
    if (bssStart > 1 || (bssStart == 1 && !apHasBss1(s))) return 0;
    bool sentAny = false, anySleep = false;
    for (uint8_t bss = bssStart; bss < bssEnd; bss++) {
      bool sleep = apAnySleepingBss(s, bss);
      size_t n = apEncryptEx(s, source, destination, payload, length, txBuffer, sleep, sleep, bss);
      if (!n) continue;
      int r = transmitFrame(usb, sleep ? 0x05 : 0x08, txBuffer, n);
      if (r) return r;
      sentAny = true;
      if (sleep) anySleep = true;
    }
    if (sentAny && anySleep) (void)beaconUpdateTim(usb, s, true);
    return 0;
  }
  struct ApSta *sta = apFindSta(s, destination);
  if (!sta || !sta->authorized || (!apBssIsOpen(s, sta->bssIndex) && sta->pairwise != 2)) return 0;
  if (bssFilter >= 0 && sta->bssIndex != (uint8_t)bssFilter) return 0;
  if (sta->sleeping) {
    (void)apPsQueueFrame(s, sta, source, payload, length);
    return beaconUpdateTim(usb, s, false);
  }
  size_t n = apEncryptEx(s, source, destination, payload, length, txBuffer, false, false, sta->bssIndex);
  return n ? transmitFrame(usb, 0x08, txBuffer, n) : 0;
}

static int apTransmitData(libusb_device_handle *usb, struct ApSession *s,
                          const uint8_t source[6], const uint8_t destination[6],
                          const uint8_t *payload, size_t length, uint8_t txBuffer[4096]) {
  return apTransmitDataBss(usb, s, source, destination, payload, length, txBuffer, -1);
}

static int apDrainSleepingSta(libusb_device_handle *usb, struct ApSession *s,
                              struct ApSta *sta, bool singleFrame, uint8_t txBuffer[4096]) {
  struct ApPsFrame item;
  while (sta->psCount && apPsDequeueFrame(s, sta, &item)) {
    bool more = sta->psCount > 0;
    size_t n = apEncryptEx(s, item.source, sta->mac, item.data, item.length, txBuffer, more, false, sta->bssIndex);
    if (n) {
      int r = transmitFrame(usb, 0x08, txBuffer, n);
      if (r) return r;
    }
    if (singleFrame) break;
  }
  if (s->timDirty) return beaconUpdateTim(usb, s, false);
  return 0;
}

static int flushAllApEapol(libusb_device_handle *usb, struct ApSession *s, uint8_t txBuffer[4096]) {
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse) continue;
    if (sta->disconnectPending) {
      size_t dn = apDeauthToSta(s, sta, sta->disconnectReason, txBuffer);
      int r = dn ? transmitFrame(usb, 0x09, txBuffer, dn) : 0;
      if (apShareMode && sta->shareAdded) (void)apShareControlClient('D', sta->mac);
      apResetSta(s, sta);
      if (r) return r;
      continue;
    }
    while (sta->queuedLength || (s->wpa3EntMode && s->eapStas[i].wrap)) {
      if (!sta->queuedLength) {
        struct ApEapSta *es = &s->eapStas[i];
        uint8_t eapBuf[2048];
        size_t eapLen = 0;
        int pr = es->wrap ? t2uEapServerPopTx(es->wrap, eapBuf, sizeof(eapBuf), &eapLen) : 0;
        if (pr <= 0 && s->wpa3EntMode && es->trigger4WayPending) {
          // Only fire 4-way once all queued EAP frames (incl. EAP-Success) are sent.
          es->trigger4WayPending = false;
          apEapTrigger4Way(s, sta);
          if (sta->queuedLength) continue;
          break;
        }
        if (pr <= 0) break;
        size_t el = apEapBuildEapol(sta->queued, sizeof(sta->queued), IEEE802_1X_TYPE_EAP_PACKET, eapBuf, eapLen);
        if (!el) return LIBUSB_ERROR_IO;
        sta->queuedLength = el;
        sta->queuedEncrypted = false;
      }
      size_t length = apStaEapolFrame(s, sta, txBuffer);
      if (!length) {
        // Never abort the AP loop if a stale EAP session lost its state machine.
        forced_memzero(sta->queued, sizeof(sta->queued));
        sta->queuedLength = 0; sta->queuedEncrypted = false;
        if (s->wpa3EntMode) {
          struct ApEapSta *es = &s->eapStas[i];
          if (es->wrap) { t2uEapServerDestroy(es->wrap); es->wrap = NULL; }
          es->active = false;
        }
        break;
      }
      int r = transmitFrame(usb, 0x08, txBuffer, length);
      forced_memzero(sta->queued, sizeof(sta->queued));
      sta->queuedLength = 0;
      sta->queuedEncrypted = false;
      if (r) return r;
      if (!s->wpa3EntMode) break;
    }
  }
  return 0;
}

static int apSyncCam(libusb_device_handle *usb, struct ApSession *s) {
  static bool pmfNoticePrinted;
  if (!usb || !s || !hwCryptoCfg.enabled || s->open) return 0;
  if (s->hwCryptoRetired) {
    // RX decrypt off; TXENC stays on so already queued frames still leave encrypted under the old key.
    if (s->hwRxOffPending) TRY(updateReg(usb, 0x680, 2, 0x08, 0));
    s->hwRxOffPending = false;
    return 0;
  }
  if (!apHwCryptoAllowed(s)) {
    if (s->hwCryptoActive) {
      TRY(camEnableEngine(usb, false));
      TRY(camClearAll(usb));
      s->hwCryptoActive = false;
    }
    if (s->pmfEnabled && !pmfNoticePrinted) {
      pmfNoticePrinted = true;
      fputs("hw-crypto: disabled for PMF AP session (RTL8821AU CAM breaks unicast mgmt nonce); using SW CCMP\n", stderr);
    }
    return 0;
  }
  static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  bool needEnable = s->gtkCamDirty && s->installed && (s->groupIndex == 1 || s->groupIndex == 2);
  for (unsigned i = 0; !needEnable && i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && s->stas[i].camDirty && s->stas[i].pairwise == 2 &&
        s->stas[i].bssIndex == 0)
      needEnable = true;
  if (!s->hwCryptoActive) {
    s->camClearMask = 0;
    if (!needEnable) return 0;
    TRY(camClearAll(usb));
  }
  bool anyClear = s->camClearMask != 0;
  if (!needEnable && !anyClear) {
    for (unsigned i = 0; i < AP_MAX_STAS; i++) {
      if (s->stas[i].inUse && s->stas[i].camDirty && s->stas[i].pairwise != 2) {
        anyClear = true;
        break;
      }
    }
    if (!anyClear) return 0;
  }
  if (anyClear) TRY(txAsyncFlush(usb));
  uint32_t cleared = 0;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (!(s->camClearMask & (1u << i))) continue;
    TRY(camClearEntry(usb, 4u + i));
    s->camClearMask &= ~(1u << i);
    cleared |= (1u << i);
  }
  if (s->gtkCamDirty && s->installed && (s->groupIndex == 1 || s->groupIndex == 2)) {
    if (s->hwCryptoActive) TRY(camClearEntry(usb, s->groupIndex == 1 ? 2u : 1u));
    TRY(camWriteEntry(usb, s->groupIndex, bcast, s->groupIndex, true, s->gtk));
    s->gtkCamDirty = false;
  }
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse || !sta->camDirty) continue;
    unsigned slot = 3u + sta->aid; // Slots 4..19
    if (sta->pairwise != 2) {
      if (s->hwCryptoActive && sta->aid >= 1 && sta->aid <= AP_MAX_STAS &&
          !(cleared & (1u << (sta->aid - 1))))
        TRY(camClearEntry(usb, slot));
      sta->camDirty = false;
      continue;
    }
    if (sta->bssIndex != 0) continue;
    TRY(camWriteEntry(usb, slot, sta->mac, 0, false, sta->ptk));
    sta->camDirty = false;
  }
  if (needEnable || !s->hwCryptoActive) {
    TRY(camEnableEngine(usb, true));
    s->hwCryptoActive = true;
  }
  return 0;
}

static void apEmitLeaseJson(const char *event, const struct ApSta *sta) {
  if (!jsonOutput || !sta) return;
  uint32_t ip = sta->lease.config.address, dns = sta->lease.config.dns;
  printf("{\"type\":\"ap_lease\",\"event\":\"%s\",\"aid\":%u,"
         "\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
         "\"ip\":\"%u.%u.%u.%u\",\"dns\":",
         event, sta->aid,
         sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
         (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
  if (dns)
    printf("\"%u.%u.%u.%u\"", (dns >> 24) & 255, (dns >> 16) & 255, (dns >> 8) & 255, dns & 255);
  else
    fputs("null", stdout);
  printf(",\"lease_sec\":%u}\n", sta->lease.config.seconds);
}

// Multi-client HT20/HT40/VHT80/WMM/PS/Rekey/HW-CAM/Open/OWE/WPA3/MBSSID/WDS AP radio loop.
static int apRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                       const char *ssid, unsigned channel, const uint8_t pmk[32]) {
  const uint8_t *own = activeOwnMac(efuse);
  if (monitorOnly || (!apCfg.openMode && !apCfg.oweMode && !apCfg.wpa3EntMode && !pmk) || !ssid || !*ssid ||
      strlen(ssid) > 32 || !unicastMac(own)) return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t bssid[6];
  memcpy(bssid, own, 6);
  if (apCfg.apBssidSet) memcpy(bssid, apCfg.apBssid, 6);
  else if (apCfg.cloneActive && apCfg.cloneUseBssid) memcpy(bssid, apCfg.cloneBssid, 6);
  bool bssidOverride = apCfg.apBssidSet || (apCfg.cloneActive && apCfg.cloneUseBssid);
  if (bssidOverride && (!unicastMac(bssid) || !memcmp(bssid, own, 6))) {
    fputs("AP BSSID must be a unicast address different from the adapter's own MAC\n", stderr);
    return LIBUSB_ERROR_INVALID_PARAM;
  }
  unsigned width = apCfg.width ? apCfg.width : 20u;
  if (apCfg.acsMode || channel == 0) {
    bool is5g = channel ? !band24(channel) : true;
    if (width == 80) is5g = true;
    if (channel == 0 && apCfg.csaChannel) is5g = !band24(apCfg.csaChannel);
    struct ApAcsStats bestAcs = {0};
    TRY(apAcsSelect(usb, efuse, is5g, width, apCfg.secondaryDir, apCfg.csaChannel, &bestAcs));
    channel = bestAcs.channel;
  }
  if (!apChannel(channel)) return LIBUSB_ERROR_INVALID_PARAM;
  if (apCfg.csaChannel && (apCfg.csaChannel == channel || band24(apCfg.csaChannel) != band24(channel)))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (width == 80 && band24(channel)) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned center = channel, side = 0;
  if (width > 20 && !capturePlanEx(channel, width, apCfg.secondaryDir, &center, &side))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (!apRatePowersValid(efuse, channel, width)) return LIBUSB_ERROR_NOT_SUPPORTED;
  unsigned l1 = 0;
  if (width == 20) TRY(setChannel(usb, channel, efuse));
  else TRY(setRadioChannelDir(usb, efuse, channel, width, apCfg.secondaryDir, &l1));
  TRY(calibrateChannelRadio(usb, center, width));
  forceDfsTxNotice(channel);
  if (eloop_init()) return LIBUSB_ERROR_OTHER;
  struct ApSession s = {0};
  struct Beacon profile = {.channel=(uint8_t)channel,
                           .capability=(uint16_t)(apCfg.openMode && !apCfg.oweMode ? 0x01 : 0x11),
                           .privacy=!apCfg.openMode || apCfg.oweMode,
                           .open=apCfg.openMode && !apCfg.oweMode,
                           .ht40=(width >= 40), .vht=(width == 80), .vht80=(width == 80),
                           .rateCount=8};
  if (apCfg.cloneActive && apCfg.cloneUseSecurity) {
    profile.capability = apCfg.cloneCapability;
    profile.privacy = apCfg.clonePrivacy;
    profile.open = !apCfg.clonePrivacy;
  }
  const uint8_t rates2[] = {0x82,0x84,0x8b,0x96,12,24,48,108};
  const uint8_t rates5[] = {0x8c,18,0x98,36,0xb0,72,96,108};
  memcpy(profile.rates, band24(channel) ? rates2 : rates5, 8);
  memcpy(profile.bssid, bssid, 6);
  profile.ssidLength = (uint8_t)strlen(ssid); memcpy(profile.ssid, ssid, profile.ssidLength);
  int result = startApSession(&s, &profile, pmk);
  if (!result && apCfg.cloneActive && apCfg.cloneUseSecurity && apCfg.cloneRsnLen &&
      apCfg.cloneRsnLen <= sizeof(s.ap.rsn)) {
    memcpy(s.ap.rsn, apCfg.cloneRsn, apCfg.cloneRsnLen);
    s.ap.rsnLength = apCfg.cloneRsnLen;
  }
  uint8_t *rxBuffer = NULL, txBuffer[4096], plain[4096], replyData[4096], destination[6];
  struct ApDrr drr;
  apDrrInit(&drr, AP_DRR_DEFAULT_QUANTUM);
  bool localReplySent = false;
  if (result) goto done;
  // RCR 0x608: 0x9000282e (+ BIT_VHT_DACK 1<<26 when VHT80 active, + AAP bit 0 for BSS 1).
  uint32_t rcrVal = 0x9000282eu | (width == 80 ? (1u << 26) : 0u) | (apHasBss1(&s) ? 1u : 0u);
  const struct { uint16_t address; uint8_t length; uint32_t value; } settings[] = {
    {0x610,4,WPA_GET_LE32(profile.bssid)}, {0x614,2,WPA_GET_LE16(profile.bssid + 4)},
    {0x618,4,WPA_GET_LE32(profile.bssid)}, {0x61c,2,WPA_GET_LE16(profile.bssid + 4)},
    {0x608,4,rcrVal}, {0x6a0,2,0x3c15}, {0x6a2,2,0x0400}, {0x6a4,2,0xffff},
    {0x423,1,0xff}, {0x428,2,0x100a}, {0x63a,2,0x100a}, {0x514,4,0x100a100a},
    {0x51b,1,band24(channel) ? 20 : 9}, {0x42a,2,0x3030},
    {0x508,4,0x005ea42b}, {0x50c,4,0x0000a44f}, {0x504,4,0x005ea324}, {0x500,4,0x002fa226},
    {0x55c,1,0x50}, {0x638,1,0x50}, {0x640,1,0x80}, {0x420,1,0x80},
    {0x460,4,0x03087777}, {0x458,4,0xffffffff}, {0x4ca,2,0x1f1f},
    {0x512,1,0}
  };
  if (!result) result = apProgramRates(usb, efuse, &profile, channel, width);
  for (unsigned i = 0; !result && i < COUNT(settings); i++) {
    uint32_t actual;
    result = writeReg(usb, settings[i].address, settings[i].length, settings[i].value);
    if (!result) result = readReg(usb, settings[i].address, settings[i].length, &actual);
    if (!result && actual != settings[i].value) {
      fprintf(stderr, "AP reg 0x%04x readback 0x%x != 0x%x\n", settings[i].address, actual, settings[i].value);
      result = LIBUSB_ERROR_IO;
    }
  }
  if (!result) result = writeReg(usb, 0x4cc, 4, 0x0201ffff); // Bit 7 RO=0 on RTL8811AU silicon.
  if (!result) result = updateReg(usb, 0x4c7, 1, 0x80, 0x80);
  if (!result) result = updateReg(usb, 0x440, 4, 0xfffff, band24(channel) ? 0x15f : 0x150);
  if (!result) result = updateReg(usb, 0x680, 2, 0x0c, 0);
  if (!result) result = updateReg(usb, 0x102, 1, 3, 3);
  if (!result) result = beaconUploadSession(usb, &s);
  if (!result) result = beaconStart(usb, &s.ap);
  if (!result) result = rxStart(usb);
  if (!result) result = writeReg(usb, 0x522, 1, 0);
  if (!result && apShareMode) {
    if (send(apShare.control, "S", 1, 0) != 1) result = LIBUSB_ERROR_IO;
    // Pre-warm vmnet BEFORE any client associates so phone M4->DHCP never stalls!
    if (!result && apShareConfigure(profile.bssid)) result = LIBUSB_ERROR_IO;
    if (!result && apShareControlClient('D', profile.bssid)) result = LIBUSB_ERROR_IO;
  }
  if (result) goto done;
  if (usb) phyDmInit(&activePhyDm, efuse, channel, monotonicMs());
  const char *secName = apCfg.wpa3EntMode ? "WPA3-Enterprise" : apCfg.oweMode ? "OWE" : apCfg.openMode ? "Open" :
                        apCfg.wpa3Mode ? "WPA3-SAE" : apCfg.transitionMode ? "WPA2/WPA3" : "WPA2-PSK";
  printf("AP %s started: SSID=%s channel=%u %s%u+WMM+PS+rekey (%s%s%s%s%s%s%s%s); up to %u clients, %s\n",
         apShareMode ? "share-test" : apLocalMode ? "local" : "test", ssid, channel,
         width == 80 ? "VHT" : "HT", width, secName,
         apHwCryptoAllowed(&s) ? "+HW-CAM" : "",
         s.wdsMode ? "+WDS" : "",
         s.extraSsidLen ? "+MBSSID" : "",
         apHasOweTransBss(&s) ? "+OWE-TRANS" : "",
         s.ftMode ? "+FT" : "",
         s.wpsRegistrar ? "+WPS" : "",
         s.anqpDomain[0] ? "+ANQP" : "",
         AP_MAX_STAS, apShareMode ? "native IPv4/IPv6 sharing" : "local DHCP");
  if (jsonOutput) {
    printf("{\"type\":\"ap_ready\",\"ssid\":");
    jsonPrintEscaped((const uint8_t *)ssid, strlen(ssid));
    printf(",\"channel\":%u,\"width\":%u,\"mode\":\"%s\",\"security\":\"%s\","
           "\"max_clients\":%u,\"wds\":%s,\"rate_limit_kbps\":%u}\n",
           channel, width, apShareMode ? "share" : apLocalMode ? "local" : "test",
           secName, AP_MAX_STAS, s.wdsMode ? "true" : "false", apCfg.staRateLimitKbps);
  }
  uint64_t start = monotonicMs(), reported = start, heartbeatAt = start + 5000;
  struct { unsigned frames, probes, auths, assocs, rejected, eapol, pspolls, pmf; } seen = {0};
  unsigned liveChannel = channel;
  uint64_t csaAtMs = apCfg.csaAfter && apCfg.csaChannel ? start + (uint64_t)apCfg.csaAfter * 1000u : 0;
  uint64_t csaNextAtMs = 0;
  while (!interrupted && !result) {
    uint64_t now = monotonicMs();
    if (start == UINT64_MAX || now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (!apLocalMode && !apShareMode && !modesCfg.p2pGo && now - start >= 120000) { result = LIBUSB_ERROR_TIMEOUT; break; }
    if ((apLocalMode || modesCfg.p2pGo) && apCfg.seconds && now - start >= (uint64_t)apCfg.seconds * 1000u) break;
    if (runDueTimers() || s.failure) { result = s.failure ? s.failure : LIBUSB_ERROR_IO; break; }
    // Channel Switch Announcement (--csa SECONDS:CHANNEL): count down in beacon periods,
    // advertising IE 37 and CSA action frames, then retune the radio on the same BSSID.
    if (apCfg.csaChannel && !s.csaDone) {
      if (!s.csa.active && now >= csaAtMs) {
        s.csa.active = true;
        s.csa.targetChannel = apCfg.csaChannel;
        s.csa.periodsLeft = AP_CSA_PERIODS;
        csaNextAtMs = now + AP_CSA_PERIOD_MS;
        result = apCsaAnnounce(usb, &s, txBuffer, liveChannel);
        if (result) break;
      } else if (s.csa.active && now >= csaNextAtMs) {
        if (!apCsaAdvance(&s.csa)) {
          csaNextAtMs = now + AP_CSA_PERIOD_MS;
          result = s.csa.periodsLeft == 1 ? apCsaAnnounce(usb, &s, txBuffer, liveChannel)
                                          : beaconRefresh(usb, &s);
          if (result) break;
        } else {
          result = apCsaRetune(usb, efuse, &s, &liveChannel, width, &l1, usb ? &activePhyDm : NULL);
          s.csaDone = true;
          if (result) break;
        }
      }
    }
    // Periodic heartbeat to share-helper v5 and status reporting.
    if (apShareMode) {
      struct pollfd p = {.fd=apShare.control, .events=POLLIN};
      if (poll(&p, 1, 0) != 0) { result = LIBUSB_ERROR_IO; break; }
      if (now >= heartbeatAt) {
        if (send(apShare.control, "H", 1, 0) != 1) { result = LIBUSB_ERROR_IO; break; }
        heartbeatAt = now + 5000;
      }
    }
    unsigned authCount = 0, sleepCount = 0;
    for (unsigned i = 0; i < AP_MAX_STAS; i++) {
      struct ApSta *sta = &s.stas[i];
      if (!sta->inUse) continue;
      if (sta->authorized && (apBssIsOpen(&s, sta->bssIndex) || sta->pairwise == 2)) {
        authCount++;
        if (sta->sleeping) sleepCount++;
        if (!sta->announced) {
          sta->announced = true;
          printf("AP station AID=%u (%02x:%02x:%02x:%02x:%02x:%02x) authorized (%s%s)%s\n",
                 sta->aid, sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
                 sta->vht ? "VHT" : sta->ht ? "HT" : "legacy", sta->qos ? "+WMM" : "",
                 apShareMode ? "; added to vmnet broker" : "");
          if (jsonOutput) {
            const uint8_t *sb = apStaBssid(&s, sta);
            printf("{\"type\":\"ap_client\",\"event\":\"join\",\"aid\":%u,\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"phy\":\"%s\",\"bss_index\":%u,\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}\n",
                   sta->aid, sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
                   sta->vht ? "VHT" : sta->ht ? "HT" : "legacy", sta->bssIndex,
                   sb[0], sb[1], sb[2], sb[3], sb[4], sb[5]);
          }
          if (apShareMode && !sta->shareAdded) {
            if (apShareControlClient('A', sta->mac)) { result = LIBUSB_ERROR_IO; break; }
            sta->shareAdded = true;
          }
        }
        if (apSaQueryTimedOut(sta, now)) {
          sta->saQueryPending = false;
          sta->saQueryTimedOut = true;
          printf("AP station AID=%u SA Query timed out; keeping old association until a new auth completes\n", sta->aid);
        } else if (now >= sta->lastRxMs && now - sta->lastRxMs >= AP_INACTIVITY_MS) {
          printf("AP station AID=%u timed out (idle %us); disconnecting\n", sta->aid, AP_INACTIVITY_MS / 1000);
          sta->disconnectPending = true; sta->disconnectReason = 4;
        }
      } else if (now >= sta->authAt &&
                 now - sta->authAt >= (sta->wpsActive ? AP_WPS_TIMEOUT_MS :
                                       (s.wpa3EntMode && sta->associated) ? AP_EAP_TIMEOUT_MS :
                                       AP_AUTH_TIMEOUT_MS)) {
        printf("AP station AID=%u timed out before authorization; cleared\n", sta->aid);
        if (sta->wpsActive) apWpsDisableRegistrar(&s, true);
        if (apShareMode && sta->shareAdded) (void)apShareControlClient('D', sta->mac);
        apResetSta(&s, sta);
        continue;
      }
      if (!apShareMode) {
        bool hadLease = sta->lease.expires != 0;
        int lr = apLeaseTick(&sta->lease, now);
        if (lr < 0) { result = LIBUSB_ERROR_IO; break; }
        if (hadLease && !sta->lease.expires) {
          sta->leaseAnnounced = false;
          apEmitLeaseJson("expire", sta);
        }
      }
    }
    if (result) break;
    if (usb) {
      result = apSyncCam(usb, &s);
      if (result) break;
      (void)phyDmTick(usb, &activePhyDm, liveChannel, authCount > 0, 35, true, now);
    }
    if (s.wpsBeaconDirty) {
      result = beaconRefresh(usb, &s);
      if (result) break;
    }
    if (s.timDirty) {
      result = beaconUpdateTim(usb, &s, false);
      if (result) break;
    }
    if ((apShareMode || apLocalMode) && now - reported >= 15000) {
      printf("AP status t=%llus: clients=%u sleeping=%u frames=%u probes=%u auth=%u assoc=%u rejected=%u eapol=%u pspoll=%u pmf_rejected=%u\n",
             (unsigned long long)((now - start) / 1000), authCount, sleepCount,
             seen.frames, seen.probes, seen.auths, seen.assocs, seen.rejected, seen.eapol, seen.pspolls,
             seen.pmf);
      fflush(stdout); reported = now;
    }
    if (localReplySent && !apLocalMode && !apShareMode) {
      puts("PASS: AP WPA2, DHCP ACK and authenticated local request/reply TX; peer receipt not proven");
      break;
    }
    // Drain inbound host frames from vmnet broker (IPv4, ARP, IPv6, multicast).
    // Schedule unicast bursts across the 16 AP client slots via DRR fairness and
    // per-STA token-bucket rate limiting (--sta-rate-limit KBPS).
    if (apShareMode && apShare.fd >= 0) {
      struct BurstItem { uint8_t data[1514]; size_t len; uint8_t dstIdx; bool used; };
      struct BurstItem burst[AP_TX_BURST_MAX];
      memset(burst, 0, sizeof(burst));
      unsigned burstHead[AP_MAX_STAS] = {0}, burstCount[AP_MAX_STAS] = {0};
      uint8_t slotOrder[AP_MAX_STAS][AP_TX_BURST_MAX];
      struct TxAggBatch apBatch;
      txAggReset(&apBatch);
      uint64_t rlNow = monotonicMs();
      for (unsigned i = 0; i < AP_TX_BURST_MAX && !(i && rxPending()); i++) {
        struct iovec iov = {.iov_base=burst[i].data, .iov_len=sizeof(burst[i].data)};
        struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1};
        ssize_t size = recvmsg(apShare.fd, &message, MSG_DONTWAIT);
        if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (size < 0 || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) { result = LIBUSB_ERROR_IO; break; }
        if (size < 14 || size > 1514 || !unicastMac(burst[i].data + 6) ||
            !apAllowedEthernetDest(&s, burst[i].data)) continue;
        burst[i].len = (size_t)size;
        bool isMcast = is_multicast_ether_addr(burst[i].data);
        struct ApSta *dstSta = isMcast ? NULL : apFindSta(&s, burst[i].data);
        if (isMcast || !dstSta) {
          uint8_t snapPayload[1508] = {0xaa, 0xaa, 3, 0, 0, 0};
          memcpy(snapPayload + 6, burst[i].data + 12, burst[i].len - 12);
          bool canAgg = usb && usbContext && !apAnySleeping(&s);
          if (canAgg) {
            uint8_t bssCount = (isMcast && apHasBss1(&s)) ? 2u : 1u;
            bool queuedAny = false;
            for (uint8_t bss = 0; bss < bssCount; bss++) {
              size_t txLen = apEncryptEx(&s, burst[i].data + 6, burst[i].data, snapPayload, burst[i].len - 6, txBuffer, false, false, bss);
              if (!txLen) continue;
              if (!txAggAppend(&apBatch, txBuffer, txLen)) {
                size_t aggLen = txAggFinalize(&apBatch);
                result = txAsyncSubmit(usb, 0x08, apBatch.buf, aggLen);
                if (result) break;
                txAggReset(&apBatch);
                (void)txAggAppend(&apBatch, txBuffer, txLen);
              }
              queuedAny = true;
            }
            if (result) break;
            if (queuedAny) apShare.inbound++;
          } else {
            result = apTransmitData(usb, &s, burst[i].data + 6, burst[i].data, snapPayload, burst[i].len - 6, txBuffer);
            if (result) break;
            apShare.inbound++;
          }
          continue;
        }
        uint8_t sidx = (uint8_t)(dstSta - s.stas);
        burst[i].dstIdx = sidx;
        burst[i].used = true;
        slotOrder[sidx][burstCount[sidx]++] = (uint8_t)i;
      }
      while (!result) {
        bool active[AP_MAX_STAS] = {0};
        size_t headLen[AP_MAX_STAS] = {0};
        for (unsigned si = 0; si < AP_MAX_STAS; si++) {
          if (burstHead[si] < burstCount[si]) {
            active[si] = true;
            headLen[si] = burst[slotOrder[si][burstHead[si]]].len;
          }
        }
        int pick = apDrrPickNext(&drr, active, headLen, AP_MAX_STAS);
        if (pick < 0) break;
        unsigned bi = slotOrder[pick][burstHead[pick]++];
        struct ApSta *dstSta = &s.stas[pick];
        if (!apRateLimitAllow(dstSta, apCfg.staRateLimitKbps, burst[bi].len, rlNow)) continue;
        uint8_t snapPayload[1508] = {0xaa, 0xaa, 3, 0, 0, 0};
        memcpy(snapPayload + 6, burst[bi].data + 12, burst[bi].len - 12);
        bool canAgg = usb && usbContext && !dstSta->sleeping;
        if (canAgg) {
          size_t txLen = apEncryptEx(&s, burst[bi].data + 6, burst[bi].data, snapPayload, burst[bi].len - 6, txBuffer, false, false, dstSta->bssIndex);
          if (txLen) {
            if (!txAggAppend(&apBatch, txBuffer, txLen)) {
              size_t aggLen = txAggFinalize(&apBatch);
              result = txAsyncSubmit(usb, 0x08, apBatch.buf, aggLen);
              if (result) break;
              txAggReset(&apBatch);
              (void)txAggAppend(&apBatch, txBuffer, txLen);
            }
            apShare.inbound++;
          }
        } else {
          result = apTransmitData(usb, &s, burst[bi].data + 6, burst[bi].data, snapPayload, burst[bi].len - 6, txBuffer);
          if (result) break;
          apShare.inbound++;
        }
      }
      if (!result && apBatch.count) {
        size_t aggLen = txAggFinalize(&apBatch);
        result = txAsyncSubmit(usb, 0x08, apBatch.buf, aggLen);
      }
      if (result) break;
    }
    (void)apWpa3EntTick(&s, now);
    result = flushAllApEapol(usb, &s, txBuffer);
    if (!result && usb && (s.hwCryptoActive || s.hwRxOffPending)) result = apSyncCam(usb, &s);
    if (result) break;
    int received = 0;
    int read = rxRead(usb, &rxBuffer, &received, apShare.fd, apShareMode ? apShare.control : -1, 100);
    if (read && read != LIBUSB_ERROR_TIMEOUT) { result = read; break; }
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    for (size_t offset = 0; offset + 24 <= (size_t)received && !result && !interrupted;) {
      struct RxRecord rx;
      if (decodeRx(rxBuffer + offset, (size_t)received - offset, &rx)) { result = LIBUSB_ERROR_IO; break; }
      offset += rx.consumed;
      if (rx.bad || rx.c2h || rx.length < 4) continue;
      seen.frames++;
      const uint8_t *frame = rx.frame;
      uint64_t rxTime = monotonicMs();
      // Control frame: PS-Poll (0xa4, 16 bytes + 4B FCS).
      if (rx.length >= 20 && frame[0] == 0xa4) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta && sta->authorized && !memcmp(frame + 4, apStaBssid(&s, sta), 6)) {
          uint16_t aid = WPA_GET_LE16(frame + 2) & 0x3fff;
          sta->lastRxMs = rxTime;
          if (aid == sta->aid) {
            seen.pspolls++;
            result = apDrainSleepingSta(usb, &s, sta, true, txBuffer);
          }
        }
        continue;
      }
      // Track Power Management bit (frame[1] & 0x10) on ToDS Data / Null / QoS-Null frames!
      if (rx.length >= 28 && (frame[0] & 0x0c) == 0x08 && (frame[1] & 3) == 1) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta && sta->authorized && !memcmp(frame + 4, apStaBssid(&s, sta), 6)) {
          sta->lastRxMs = rxTime;
          bool pm = (frame[1] & 0x10) != 0;
          if (pm && !sta->sleeping) {
            sta->sleeping = true;
          } else if (!pm && sta->sleeping) {
            sta->sleeping = false;
            result = apDrainSleepingSta(usb, &s, sta, false, txBuffer);
            if (result) break;
          }
        }
        // Null (0x48) / QoS-Null (0xc8) carry no payload — handled above!
        if (frame[0] == 0x48 || frame[0] == 0xc8) continue;
      }
      // Client Deauth (0xc0) / Disassoc (0xa0). PMF-active stations must protect them:
      // unprotected ones are ignored (with an SA Query Request); valid protected ones reset.
      if (rx.length >= 30 && (frame[0] == 0xa0 || frame[0] == 0xc0) && !(frame[1] & 0x87) && !(frame[22] & 15)) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta && !memcmp(frame + 4, apStaBssid(&s, sta), 6) &&
            !memcmp(frame + 16, apStaBssid(&s, sta), 6)) {
          uint16_t reason = 3;
          size_t saQueryLen = 0;
          enum ApDisconnectResult action = apClientDisconnect(&s, sta, frame, rx.length,
                                                               &reason, txBuffer, &saQueryLen);
          if (action == AP_DISCONNECT_SA_QUERY) {
            seen.pmf++;
            printf("AP station AID=%u sent unprotected %s; PMF requires protection, ignored%s\n",
                   sta->aid, frame[0] == 0xa0 ? "disassoc" : "deauth",
                   saQueryLen ? " (SA Query sent)" : "");
            if (saQueryLen) result = transmitFrame(usb, 0x09, txBuffer, saQueryLen);
            continue;
          }
          if (action == AP_DISCONNECT_RESET) {
            printf("AP station AID=%u disconnected (%s%s)\n", sta->aid,
                   frame[0] == 0xa0 ? "disassoc" : "deauth",
                   sta->pmfActive ? ", PMF-protected" : "");
            if (apShareMode && sta->shareAdded) (void)apShareControlClient('D', sta->mac);
            apResetSta(&s, sta);
            if ((s.hwCryptoActive || s.hwRxOffPending) && usb) (void)apSyncCam(usb, &s);
            if (!apLocalMode && !apShareMode) { result = SESSION_LINK_LOST; break; }
          }
        }
        continue;
      }
      // Action frames (0xd0): answer unassociated Public Action GAS Initial Request (ANQP)
      // before STA lookup; robust categories must be CCMP-protected from PMF stations.
      if (rx.length >= 26 && frame[0] == 0xd0) {
        if (s.anqpDomain[0] && rx.length >= 37 &&
            frame[24] == WLAN_ACTION_PUBLIC && frame[25] == WLAN_PA_GAS_INITIAL_REQ) {
          size_t anqpLen = apAnqpHandleGasReq(&s, frame, rx.length - 4, txBuffer);
          if (anqpLen) result = transmitFrame(usb, 0x09, txBuffer, anqpLen);
          continue;
        }
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (!sta) continue;
        const uint8_t *sb = apStaBssid(&s, sta);
        if (memcmp(frame + 4, sb, 6) || memcmp(frame + 16, sb, 6)) continue;
        if (frame[1] & 0x40) {
          if (!sta->pmfActive || sta->pairwise != 2) continue;
          uint8_t dec[4096];
          size_t decLen = apMgmtUnprotect(sta, frame, rx.length, dec);
          if (decLen >= 30) {
            sta->lastRxMs = rxTime;
            if (dec[24] == 8 && dec[25] == 0) {
              size_t n = apSaQueryResponse(&s, sta, dec, txBuffer);
              if (n) result = transmitFrame(usb, 0x09, txBuffer, n);
            } else if (dec[24] == 8 && dec[25] == 1) {
              (void)apSaQueryHandleResponse(sta, dec, decLen - 4);
            } else if (dec[24] == WLAN_ACTION_RADIO_MEASUREMENT &&
                       dec[25] == WLAN_RRM_NEIGHBOR_REPORT_REQUEST && decLen >= 31) {
              size_t n = apNeighborReportResponse(&s, sta, dec, decLen - 4, txBuffer);
              if (n) result = transmitFrame(usb, 0x09, txBuffer, n);
            }
          }
          forced_memzero(dec, sizeof(dec));
          continue;
        }
        // Unprotected robust Action frames are dropped for PMF-active stations.
        if (sta->pmfActive && isRobustActionCategory(frame[24])) { seen.pmf++; continue; }
        if (frame[24] == WLAN_ACTION_RADIO_MEASUREMENT &&
            frame[25] == WLAN_RRM_NEIGHBOR_REPORT_REQUEST && rx.length >= 31) {
          size_t n = apNeighborReportResponse(&s, sta, frame, rx.length - 4, txBuffer);
          if (n) result = transmitFrame(usb, 0x09, txBuffer, n);
        }
        continue;
      }
      if (localReplySent && !apLocalMode && !apShareMode) continue;
      struct ApBeaconOpts prOpts;
      apBeaconOptsFromSession(&s, true, &prOpts);
      size_t probe = apProbeReplyEx(&s.ap, s.csa.active ? &s.csa : NULL, &prOpts, frame, rx.length - 4, txBuffer);
      if (probe) { seen.probes++; result = transmitFrame(usb, 0x09, txBuffer, probe); continue; }
      struct ieee802_11_elems elems;
      uint8_t reqBssIdx = 0;
      int request = apManagementRequestEx(&s.ap, &prOpts, frame, rx.length - 4, &elems, &reqBssIdx);
      const uint8_t *reqBssid = (reqBssIdx == 1 && apHasBss1(&s)) ? apBss1Bssid(&s) : s.ap.bssid;
      struct Beacon reqAp = s.ap;
      if (reqBssIdx == 1 && apHasOweTransBss(&s)) {
        memcpy(reqAp.bssid, s.oweTransBssid, 6);
        reqAp.open = false;
        reqAp.privacy = true;
        memcpy(reqAp.rsn, s.oweTransRsn, s.oweTransRsnLen);
        reqAp.rsnLength = (uint16_t)s.oweTransRsnLen;
      }
      if (request == 5) {
        size_t ftLen = apHandleFtAuth(&s, frame, rx.length - 4, txBuffer);
        if (ftLen) { seen.auths++; result = transmitFrame(usb, 0x09, txBuffer, ftLen); }
      } else if (request == 4) {
        struct ApSta *stale = apFindSta(&s, frame + 10);
        if (stale && stale->authorized && stale->pmfActive && stale->saQueryTimedOut) {
          if (apShareMode && stale->shareAdded) (void)apShareControlClient('D', stale->mac);
          apResetSta(&s, stale);
        }
        size_t saeLen = apHandleSaeAuth(&s, frame, rx.length - 4, reqBssIdx, txBuffer);
        if (saeLen) { seen.auths++; result = transmitFrame(usb, 0x09, txBuffer, saeLen); }
        else {
          // A client that lost its keys restarts with SAE; SA Query frees the old association.
          struct ApSta *blocked = apFindSta(&s, frame + 10);
          size_t sq = apOpenAuthBlocked(blocked) ? apMaybeStartSaQuery(&s, blocked, rxTime, txBuffer) : 0;
          if (sq) result = transmitFrame(usb, 0x09, txBuffer, sq);
        }
      } else if (request == 1) {
        if (apCfg.wpa3Mode && !apCfg.transitionMode) {
          size_t rej = apManagementReplyEx(txBuffer, &reqAp, reqBssid, frame + 10, false, 13, 0, NULL);
          if (rej) result = transmitFrame(usb, 0x09, txBuffer, rej);
          seen.rejected++; continue;
        }
        struct ApSta *blocked = apFindSta(&s, frame + 10);
        if (blocked && blocked->authorized && blocked->pmfActive && blocked->saQueryTimedOut) {
          if (apShareMode && blocked->shareAdded) (void)apShareControlClient('D', blocked->mac);
          apResetSta(&s, blocked);
          blocked = NULL;
        }
        if (apOpenAuthBlocked(blocked)) {
          size_t sq = apMaybeStartSaQuery(&s, blocked, rxTime, txBuffer);
          if (sq) result = transmitFrame(usb, 0x09, txBuffer, sq);
          seen.rejected++; continue;
        }
        struct ApSta *sta = apAllocSta(&s, frame + 10, rxTime);
        if (!sta) {
          size_t rej = apManagementReplyEx(txBuffer, &reqAp, reqBssid, frame + 10, false, 17, 0, NULL);
          if (rej) result = transmitFrame(usb, 0x09, txBuffer, rej);
          seen.rejected++; continue;
        }
        sta->associated = false; sta->authorized = false; sta->pairwise = 0;
        sta->queuedLength = 0; sta->queuedEncrypted = false;
        sta->keyRun = false; sta->keyAvailable = false;
        forced_memzero(sta->ptk, sizeof(sta->ptk));
        forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
        sta->prevPtkValid = false;
        sta->txPn = 0;
        memset(sta->rxPn, 0, sizeof(sta->rxPn));
        memset(sta->prevRxPn, 0, sizeof(sta->prevRxPn));
        sta->mgmtTxPn = 0; sta->mgmtRxPn = 0;
        sta->saQueryAtMs = 0; sta->saQueryMid = 0; sta->saQueryPending = false; sta->saQueryTimedOut = false;
        sta->camDirty = true;
        if (sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
          s.camClearMask |= (1u << (sta->aid - 1));
        if (s.wpa3EntMode) {
          struct ApEapSta *es = apEapStaFor(&s, sta);
          if (es) {
            if (es->wrap) t2uEapServerDestroy(es->wrap);
            forced_memzero(es, sizeof(*es));
          }
          forced_memzero(sta->eapMsk, sizeof(sta->eapMsk)); sta->eapMskLen = 0;
        }
        if (sta->sm) {
          if (apShareMode && sta->shareAdded) { (void)apShareControlClient('D', sta->mac); sta->shareAdded = false; }
          wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
          sta->authorized = false; sta->pairwise = 0; sta->announced = false;
          sta->pmfActive = false;
          sta->oweDerived = false;
          forced_memzero(sta->owePub, sizeof(sta->owePub));
          forced_memzero(sta->owePmk, sizeof(sta->owePmk));
          forced_memzero(sta->owePmkid, sizeof(sta->owePmkid));
        } else if (sta->bssIndex != reqBssIdx) {
          sta->authorized = false; sta->associated = false; sta->pairwise = 0; sta->announced = false;
        }
        sta->bssIndex = reqBssIdx;
        sta->authenticated = true; sta->authAt = rxTime; sta->lastRxMs = rxTime;
        seen.auths++;
        size_t length = apManagementReplyEx(txBuffer, &reqAp, reqBssid, sta->mac, false, 0, 0, NULL);
        result = length ? transmitFrame(usb, 0x09, txBuffer, length) : LIBUSB_ERROR_IO;
        if (!result && usb && (s.hwCryptoActive || s.hwRxOffPending)) result = apSyncCam(usb, &s);
      } else if (request == 2 || request == 3) {
        if (request == 3 && reqBssIdx == 0 && s.ftMode && elems.mdie && elems.ftie) {
          size_t ftLen = apHandleFtReassoc(&s, frame, rx.length - 4, &elems, txBuffer);
          seen.assocs++;
          if (ftLen && WPA_GET_LE16(txBuffer + 40 + 26) != 0) seen.rejected++;
          result = ftLen ? transmitFrame(usb, 0x09, txBuffer, ftLen) : LIBUSB_ERROR_IO;
          continue;
        }
        struct ApSta *sta = apFindSta(&s, frame + 10);
        uint16_t status = 0;
        int assocError = 0;
        if (!sta || !sta->authenticated || sta->bssIndex != reqBssIdx) {
          status = 12; // Unauthenticated (or wrong BSS)
        } else if (apOpenAuthBlocked(sta)) {
          status = WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY;
          size_t sq = apMaybeStartSaQuery(&s, sta, rxTime, txBuffer);
          if (sq) (void)transmitFrame(usb, 0x09, txBuffer, sq); // The reject below reports USB errors.
        } else {
          const uint8_t *rsn = elems.rsn_ie ? elems.rsn_ie - 2 : NULL;
          size_t rsnLen = elems.rsn_ie ? elems.rsn_ie_len + 2 : 0;
          const uint8_t *rsnxe = elems.rsnxe ? elems.rsnxe - 2 : NULL;
          size_t rsnxeLen = elems.rsnxe ? elems.rsnxe_len + 2 : 0;
          assocError = associateApStaEx(&s, sta->mac, reqBssIdx, rsn, rsnLen, rsnxe, rsnxeLen, &elems, &sta);
          if (assocError)
            status = assocError == WPA_MGMT_FRAME_PROTECTION_VIOLATION
                       ? WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION :
                     assocError == WLAN_STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED
                       ? WLAN_STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED :
                     (assocError == WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY ||
                      assocError == WLAN_STATUS_INVALID_GROUP_CIPHER ||
                      assocError == WLAN_STATUS_INVALID_PAIRWISE_CIPHER ||
                      assocError == WLAN_STATUS_CIPHER_OUT_OF_POLICY ||
                      assocError == WLAN_STATUS_INVALID_MDE ||
                      assocError == WLAN_STATUS_INVALID_AKMP ||
                      assocError == WLAN_STATUS_INVALID_FTE ||
                      assocError == WLAN_STATUS_INVALID_PMKID)
                       ? (uint16_t)assocError : 40;
        }
        seen.assocs++;
        if (status) {
          seen.rejected++;
          printf("AP association rejected: status=%u result=%d\n", status, assocError);
        }
        const uint8_t *owePub = (!status && sta && sta->oweDerived) ? sta->owePub : NULL;
        size_t reply = apManagementReplyEx(txBuffer, &reqAp, reqBssid, frame + 10, true, status,
                                           status ? 0 : sta->aid, owePub);
        if (reply && request == 3) txBuffer[40] = 0x30;
        if (reply && !status && sta && sta->ftInitial)
          reply = apAppendInitialFtIes(txBuffer, reply, &s, sta);
        result = reply ? transmitFrame(usb, 0x09, txBuffer, reply) : LIBUSB_ERROR_IO;
        // Let AssocResp finish transmitting on EP 0x09 before EAPOL M1 goes out on EP 0x08!
        if (!result && !status) {
          usleep(5000);
          if (sta && sta->wpsActive) {
            size_t idLen = apWpsSendIdentityReq(&s, sta, txBuffer);
            if (idLen) result = transmitFrame(usb, 0x08, txBuffer, idLen);
          } else {
            result = flushAllApEapol(usb, &s, txBuffer);
          }
        }
      } else {
        struct ApSta *wpsSta = (s.wpsRegistrar && rx.length >= 36) ? apFindSta(&s, frame + 10) : NULL;
        if (wpsSta && wpsSta->wpsActive) {
          size_t wtx = apWpsHandleEapol(&s, wpsSta, frame, rx.length, txBuffer);
          if (wtx) {
            seen.eapol++;
            result = transmitFrame(usb, 0x08, txBuffer, wtx);
          }
          if (s.wpsBeaconDirty) {
            int br = beaconRefresh(usb, &s);
            if (!result) result = br;
          }
          if (s.wpsCompleted) {
            puts("AP WPS registrar completed; secrets wiped");
            s.wpsCompleted = false;
          }
          continue;
        }
        int accepted = receiveApEapol(&s, frame, rx.length);
        if (accepted > 0) {
          seen.eapol++;
          result = flushAllApEapol(usb, &s, txBuffer);
          if (!result && usb) result = apSyncCam(usb, &s);
        }
        if (accepted < 0) result = accepted;
        if (accepted || result) continue;
        struct ApSta *srcSta = NULL;
        bool eapolHandled = false;
        uint8_t rxSa[6] = {0}, rxDa[6] = {0};
        bool apHwDec = s.hwCryptoActive && rx.hwDecrypted && rx.encType == 4 && !rx.icvError;
        if (rx.icvError && s.hwCryptoActive) continue;
        size_t size = apDecryptWds(&s, frame, rx.length, apHwDec, plain, &srcSta, rxSa, rxDa, &eapolHandled);
        if (eapolHandled) {
          seen.eapol++;
          result = flushAllApEapol(usb, &s, txBuffer);
          if (!result && usb) result = apSyncCam(usb, &s);
          continue;
        }
        if (!size || !srcSta) continue;
        srcSta->lastRxMs = rxTime;
        const uint8_t *destMac = rxDa;
        const uint8_t *srcMac = rxSa;
        // Inter-STA unicast bridging between two authorized clients on the same BSS.
        struct ApSta *dstSta = !is_multicast_ether_addr(destMac) ? apFindSta(&s, destMac) : NULL;
        if (apCanBridgeSta(srcSta, dstSta)) {
          if (apRateLimitAllow(dstSta, apCfg.staRateLimitKbps, size, rxTime)) {
            if (s.wdsMode && (frame[1] & 3) == 3) {
              size_t wn = apEncryptWds(&s, dstSta->mac, srcMac, destMac, plain, size, txBuffer, false);
              result = wn ? transmitFrame(usb, 0x08, txBuffer, wn) : 0;
            } else {
              result = apTransmitDataBss(usb, &s, srcMac, destMac, plain, size, txBuffer, srcSta->bssIndex);
            }
          }
          continue;
        }
        if (apShareMode) {
          size_t ethLen = apEthernet(srcMac, destMac, plain, size, replyData);
          if (ethLen && apShare.fd >= 0) {
            ssize_t sent = send(apShare.fd, replyData, ethLen, MSG_DONTWAIT);
            if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
              result = LIBUSB_ERROR_IO; break;
            }
            if (sent == (ssize_t)ethLen) apShare.outbound++;
          }
          // Re-broadcast multicast/broadcast frames only within the sender's BSS.
          if (is_multicast_ether_addr(destMac) && apBssAuthCount(&s, srcSta->bssIndex) > 1)
            result = apTransmitDataBss(usb, &s, srcMac, destMac, plain, size, txBuffer, srcSta->bssIndex);
          continue;
        }
        const uint8_t *sb = apStaBssid(&s, srcSta);
        if (memcmp(destMac, sb, 6) && !is_broadcast_ether_addr(destMac)) continue;
        uint64_t packetTime = monotonicMs();
        bool hadLease = srcSta->lease.expires != 0;
        if (apLeaseTick(&srcSta->lease, packetTime) < 0) { result = LIBUSB_ERROR_IO; break; }
        size_t response = apDhcpReplySta(&s, srcSta, &srcSta->lease, plain, size, replyData, destination, packetTime);
        bool dhcp = response != 0;
        if (hadLease && !srcSta->lease.expires && !dhcp) {
          srcSta->leaseAnnounced = false;
          apEmitLeaseJson("release", srcSta);
        }
        if (srcSta->lease.declined) {
          printf("AP station AID=%u declined address\n", srcSta->aid);
          if (!apLocalMode) { result = LIBUSB_ERROR_IO; break; }
          continue;
        }
        if (!response && apLeaseTick(&srcSta->lease, packetTime) == 1) {
          response = apLocalReplySta(&s, srcSta, srcSta->lease.config.server,
                                     srcSta->lease.config.address, plain, size, replyData);
          memcpy(destination, srcSta->mac, 6);
        }
        if (!response) continue;
        result = apTransmitDataBss(usb, &s, sb, destination, replyData, response, txBuffer, srcSta->bssIndex);
        if (!result && dhcp) {
          if (apDhcpSent(&srcSta->lease, monotonicMs())) result = LIBUSB_ERROR_IO;
          else if (srcSta->lease.expires) {
            srcSta->leaseAnnounced = true;
            apEmitLeaseJson("ack", srcSta);
          }
        } else if (!result) localReplySent = true;
      }
    }
  }
  result = afterCancellation(result, interrupted);
done:
  txAsyncStop(usb);
  if ((s.hwCryptoActive || s.hwCryptoRetired) && usb) {
    (void)camEnableEngine(usb, false);
    (void)camClearAll(usb);
    s.hwCryptoActive = false;
  }
  if (apShareMode)
    printf("share counters: client_to_host=%u host_to_client=%u loop_result=%d\n",
           apShare.outbound, apShare.inbound, result);
  result = afterCleanup(result, rxStop());
  result = afterCleanup(result, beaconStop(usb));
  stopApSession(&s); eloop_destroy();
  forced_memzero(txBuffer, sizeof(txBuffer));
  forced_memzero(plain, sizeof(plain)); forced_memzero(replyData, sizeof(replyData));
  return result;
}

#endif // T2U_AP_RADIO && !T2U_AP_RADIO_H
