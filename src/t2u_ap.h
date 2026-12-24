// Multi-client HT20/WMM/PS/Rekey AP subsystem (up to 16 STAs, iPhone RSNXE fix,
// TIM/PS-Poll/HIQ sleeping-client buffering, GTK/PTK rekey, IPv4/IPv6 share-helper v5).
// Included twice by src/t2u.c:
//   1) Without T2U_AP_RADIO (after ccm/ccmpHeader/ApLease): core structs, beacon, auth, CCMP, PS, Ethernet.
//   2) With T2U_AP_RADIO (at apRadioTest): live TIM update, HIQ/PS drains, share v5, apRadioTest().

#if !defined(T2U_AP_RADIO) && !defined(T2U_AP_CORE_H)
#define T2U_AP_CORE_H

#include "common/sae.h"

enum {
  AP_MAX_STAS = 16,
  AP_PS_QUEUE_LEN = 32,
  AP_AUTH_TIMEOUT_MS = 15000,
  AP_INACTIVITY_MS = 180000
};

struct ApPsFrame {
  uint8_t source[6];
  uint8_t data[1600];
  size_t length;
};

struct ApConfig {
  unsigned width; // 20, 40, or 80 (5 GHz VHT80 = 433 Mbps PHY)
  int secondaryDir; // 0=auto, +1=HT40+, -1=HT40-
  unsigned seconds; // 0 = run until Ctrl-C (ap-local / p2p-go)
  bool openMode;
  bool wpa3Mode;
  bool transitionMode; // WPA2-PSK + WPA3-SAE transition
  unsigned csaAfter;   // --csa SECONDS:CHANNEL: announce after SECONDS (0 = off)
  unsigned csaChannel; // --csa target channel (0 = off)
};
static struct ApConfig apCfg = {.width = 20};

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
  uint64_t mgmtTxPn, mgmtRxPn; // CCMP-protected robust management frame PN counters
  uint16_t saQueryMid;
  uint64_t saQueryAtMs; // AP-initiated SA Query transaction ID / rate limit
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
  bool announced, shareAdded, disconnectPending;
  uint16_t disconnectReason;
  struct ApPsFrame psQueue[AP_PS_QUEUE_LEN];
  unsigned psHead, psCount;
};

struct ApSession {
  struct Beacon ap;
  struct wpa_authenticator *auth;
  struct ApSta stas[AP_MAX_STAS];
  uint8_t psk[32], gtk[16], igtk[2][16];
  char passphrase[64];
  bool hasPassphrase, open, pmfEnabled, hwCryptoActive, gtkCamDirty;
  bool igtkSet[2];
  unsigned igtkActive; // slot (0 -> keyid 4, 1 -> keyid 5) of the newest BIP IGTK
  bool igtkActiveSet;
  uint64_t igtkIpn[2];
  struct ApCsaState csa;
  bool csaDone;
  unsigned groupIndex, installed, messages;
  uint64_t groupTxPn;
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
  if (!ap || offset + 28 + 24 + 26 > capacity) return offset;
  bool wide40 = ap->ht40 || apCfg.width >= 40;
  bool wide80 = ap->vht80 || (apCfg.width == 80 && !band24(ap->channel));
  if (ap->hasHt) {
    // HT Capabilities: 20/40 MHz, Short GI 20/40, SMPS disabled (0x0c), 1SS MCS0..7.
    uint16_t cap = wide40 ? 0x006e : 0x002c; // SUP_WIDTH_20_40(0x02) + SGI20(0x20) + SGI40(0x40) + SMPS(0x0c)
    uint8_t htCap[28] = {45, 26, (uint8_t)(cap & 0xff), (uint8_t)(cap >> 8), 0x1f, 0xff};
    htCap[15] = wide40 ? 150 : 72; htCap[17] = 1;
    memcpy(frame + offset, htCap, sizeof(htCap)); offset += sizeof(htCap);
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
  if ((ap->vht || wide80) && !band24(ap->channel) && offset + 14 + 7 <= capacity) {
    // VHT Capabilities (IE 191, 12B): SGI-80 (0x20), MAX_AMPDU_EXP=3 (64KB), 1SS MCS0..9 (433 Mbps).
    uint8_t vhtCap[14] = {191, 12, 0x20, 0x00, 0x80, 0x01, 0xfe, 0xff, 0xb1, 0x01, 0xfe, 0xff, 0xb1, 0x01};
    memcpy(frame + offset, vhtCap, sizeof(vhtCap)); offset += sizeof(vhtCap);
    // VHT Operation (IE 192, 5B): width=1 (80MHz) or 0 (20/40MHz), center freq seg0, basic MCS 1SS.
    unsigned center80 = 0, sub80 = 0;
    bool ok80 = wide80 && capturePlan(ap->channel, 80, &center80, &sub80);
    uint8_t vhtOp[7] = {192, 5, ok80 ? 1 : 0, ok80 ? (uint8_t)center80 : 0, 0, 0xfc, 0xff};
    memcpy(frame + offset, vhtOp, sizeof(vhtOp)); offset += sizeof(vhtOp);
  }
  if (!ap->open && (apCfg.wpa3Mode || apCfg.transitionMode) && offset + 3 <= capacity) {
    static const uint8_t rsnxe[3] = {244, 1, 0x20}; // WLAN_EID_RSNX, SAE H2E supported.
    memcpy(frame + offset, rsnxe, sizeof(rsnxe)); offset += sizeof(rsnxe);
  }
  if (ap->hasWmm) {
    memcpy(frame + offset, apWmmParamIe, sizeof(apWmmParamIe)); offset += sizeof(apWmmParamIe);
  }
  if (apP2pIeLen && offset + apP2pIeLen <= capacity) {
    memcpy(frame + offset, apP2pIe, apP2pIeLen); offset += apP2pIeLen;
  }
  return offset;
}

// AP beacon body (no FCS/descriptor) with dynamic 3-byte TIM PVB covering AID 1..16.
// When csa is active, appends the Channel Switch Announcement IE (37) with its count.
static size_t apBeaconTimEx(uint8_t frame[512], const struct Beacon *ap,
                            uint8_t dtimCtrl, const uint8_t pvb[3], size_t *timOffsetOut,
                            const struct ApCsaState *csa) {
  if (!ap || (!ap->open && (!ap->privacy || !ap->rsnLength)) || !ap->ssidLength ||
      !apChannel(ap->channel) || !ap->rateCount || ap->rateCount > 8) return 0;
  memset(frame, 0, 512); frame[0] = 0x80;
  memset(frame + 4, 0xff, 6);
  memcpy(frame + 10, ap->bssid, 6); memcpy(frame + 16, ap->bssid, 6);
  WPA_PUT_LE16(frame + 32, 100); WPA_PUT_LE16(frame + 34, ap->open ? 0x01 : 0x11); // ESS [+ privacy].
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
  if (!ap->open && ap->rsnLength) {
    if (offset + ap->rsnLength > 512) return 0;
    memcpy(frame + offset, ap->rsn, ap->rsnLength); offset += ap->rsnLength;
  }
  offset = apAppendHtWmmIes(frame, offset, 512, ap);
  if (csa && csa->active && offset + 5 <= 512) {
    uint8_t ie[5];
    apCsaIe(ie, csa->targetChannel, csa->periodsLeft);
    memcpy(frame + offset, ie, 5); offset += 5;
  }
  return offset;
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

static void apInitStaLease(struct ApSta *sta, unsigned slot) {
  forced_memzero(&sta->lease, sizeof(sta->lease));
  sta->lease.config = (struct DhcpLease){
    .server = 0xc0a84d01,
    .address = 0xc0a84d02u + slot,
    .mask = 0xffffff00,
    .seconds = 600
  };
}

static void apResetSta(struct ApSession *s, struct ApSta *sta) {
  if (!sta) return;
  if (sta->sm) wpa_auth_sta_deinit(sta->sm);
  sae_clear_data(&sta->sae);
  forced_memzero(sta, sizeof(*sta));
  if (s) s->timDirty = true;
}

static struct ApSta *apAllocSta(struct ApSession *s, const uint8_t mac[6], uint64_t now) {
  if (!s || !mac || !unicastMac(mac) || !memcmp(mac, s->ap.bssid, 6)) return NULL;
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
      apInitStaLease(sta, i);
      return sta;
    }
  }
  return NULL;
}

static bool apAnySleeping(const struct ApSession *s) {
  if (!s) return false;
  for (unsigned i = 0; i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && s->stas[i].authorized && s->stas[i].sleeping) return true;
  return false;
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

static int apSessionKey(void *ctx, int vlan, enum wpa_alg algorithm,
                        const uint8_t *address, int index, uint8_t *key,
                        size_t length, enum key_flag flags) {
  struct ApSession *s = ctx;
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
    forced_memzero(sta->queued, sizeof(sta->queued));
    sta->queuedLength = 0;
    return 0;
  }
  if (algorithm == WPA_ALG_BIP_CMAC_128) {
    if (s->failure || vlan || length != 16 || !key || (index != 4 && index != 5))
      return apSessionFail(s);
    unsigned slot = (unsigned)(index - 4);
    memcpy(s->igtk[slot], key, 16);
    s->igtkIpn[slot] = 0;
    s->igtkSet[slot] = true;
    s->igtkActive = slot;
    s->igtkActiveSet = true;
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
      if (sta->pairwise == 2 && memcmp(sta->ptk, key, 16)) {
        memcpy(sta->prevPtk, sta->ptk, 16);
        memcpy(sta->prevRxPn, sta->rxPn, sizeof(sta->rxPn));
        sta->prevPtkAt = monotonicMs();
        sta->prevPtkValid = true;
        sta->txPn = 0;
        memset(sta->rxPn, 0, sizeof(sta->rxPn));
      } else if (sta->pairwise == 1 && sta->prevPtkValid) {
        sta->txPn = 0;
        memset(sta->rxPn, 0, sizeof(sta->rxPn));
      }
      memcpy(sta->ptk, key, 16);
      sta->pairwise = 2;
      sta->mgmtTxPn = 0;
      sta->mgmtRxPn = 0;
      sta->camDirty = true;
      return 0;
    }
    return -1;
  } else {
    if ((index != 1 && index != 2) || flags != KEY_FLAG_GROUP_TX_DEFAULT)
      return apSessionFail(s);
    if (s->installed && s->groupIndex == (unsigned)index && !memcmp(s->gtk, key, 16)) return 0;
    memcpy(s->gtk, key, 16);
    s->groupIndex = (unsigned)index;
    s->groupTxPn = 0;
    s->installed++;
    s->gtkCamDirty = true;
    return 0;
  }
}

static const uint8_t *apSessionPsk(void *ctx, const uint8_t *address,
                                   const uint8_t *p2p, const uint8_t *previous,
                                   size_t *length, int *vlan) {
  struct ApSession *s = ctx; (void)p2p;
  if (length) *length = 32;
  if (vlan) *vlan = 0;
  if (previous || !address || !apFindSta(s, address)) return NULL;
  return s->psk;
}

static int apSessionQueue(void *ctx, const uint8_t *address, const uint8_t *data,
                          size_t length, int encrypted) {
  struct ApSession *s = ctx;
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
  struct ApSession *s = ctx;
  struct ApSta *sta = apFindSta(s, address);
  if (!sta) return;
  if (variable == WPA_EAPOL_authorized) sta->authorized = value != 0 && !s->failure;
}

static int apSessionForEachSta(void *ctx, int (*cb)(struct wpa_state_machine *sm, void *cb_ctx),
                               void *cb_ctx) {
  struct ApSession *s = ctx;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (!s->stas[i].inUse || !s->stas[i].sm) continue;
    int r = cb(s->stas[i].sm, cb_ctx);
    if (r) return r;
  }
  return 0;
}

static int apSessionGetSeqnum(void *ctx, const uint8_t *addr, int idx, uint8_t *seq) {
  struct ApSession *s = ctx;
  uint64_t pn = 0;
  if (!addr || is_broadcast_ether_addr(addr)) {
    // wpa_auth requests GN (GTK, 1or2) and GN_igtk (IGTK, 4or5) sequence numbers here.
    if (idx == 4 || idx == 5) pn = s->igtkIpn[idx - 4];
    else if ((unsigned)idx == s->groupIndex) pn = s->groupTxPn;
  } else {
    struct ApSta *sta = apFindSta(s, addr);
    if (sta) pn = sta->txPn;
  }
  for (unsigned i = 0; i < 6; i++) seq[i] = (uint8_t)(pn >> (8 * i));
  return 0;
}

static void apSessionDisconnect(void *ctx, const uint8_t *addr, uint16_t reason) {
  struct ApSession *s = ctx;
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
static size_t apBipProtect(struct ApSession *s, uint8_t *frame, size_t lenNoFcs, size_t capacity) {
  if (!s || !frame || lenNoFcs < 26 || lenNoFcs + 18 > capacity || !s->igtkActiveSet ||
      s->igtkActive > 1) return 0;
  unsigned slot = s->igtkActive;
  if (!s->igtkSet[slot] || s->igtkIpn[slot] >= UINT64_C(0xffffffffffff)) return 0;
  uint64_t ipn = s->igtkIpn[slot] + 1;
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
  int macErr = omac1_aes_128_vector(s->igtk[slot], 2, addr, len, mac);
  if (!macErr) memcpy(mmie + 10, mac, 8);
  forced_memzero(mac, sizeof(mac));
  if (macErr) return 0;
  s->igtkIpn[slot] = ipn;
  return lenNoFcs + 18;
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
  size_t rawLen = apDisconnectRaw(raw, sta->mac, s->ap.bssid, 0xc0, reason);
  if (sta->pmfActive) return apMgmtProtect(sta, raw, rawLen, buffer, s->ap.channel, 18);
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
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, s->ap.bssid, 6);
  memcpy(raw + 16, s->ap.bssid, 6);
  raw[24] = 8; raw[25] = 0;
  WPA_PUT_LE16(raw + 26, mid);
  return apMgmtProtect(sta, raw, sizeof(raw), buffer, s->ap.channel, 18);
}

// CCMP-protected SA Query Response (Category 8, Action 1) echoing reqPlain[26..27].
static size_t apSaQueryResponse(struct ApSession *s, struct ApSta *sta, const uint8_t *reqPlain,
                                uint8_t buffer[4096]) {
  uint8_t raw[28] = {0};
  raw[0] = 0xd0;
  memcpy(raw + 4, sta->mac, 6);
  memcpy(raw + 10, s->ap.bssid, 6);
  memcpy(raw + 16, s->ap.bssid, 6);
  raw[24] = 8; raw[25] = 1;
  raw[26] = reqPlain[26]; raw[27] = reqPlain[27];
  return apMgmtProtect(sta, raw, sizeof(raw), buffer, s->ap.channel, 18);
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
  if ((frame[1] & 0x87) || (frame[22] & 15) || memcmp(frame + 4, s->ap.bssid, 6) ||
      memcmp(frame + 16, s->ap.bssid, 6)) return AP_DISCONNECT_IGNORE;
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
  uint8_t raw[31];
  size_t rawLen = apCsaActionRaw(raw, sta->mac, s->ap.bssid, channel, count);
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
  if (s->pmfEnabled) {
    if (!s->igtkActiveSet) return 0;
    rawLen = apBipProtect(s, raw, rawLen, sizeof(raw));
    if (!rawLen) return 0;
  }
  memset(buffer, 0, 80);
  memcpy(buffer + 40, raw, rawLen);
  txDescriptor(buffer, rawLen, s->ap.channel, 18);
  return 40 + rawLen;
}

static void stopApSession(struct ApSession *s) {
  if (!s) return;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    if (s->stas[i].sm) wpa_auth_sta_deinit(s->stas[i].sm);
    sae_clear_data(&s->stas[i].sae);
  }
  if (s->auth) wpa_deinit(s->auth);
  forced_memzero(s, sizeof(*s));
}

static int startApSession(struct ApSession *s, const struct Beacon *ap, const uint8_t pmk[32]) {
  if (!s || !ap || (!ap->open && !pmk) || s->auth) return LIBUSB_ERROR_INVALID_PARAM;
  memset(s, 0, sizeof(*s));
  s->ap = *ap;
  s->ap.hasHt = true;
  s->ap.hasHtOperation = true;
  s->ap.hasWmm = true;
  if (apCfg.width >= 40) s->ap.ht40 = true;
  if (apCfg.width == 80 && !band24(ap->channel)) { s->ap.vht = true; s->ap.vht80 = true; }
  s->open = ap->open;
  if (secCfg.hasPassphrase) {
    snprintf(s->passphrase, sizeof(s->passphrase), "%s", secCfg.passphrase);
    s->hasPassphrase = true;
  }
  if (s->open) {
    uint8_t beacon[512];
    if (!apBeacon(beacon, &s->ap)) { stopApSession(s); return LIBUSB_ERROR_IO; }
    return 0;
  }
  memcpy(s->psk, pmk, 32);
  static const struct wpa_auth_callbacks callbacks = {
    .set_key = apSessionKey,
    .get_psk = apSessionPsk,
    .send_eapol = apSessionQueue,
    .set_eapol = apSessionEapol,
    .for_each_sta = apSessionForEachSta,
    .get_seqnum = apSessionGetSeqnum,
    .disconnect = apSessionDisconnect
  };
  int keyMgmt = WPA_KEY_MGMT_PSK;
  enum mfp_options mfpOpt = NO_MGMT_FRAME_PROTECTION;
  bool explicitPmf = secCfg.pmfExplicit && secCfg.pmfMode != PMF_OFF;
  if (apCfg.wpa3Mode) {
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
  struct wpa_auth_config config = {
    .wpa = WPA_PROTO_RSN,
    .wpa_key_mgmt = keyMgmt,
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
    .wpa_pairwise_update_count = 4
  };
  s->auth = wpa_init(ap->bssid, &config, &callbacks, s);
  if (!s->auth) { stopApSession(s); return LIBUSB_ERROR_NO_MEM; }
  size_t length;
  const uint8_t *ie = wpa_auth_get_wpa_ie(s->auth, &length);
  uint8_t beacon[512];
  if (!ie || length > sizeof(s->ap.rsn)) { stopApSession(s); return LIBUSB_ERROR_IO; }
  memcpy(s->ap.rsn, ie, length); s->ap.rsnLength = (uint16_t)length;
  if (!apBeacon(beacon, &s->ap) || wpa_init_keys(s->auth) || s->failure) {
    stopApSession(s); return LIBUSB_ERROR_IO;
  }
  return 0;
}

// AP-side WPA3-SAE Group 19 (H&P + H2E) authentication handler.
// Returns reply frame length (in txBuffer with 40B TX desc) or 0 if ignored.
static size_t apHandleSaeAuth(struct ApSession *s, const uint8_t *frame, size_t lenNoFcs,
                              uint8_t txBuffer[512]) {
  if (!s || s->open || !s->auth || !s->hasPassphrase ||
      (!apCfg.wpa3Mode && !apCfg.transitionMode) ||
      !frame || lenNoFcs < 30 || frame[0] != 0xb0) return 0;
  uint16_t alg = WPA_GET_LE16(frame + 24);
  uint16_t seq = WPA_GET_LE16(frame + 26);
  uint16_t status = WPA_GET_LE16(frame + 28);
  if (alg != 3 || (seq != 1 && seq != 2)) return 0;
  uint64_t now = monotonicMs();
  struct ApSta *sta = apAllocSta(s, frame + 10, now);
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
        struct sae_pt *pt = sae_derive_pt(allowedGroups, s->ap.ssid, s->ap.ssidLength,
                                          (const u8 *)s->passphrase, strlen(s->passphrase), NULL, 0);
        if (pt) {
          prep = sae_prepare_commit_pt(&sta->sae, pt, s->ap.bssid, sta->mac, NULL, NULL);
          sae_deinit_pt(pt);
        }
      } else {
        prep = sae_prepare_commit(s->ap.bssid, sta->mac,
                                  (const u8 *)s->passphrase, strlen(s->passphrase), &sta->sae);
      }
      if (!prep && !sae_process_commit(&sta->sae)) {
        outStatus = h2e ? 126 : 0;
        sae_write_commit(&sta->sae, resp, NULL, NULL, 0);
        sta->saeUsed = true; sta->saeConfirmed = false;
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
      memcpy(f + 10, s->ap.bssid, 6);
      memcpy(f + 16, s->ap.bssid, 6);
      WPA_PUT_LE16(f + 24, 3);
      WPA_PUT_LE16(f + 26, 1);
      WPA_PUT_LE16(f + 28, outStatus);
      if (bodyLen) memcpy(f + 30, wpabuf_head(resp), bodyLen);
      txDescriptor(txBuffer, 30 + bodyLen, s->ap.channel, 18);
      outLen = 40 + 30 + bodyLen;
    }
  } else if (seq == 2 && sta->saeUsed) {
    if (sae_check_confirm(&sta->sae, frame + 30, lenNoFcs - 30, NULL) == 0) {
      sae_write_confirm(&sta->sae, resp);
      memcpy(sta->saePmkid, sta->sae.pmkid, 16);
      (void)wpa_auth_pmksa_add_sae(s->auth, sta->mac, sta->sae.pmk, SAE_PMK_LEN,
                                   sta->sae.pmkid, WPA_KEY_MGMT_SAE, false, 0);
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
      memcpy(f + 10, s->ap.bssid, 6);
      memcpy(f + 16, s->ap.bssid, 6);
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

// Associate/reassociate a station, passing BOTH RSN IE and optional RSNXE (critical for iOS!).
static int associateApSta(struct ApSession *s, const uint8_t peer[6],
                          const uint8_t *rsn, size_t rsnLen,
                          const uint8_t *rsnxe, size_t rsnxeLen,
                          const struct ieee802_11_elems *elems,
                          struct ApSta **outSta) {
  if (!s || (!s->open && (!s->auth || !rsn || !rsnLen || rsnLen > 257)) ||
      !peer || !unicastMac(peer) || !memcmp(peer, s->ap.bssid, 6) ||
      rsnxeLen > 18 || s->failure)
    return LIBUSB_ERROR_INVALID_PARAM;
  uint64_t now = monotonicMs();
  struct ApSta *sta = apAllocSta(s, peer, now);
  if (!sta) return LIBUSB_ERROR_NO_MEM;
  if (sta->sm) {
    wpa_auth_sta_deinit(sta->sm);
    sta->sm = NULL;
    forced_memzero(sta->ptk, sizeof(sta->ptk));
    forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
    sta->prevPtkValid = false;
    sta->pairwise = 0;
    sta->authorized = false;
    sta->pmfActive = false;
    sta->mgmtTxPn = 0;
    sta->mgmtRxPn = 0;
    sta->saQueryAtMs = 0;
    sta->saQueryMid = 0;
    sta->queuedLength = 0;
    sta->disconnectPending = false;
    sta->sleeping = false;
    sta->psCount = 0;
    sta->psHead = 0;
    s->timDirty = true;
  }
  if (s->open) {
    sta->open = true;
    sta->authenticated = true;
    sta->associated = true;
    sta->authorized = true;
    sta->pairwise = 2; // Open network: authorized immediately with plaintext data.
    sta->authAt = now; sta->lastRxMs = now;
  } else {
    sta->sm = wpa_auth_sta_init(s->auth, peer, NULL);
    if (!sta->sm) return LIBUSB_ERROR_NO_MEM;
    if (sta->saeConfirmed) wpa_auth_add_sae_pmkid(sta->sm, sta->saePmkid);
    int frequency = (int)channelFrequency(s->ap.channel);
    int val = wpa_validate_wpa_ie(s->auth, sta->sm, frequency, rsn, rsnLen,
                                  rsnxe, rsnxeLen, NULL, 0, NULL, 0, NULL, false);
    if (val != WPA_IE_OK || wpa_auth_sta_associated(s->auth, sta->sm) || s->failure) {
      wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
      return val == WPA_MGMT_FRAME_PROTECTION_VIOLATION ? WPA_MGMT_FRAME_PROTECTION_VIOLATION
                                                        : LIBUSB_ERROR_IO;
    }
    memcpy(sta->rsn, rsn, rsnLen); sta->rsnLength = rsnLen;
    if (rsnxe && rsnxeLen) { memcpy(sta->rsnxe, rsnxe, rsnxeLen); sta->rsnxeLength = rsnxeLen; }
    else sta->rsnxeLength = 0;
    // wpa_validate_wpa_ie already rejected MFPR/MFPC/BIP mismatches; record the result.
    sta->pmfActive = s->pmfEnabled && wpa_auth_uses_mfp(sta->sm);
    sta->authenticated = true;
    sta->associated = true;
    sta->authAt = now;
    sta->lastRxMs = now;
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

static int associateApSession(struct ApSession *s, const uint8_t peer[6],
                              const uint8_t *rsn, size_t length) {
  return associateApSta(s, peer, rsn, length, NULL, 0, NULL, NULL);
}

static size_t apEncryptEx(struct ApSession *s, const uint8_t source[6],
                          const uint8_t destination[6], const uint8_t *payload,
                          size_t length, uint8_t buffer[4096], bool moreData, bool useHiq) {
  if (!s || s->failure || !source || !destination || !payload || !buffer ||
      !unicastMac(source) || !length || length > 4000)
    return 0;
  bool group = is_multicast_ether_addr(destination);
  struct ApSta *sta = NULL;
  if (group) {
    if (!s->open && (!s->installed || (s->groupIndex != 1 && s->groupIndex != 2))) return 0;
    bool anyAuth = false;
    for (unsigned i = 0; i < AP_MAX_STAS; i++)
      if (s->stas[i].inUse && s->stas[i].authorized && (s->open || s->stas[i].pairwise == 2)) { anyAuth = true; break; }
    if (!anyAuth) return 0;
  } else {
    sta = apFindSta(s, destination);
    if (!sta || !sta->authorized || (!s->open && sta->pairwise != 2)) return 0;
  }
  bool useQos = !group && sta && sta->qos;
  size_t header = useQos ? 26 : 24;
  memset(buffer, 0, 80);
  uint8_t *frame = buffer + 40;
  frame[0] = useQos ? 0x88 : 0x08;
  frame[1] = (s->open ? 0x02 : 0x42) | (moreData ? 0x20 : 0);
  uint16_t seq = 0;
  if (useQos) {
    seq = sta->txSeq[0];
    sta->txSeq[0] = (seq + 1) & 0xfff;
    WPA_PUT_LE16(frame + 22, seq << 4);
    frame[24] = 0;
  }
  memcpy(frame + 4, destination, 6);
  memcpy(frame + 10, s->ap.bssid, 6);
  memcpy(frame + 16, source, 6);
  size_t mpduLen = header + length;
  bool hwOffload = !s->open && s->hwCryptoActive;
  if (s->open) {
    memcpy(frame + header, payload, length);
  } else {
    uint64_t *counter = group ? &s->groupTxPn : &sta->txPn;
    if (*counter >= UINT64_C(0xffffffffffff)) return 0;
    uint64_t pn = ++*counter;
    uint8_t *iv = frame + header;
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8);
    iv[3] = (uint8_t)(0x20 | (group ? (s->groupIndex << 6) : 0));
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
    if (hwOffload) {
      memcpy(iv + 8, payload, length);
      mpduLen = header + 8 + length;
    } else {
      uint8_t aad[24], nonce[13];
      size_t aadLength = ccmpHeader(frame, header, pn, aad, nonce);
      if (!aadLength || ccm(true, group ? s->gtk : sta->ptk, nonce, aad, aadLength,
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
  return apEncryptEx(s, source, destination, payload, length, buffer, false, false);
}

static size_t apStaEapolFrame(struct ApSession *s, struct ApSta *sta, uint8_t buffer[4096]) {
  if (!s || !sta || !sta->sm || s->failure || sta->queuedLength < 4 ||
      sta->queuedLength > sizeof(sta->queued))
    return 0;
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
    memcpy(frame + 10, s->ap.bssid, 6);
    memcpy(frame + 16, s->ap.bssid, 6);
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
  memcpy(frame + 10, s->ap.bssid, 6);
  memcpy(frame + 16, s->ap.bssid, 6);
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
  if (!s->auth || !frame || length < 36) return 0;
  struct ApSta *sta = apFindSta(s, frame + 10);
  if (!sta || !sta->sm) return 0;
  const uint8_t *payload;
  size_t size = directionalEapol(frame, length, s->ap.bssid, sta->mac, true, &payload);
  if (size < 4 || size > 2048) return 0;
  uint8_t message[2048];
  memcpy(message, payload, size);
  wpa_receive(s->auth, sta->sm, message, size);
  forced_memzero(message, size);
  return s->failure ? s->failure : 1;
}

static size_t apDecryptStaEx(struct ApSession *s, const uint8_t *frame, size_t length,
                             bool hwDecrypted, uint8_t plain[4096],
                             struct ApSta **outSta, bool *eapolHandled) {
  if (outSta) *outSta = NULL;
  if (eapolHandled) *eapolHandled = false;
  if (!s || s->failure || !frame || length < 36 || memcmp(frame + 4, s->ap.bssid, 6))
    return 0;
  struct ApSta *sta = apFindSta(s, frame + 10);
  if (!sta || (s->open ? !sta->authorized : !sta->pairwise)) return 0;
  if (s->open) {
    if ((frame[1] & 0x47) != 0x01) return 0;
    size_t header = dataHeaderLength(frame, length);
    if (!header || length <= header + 4 || (frame[0] == 0x88 && (frame[24] & 0x80))) return 0;
    size_t size = length - header - 4;
    if (!size || size > 4096) return 0;
    memcpy(plain, frame + header, size);
    if (outSta) *outSta = sta;
    return size;
  }
  if (length < 44 || (frame[1] & 0x47) != 0x41) return 0;
  size_t header = dataHeaderLength(frame, length);
  if (!header || (frame[0] == 0x88 && (frame[24] & 0x80))) return 0;
  if (hwDecrypted) {
    if (length <= header + 12) return 0;
    const uint8_t *iv = frame + header;
    if (iv[2] || iv[3] != 0x20) return 0;
    unsigned tid = frame[0] == 0x88 ? frame[24] & 15 : 16;
    uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
    for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
    if (sta->pairwise != 2 || pn <= sta->rxPn[tid]) return 0;
    size_t size = length - header - 12; // HW stripped 8B MIC (BIT_APP_MIC=0).
    if (!size || size > 4096) return 0;
    sta->rxPn[tid] = pn;
    memcpy(plain, iv + 8, size);
    if (size >= 12 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
        !memcmp(frame + 16, s->ap.bssid, 6) && sta->sm) {
      wpa_receive(s->auth, sta->sm, plain + 8, size - 8);
      if (eapolHandled) *eapolHandled = true;
      return 0;
    }
    if (outSta) *outSta = sta;
    return size;
  }
  if (length <= header + 20) return 0;
  const uint8_t *iv = frame + header;
  if (iv[2] || iv[3] != 0x20) return 0;
  unsigned tid = frame[0] == 0x88 ? frame[24] & 15 : 16;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  size_t size = length - header - 20;
  if (size > 4096) return 0;
  uint8_t aad[24], nonce[13], tag[8];
  size_t aadLength = ccmpHeader(frame, length, pn, aad, nonce);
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
  if (size >= 12 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
      !memcmp(frame + 16, s->ap.bssid, 6) && sta->sm) {
    uint8_t message[2048];
    size_t eapolLen = size - 8;
    if (eapolLen <= sizeof(message)) {
      memcpy(message, plain + 8, eapolLen);
      wpa_receive(s->auth, sta->sm, message, eapolLen);
      forced_memzero(message, eapolLen);
      if (eapolHandled) *eapolHandled = true;
    }
    return 0;
  }
  return sta->authorized ? size : 0;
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

// True when the eFuse power indices for channel/width are all valid (same rule as apRadioTest setup).
static bool apRatePowersValid(const uint8_t efuse[512], unsigned channel, unsigned width) {
  int cck = band24(channel) ? txPower(efuse, channel, POWER_CCK) : 0;
  int ofdm = txPower(efuse, channel, POWER_OFDM);
  int ht = txPower(efuse, channel, width >= 40 ? POWER_HT40 : POWER_HT20);
  int vht = (width == 80) ? txPower(efuse, channel, POWER_VHT80) : 0;
  return cck >= 0 && ofdm >= 0 && ht >= 0 && vht >= 0;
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

// Write the full beacon (with optional CSA IE 37) into the running beacon template (EP 0x05).
static int beaconWrite(libusb_device_handle *usb, struct ApSession *s, uint8_t dtimCtrl,
                       const uint8_t pvb[3]) {
  if (!s || monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint8_t buffer[552];
  size_t timOff = 0;
  size_t length = apBeaconTimEx(buffer + 40, &s->ap, dtimCtrl, pvb, &timOff, &s->csa);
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
  }
  return result;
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
  if (!result) result = calibrateRadio(usb, center, width);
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
  if (!result) result = beaconUpload(usb, &s->ap); // Final beacon has no IE 37.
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

static int apTransmitData(libusb_device_handle *usb, struct ApSession *s,
                          const uint8_t source[6], const uint8_t destination[6],
                          const uint8_t *payload, size_t length, uint8_t txBuffer[4096]) {
  if (is_multicast_ether_addr(destination)) {
    bool sleep = apAnySleeping(s);
    size_t n = apEncryptEx(s, source, destination, payload, length, txBuffer, sleep, sleep);
    if (!n) return 0;
    if (sleep) {
      int r = transmitFrame(usb, 0x05, txBuffer, n);
      if (r == 0) (void)beaconUpdateTim(usb, s, true);
      return r;
    }
    return transmitFrame(usb, 0x08, txBuffer, n);
  }
  struct ApSta *sta = apFindSta(s, destination);
  if (!sta || !sta->authorized || sta->pairwise != 2) return 0;
  if (sta->sleeping) {
    (void)apPsQueueFrame(s, sta, source, payload, length);
    return beaconUpdateTim(usb, s, false);
  }
  size_t n = apEncryptEx(s, source, destination, payload, length, txBuffer, false, false);
  return n ? transmitFrame(usb, 0x08, txBuffer, n) : 0;
}

static int apDrainSleepingSta(libusb_device_handle *usb, struct ApSession *s,
                              struct ApSta *sta, bool singleFrame, uint8_t txBuffer[4096]) {
  struct ApPsFrame item;
  while (sta->psCount && apPsDequeueFrame(s, sta, &item)) {
    bool more = sta->psCount > 0;
    size_t n = apEncryptEx(s, item.source, sta->mac, item.data, item.length, txBuffer, more, false);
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
    if (!sta->queuedLength) continue;
    size_t length = apStaEapolFrame(s, sta, txBuffer);
    if (!length) return LIBUSB_ERROR_IO;
    int r = transmitFrame(usb, 0x08, txBuffer, length);
    forced_memzero(sta->queued, sizeof(sta->queued));
    sta->queuedLength = 0;
    sta->queuedEncrypted = false;
    if (r) return r;
  }
  return 0;
}

static int apSyncCam(libusb_device_handle *usb, struct ApSession *s) {
  if (!usb || !s || !hwCryptoCfg.enabled || s->open) return 0;
  static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  bool any = s->gtkCamDirty;
  for (unsigned i = 0; !any && i < AP_MAX_STAS; i++)
    if (s->stas[i].inUse && s->stas[i].camDirty) any = true;
  if (!any) return 0;
  if (!s->hwCryptoActive) TRY(camClearAll(usb));
  if (s->gtkCamDirty && s->installed && (s->groupIndex == 1 || s->groupIndex == 2)) {
    TRY(camWriteEntry(usb, s->groupIndex, bcast, s->groupIndex, true, s->gtk));
    s->gtkCamDirty = false;
  }
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse || !sta->camDirty || sta->pairwise != 2) continue;
    unsigned slot = 3u + sta->aid; // Slots 4..19
    TRY(camWriteEntry(usb, slot, sta->mac, 0, false, sta->ptk));
    sta->camDirty = false;
  }
  TRY(camEnableEngine(usb, true));
  s->hwCryptoActive = true;
  return 0;
}

// Multi-client HT20/HT40/VHT80/WMM/PS/Rekey/HW-CAM/Open/WPA3 AP radio loop.
static int apRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                       const char *ssid, unsigned channel, const uint8_t pmk[32]) {
  const uint8_t *own = activeOwnMac(efuse);
  if (monitorOnly || (!apCfg.openMode && !pmk) || !ssid || !*ssid || strlen(ssid) > 32 ||
      !apChannel(channel) || !unicastMac(own)) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned width = apCfg.width ? apCfg.width : 20u;
  if (width == 80 && band24(channel)) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned center = channel, side = 0;
  if (width > 20 && !capturePlanEx(channel, width, apCfg.secondaryDir, &center, &side))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (!apRatePowersValid(efuse, channel, width)) return LIBUSB_ERROR_NOT_SUPPORTED;
  unsigned l1 = 0;
  if (width == 20) TRY(setChannel(usb, channel, efuse));
  else TRY(setRadioChannelDir(usb, efuse, channel, width, apCfg.secondaryDir, &l1));
  TRY(calibrateRadio(usb, center, width));
  if (eloop_init()) return LIBUSB_ERROR_OTHER;
  struct ApSession s = {0};
  struct Beacon profile = {.channel=(uint8_t)channel,
                           .capability=(uint16_t)(apCfg.openMode ? 0x01 : 0x11),
                           .privacy=!apCfg.openMode, .open=apCfg.openMode,
                           .ht40=(width >= 40), .vht=(width == 80), .vht80=(width == 80),
                           .rateCount=8};
  const uint8_t rates2[] = {0x82,0x84,0x8b,0x96,12,24,48,108};
  const uint8_t rates5[] = {0x8c,18,0x98,36,0xb0,72,96,108};
  memcpy(profile.rates, band24(channel) ? rates2 : rates5, 8);
  memcpy(profile.bssid, own, 6);
  profile.ssidLength = (uint8_t)strlen(ssid); memcpy(profile.ssid, ssid, profile.ssidLength);
  int result = startApSession(&s, &profile, pmk);
  uint8_t *rxBuffer = NULL, txBuffer[4096], plain[4096], replyData[4096], destination[6];
  bool localReplySent = false;
  if (result) goto done;
  // RCR 0x608: 0x9000282e (+ BIT_VHT_DACK 1<<26 when VHT80 active).
  uint32_t rcrVal = 0x9000282eu | (width == 80 ? (1u << 26) : 0u);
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
  if (!result) result = beaconUpload(usb, &s.ap);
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
  printf("AP %s started: SSID=%s channel=%u %s%u+WMM+PS+rekey (%s%s); up to %u clients, %s\n",
         apShareMode ? "share-test" : apLocalMode ? "local" : "test", ssid, channel,
         width == 80 ? "VHT" : "HT", width,
         apCfg.openMode ? "Open" : apCfg.wpa3Mode ? "WPA3-SAE" : apCfg.transitionMode ? "WPA2/WPA3" : "WPA2-PSK",
         hwCryptoCfg.enabled && !apCfg.openMode ? "+HW-CAM" : "",
         AP_MAX_STAS, apShareMode ? "native IPv4/IPv6 sharing" : "local DHCP (192.168.77.2..17)");
  if (jsonOutput) {
    printf("{\"type\":\"ap_ready\",\"ssid\":");
    jsonPrintEscaped((const uint8_t *)ssid, strlen(ssid));
    printf(",\"channel\":%u,\"width\":%u,\"mode\":\"%s\",\"security\":\"%s\",\"max_clients\":%u}\n",
           channel, width, apShareMode ? "share" : apLocalMode ? "local" : "test",
           apCfg.openMode ? "Open" : apCfg.wpa3Mode ? "WPA3-SAE" : apCfg.transitionMode ? "WPA2/WPA3" : "WPA2-PSK",
           AP_MAX_STAS);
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
      if (sta->authorized && (s.open || sta->pairwise == 2)) {
        authCount++;
        if (sta->sleeping) sleepCount++;
        if (!sta->announced) {
          sta->announced = true;
          printf("AP station AID=%u (%02x:%02x:%02x:%02x:%02x:%02x) authorized (%s%s)%s\n",
                 sta->aid, sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
                 sta->vht ? "VHT" : sta->ht ? "HT" : "legacy", sta->qos ? "+WMM" : "",
                 apShareMode ? "; added to vmnet broker" : "");
          if (jsonOutput)
            printf("{\"type\":\"ap_client\",\"event\":\"join\",\"aid\":%u,\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"phy\":\"%s\"}\n",
                   sta->aid, sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
                   sta->vht ? "VHT" : sta->ht ? "HT" : "legacy");
          if (apShareMode && !sta->shareAdded) {
            if (apShareControlClient('A', sta->mac)) { result = LIBUSB_ERROR_IO; break; }
            sta->shareAdded = true;
          }
        }
        if (now >= sta->lastRxMs && now - sta->lastRxMs >= AP_INACTIVITY_MS) {
          printf("AP station AID=%u timed out (idle %us); disconnecting\n", sta->aid, AP_INACTIVITY_MS / 1000);
          sta->disconnectPending = true; sta->disconnectReason = 4;
        }
      } else if (now >= sta->authAt && now - sta->authAt >= AP_AUTH_TIMEOUT_MS) {
        printf("AP station AID=%u timed out before authorization; cleared\n", sta->aid);
        if (apShareMode && sta->shareAdded) (void)apShareControlClient('D', sta->mac);
        apResetSta(&s, sta);
        continue;
      }
      if (!apShareMode && apLeaseTick(&sta->lease, now) < 0) { result = LIBUSB_ERROR_IO; break; }
    }
    if (result) break;
    if (usb) {
      result = apSyncCam(usb, &s);
      if (result) break;
      (void)phyDmTick(usb, &activePhyDm, liveChannel, authCount > 0, 35, true, now);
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
    // On real hardware, aggregate non-HIQ EP 0x08 frames into TxAggBatch + async bulk OUT ring!
    if (apShareMode && apShare.fd >= 0) {
      struct TxAggBatch apBatch;
      txAggReset(&apBatch);
      for (unsigned i = 0; i < 16 && !(i && rxPending()); i++) {
        struct iovec iov = {.iov_base=replyData, .iov_len=sizeof(replyData)};
        struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1};
        ssize_t size = recvmsg(apShare.fd, &message, MSG_DONTWAIT);
        if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (size < 0 || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) { result = LIBUSB_ERROR_IO; break; }
        if (size < 14 || size > 1514 || !unicastMac(replyData + 6) ||
            !apAllowedEthernetDest(&s, replyData)) continue;
        uint8_t snapPayload[1508] = {0xaa, 0xaa, 3, 0, 0, 0};
        memcpy(snapPayload + 6, replyData + 12, (size_t)size - 12);
        bool isMcast = is_multicast_ether_addr(replyData);
        struct ApSta *dstSta = isMcast ? NULL : apFindSta(&s, replyData);
        bool canAgg = usb && usbContext && ((!isMcast && dstSta && !dstSta->sleeping) || (isMcast && !apAnySleeping(&s)));
        if (canAgg) {
          size_t txLen = apEncryptEx(&s, replyData + 6, replyData, snapPayload, (size_t)size - 6, txBuffer, false, false);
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
          result = apTransmitData(usb, &s, replyData + 6, replyData, snapPayload, (size_t)size - 6, txBuffer);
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
    result = flushAllApEapol(usb, &s, txBuffer);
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
      if (rx.length >= 20 && frame[0] == 0xa4 && !memcmp(frame + 4, s.ap.bssid, 6)) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta && sta->authorized) {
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
      if (rx.length >= 28 && (frame[0] & 0x0c) == 0x08 && (frame[1] & 3) == 1 &&
          !memcmp(frame + 4, s.ap.bssid, 6)) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta && sta->authorized) {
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
      if (rx.length >= 30 && (frame[0] == 0xa0 || frame[0] == 0xc0) &&
          !(frame[1] & 0x87) && !(frame[22] & 15) &&
          !memcmp(frame + 4, s.ap.bssid, 6) && !memcmp(frame + 16, s.ap.bssid, 6)) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (sta) {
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
            if (s.hwCryptoActive && usb) (void)camClearEntry(usb, 3u + sta->aid);
            if (apShareMode && sta->shareAdded) (void)apShareControlClient('D', sta->mac);
            apResetSta(&s, sta);
            if (!apLocalMode && !apShareMode) { result = SESSION_LINK_LOST; break; }
          }
        }
        continue;
      }
      // Action frames (0xd0): robust categories must be CCMP-protected from PMF stations.
      // Answer an SA Query Request (Category 8, Action 0) with an encrypted SA Query Response.
      if (rx.length >= 26 && frame[0] == 0xd0 &&
          !memcmp(frame + 4, s.ap.bssid, 6) && !memcmp(frame + 16, s.ap.bssid, 6)) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        if (!sta) continue;
        if (frame[1] & 0x40) {
          if (!sta->pmfActive || sta->pairwise != 2) continue;
          uint8_t dec[4096];
          size_t decLen = apMgmtUnprotect(sta, frame, rx.length, dec);
          if (decLen >= 30) {
            sta->lastRxMs = rxTime;
            if (dec[24] == 8 && dec[25] == 0) {
              size_t n = apSaQueryResponse(&s, sta, dec, txBuffer);
              if (n) result = transmitFrame(usb, 0x09, txBuffer, n);
            }
            // BlockAck (category 3) and other robust actions are accepted without AP-side BA state.
          }
          forced_memzero(dec, sizeof(dec));
          continue;
        }
        // Unprotected robust Action frames are dropped for PMF-active stations; others are ignored.
        if (sta->pmfActive && isRobustActionCategory(frame[24])) { seen.pmf++; continue; }
        continue;
      }
      if (localReplySent && !apLocalMode && !apShareMode) continue;
      size_t probe = apProbeReply(&s.ap, s.csa.active ? &s.csa : NULL, frame, rx.length - 4, txBuffer);
      if (probe) { seen.probes++; result = transmitFrame(usb, 0x09, txBuffer, probe); continue; }
      struct ieee802_11_elems elems;
      int request = apManagementRequest(&s.ap, frame, rx.length - 4, &elems);
      if (request == 4) {
        size_t saeLen = apHandleSaeAuth(&s, frame, rx.length - 4, txBuffer);
        if (saeLen) { seen.auths++; result = transmitFrame(usb, 0x09, txBuffer, saeLen); }
      } else if (request == 1) {
        if (apCfg.wpa3Mode && !apCfg.transitionMode) {
          size_t rej = apManagementReply(txBuffer, &s.ap, frame + 10, false, 13, 0); // Auth alg not supported
          if (rej) result = transmitFrame(usb, 0x09, txBuffer, rej);
          seen.rejected++; continue;
        }
        struct ApSta *sta = apAllocSta(&s, frame + 10, rxTime);
        if (!sta) {
          size_t rej = apManagementReply(txBuffer, &s.ap, frame + 10, false, 17, 0);
          if (rej) result = transmitFrame(usb, 0x09, txBuffer, rej);
          seen.rejected++; continue;
        }
        if (sta->sm) {
          if (apShareMode && sta->shareAdded) { (void)apShareControlClient('D', sta->mac); sta->shareAdded = false; }
          wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
          sta->authorized = false; sta->pairwise = 0; sta->announced = false;
          sta->pmfActive = false; sta->mgmtTxPn = 0; sta->mgmtRxPn = 0;
          sta->saQueryAtMs = 0; sta->saQueryMid = 0;
        }
        sta->authenticated = true; sta->authAt = rxTime; sta->lastRxMs = rxTime;
        seen.auths++;
        size_t length = apManagementReply(txBuffer, &s.ap, sta->mac, false, 0, 0);
        result = length ? transmitFrame(usb, 0x09, txBuffer, length) : LIBUSB_ERROR_IO;
      } else if (request == 2 || request == 3) {
        struct ApSta *sta = apFindSta(&s, frame + 10);
        uint16_t status = 0;
        int assocError = 0;
        if (!sta || !sta->authenticated) {
          status = 12; // Unauthenticated
        } else {
          const uint8_t *rsn = elems.rsn_ie ? elems.rsn_ie - 2 : NULL;
          size_t rsnLen = elems.rsn_ie ? elems.rsn_ie_len + 2 : 0;
          const uint8_t *rsnxe = elems.rsnxe ? elems.rsnxe - 2 : NULL;
          size_t rsnxeLen = elems.rsnxe ? elems.rsnxe_len + 2 : 0;
          assocError = associateApSta(&s, sta->mac, rsn, rsnLen, rsnxe, rsnxeLen, &elems, &sta);
          if (assocError)
            status = assocError == WPA_MGMT_FRAME_PROTECTION_VIOLATION
                       ? WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION : 40;
        }
        seen.assocs++;
        if (status) {
          seen.rejected++;
          printf("AP association rejected: status=%u result=%d\n", status, assocError);
        }
        size_t reply = apManagementReply(txBuffer, &s.ap, frame + 10, true, status, status ? 0 : sta->aid);
        if (reply && request == 3) txBuffer[40] = 0x30;
        result = reply ? transmitFrame(usb, 0x09, txBuffer, reply) : LIBUSB_ERROR_IO;
        // Let AssocResp finish transmitting on EP 0x09 before EAPOL M1 goes out on EP 0x08!
        if (!result && !status) {
          usleep(5000);
          result = flushAllApEapol(usb, &s, txBuffer);
        }
      } else {
        int accepted = receiveApEapol(&s, frame, rx.length);
        if (accepted > 0) {
          seen.eapol++;
          result = flushAllApEapol(usb, &s, txBuffer);
        }
        if (accepted < 0) result = accepted;
        if (accepted || result) continue;
        struct ApSta *srcSta = NULL;
        bool eapolHandled = false;
        bool apHwDec = s.hwCryptoActive && rx.hwDecrypted && rx.encType == 4 && !rx.icvError;
        if (rx.icvError && s.hwCryptoActive) continue;
        size_t size = apDecryptStaEx(&s, frame, rx.length, apHwDec, plain, &srcSta, &eapolHandled);
        if (eapolHandled) {
          seen.eapol++;
          result = flushAllApEapol(usb, &s, txBuffer);
          continue;
        }
        if (!size || !srcSta) continue;
        srcSta->lastRxMs = rxTime;
        const uint8_t *destMac = frame + 16;
        // Inter-STA unicast bridging between two authorized clients on our hotspot!
        struct ApSta *dstSta = !is_multicast_ether_addr(destMac) ? apFindSta(&s, destMac) : NULL;
        if (dstSta && dstSta != srcSta && dstSta->authorized && dstSta->pairwise == 2) {
          result = apTransmitData(usb, &s, srcSta->mac, dstSta->mac, plain, size, txBuffer);
          continue;
        }
        if (apShareMode) {
          size_t ethLen = apEthernet(srcSta->mac, destMac, plain, size, replyData);
          if (ethLen && apShare.fd >= 0) {
            ssize_t sent = send(apShare.fd, replyData, ethLen, MSG_DONTWAIT);
            if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
              result = LIBUSB_ERROR_IO; break;
            }
            if (sent == (ssize_t)ethLen) apShare.outbound++;
          }
          // Also re-broadcast multicast/broadcast frames to other Wi-Fi clients on the BSS.
          if (is_multicast_ether_addr(destMac) && authCount > 1)
            result = apTransmitData(usb, &s, srcSta->mac, destMac, plain, size, txBuffer);
          continue;
        }
        if (memcmp(destMac, s.ap.bssid, 6) && !is_broadcast_ether_addr(destMac)) continue;
        uint64_t packetTime = monotonicMs();
        if (apLeaseTick(&srcSta->lease, packetTime) < 0) { result = LIBUSB_ERROR_IO; break; }
        size_t response = apDhcpReplySta(&s, srcSta, &srcSta->lease, plain, size, replyData, destination, packetTime);
        bool dhcp = response != 0;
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
        result = apTransmitData(usb, &s, s.ap.bssid, destination, replyData, response, txBuffer);
        if (!result && dhcp) {
          if (apDhcpSent(&srcSta->lease, monotonicMs())) result = LIBUSB_ERROR_IO;
        } else if (!result) localReplySent = true;
      }
    }
  }
  result = afterCancellation(result, interrupted);
done:
  txAsyncStop(usb);
  if (s.hwCryptoActive && usb) {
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
