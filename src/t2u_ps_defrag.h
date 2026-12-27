// SPDX-License-Identifier: BSD-3-Clause
// Station Power Save (TIM/Null-PM/PS-Poll/U-APSD), passive off-channel background
// scanning, and FragAttacks-safe RX defragmentation + TX fragmentation.
// Included from src/t2u.c in three places:
//   1. Core types/pure logic (after t2u_csa.h, before struct WpaSession)
//   2. T2U_PS_DEFRAG_CRYPTO (after ccmpDecrypt, defines frame builders/TX frag/selftest)
//   3. T2U_PS_DEFRAG_RADIO (after serviceStaCsa, defines USB PS/bg-scan/TX loops)

#if !defined(T2U_PS_DEFRAG_CRYPTO) && !defined(T2U_PS_DEFRAG_RADIO) && !defined(T2U_PS_DEFRAG_CORE_H)
#define T2U_PS_DEFRAG_CORE_H

struct PsDefragConfig {
  bool powerSave;
  bool uapsd;
  unsigned bgScanSec;
  unsigned fragThreshold;
};

static struct PsDefragConfig psDefragCfg;

static bool staPsValidBgScanSec(unsigned sec) {
  return sec >= 1u && sec <= 3600u;
}

static bool staPsValidFragThreshold(unsigned n) {
  return n >= 256u && n <= 2346u && (n & 1u) == 0u;
}

// --- IEEE 802.11 §9.4.2.5 TIM IE (Element ID 5) ---

struct StaTimInfo {
  uint8_t dtimCount;
  uint8_t dtimPeriod;
  uint8_t bitmapCtrl;
  bool mcast;
  bool unicast;
};

// Parse TIM element body (bytes after Element ID and Length). Returns 0 if valid, -1 if malformed.
static int staTimParseBody(const uint8_t *body, size_t len, uint16_t aid, struct StaTimInfo *out) {
  if (!body || len < 4u || len > 254u) return -1;
  uint8_t dtimCount = body[0];
  uint8_t dtimPeriod = body[1];
  uint8_t bitmapCtrl = body[2];
  if (dtimPeriod == 0 || dtimCount >= dtimPeriod) return -1;
  size_t pvbLen = len - 3u;
  unsigned n1 = (unsigned)(bitmapCtrl >> 1) * 2u;
  if (n1 + pvbLen > 251u) return -1;
  bool unicast = false;
  if (aid >= 1u && aid <= 2007u) {
    unsigned byteIdx = aid / 8u;
    unsigned bitIdx = aid % 8u;
    if (byteIdx >= n1 && byteIdx < n1 + pvbLen)
      unicast = (body[3u + (byteIdx - n1)] & (1u << bitIdx)) != 0;
  }
  if (out) {
    out->dtimCount = dtimCount;
    out->dtimPeriod = dtimPeriod;
    out->bitmapCtrl = bitmapCtrl;
    out->mcast = (bitmapCtrl & 1u) != 0;
    out->unicast = unicast;
  }
  return 0;
}

// Scan beacon IEs for Element ID 5. Returns 1=found valid, 0=absent, -1=malformed/duplicate.
static int staTimParseIe(const uint8_t *ies, size_t len, uint16_t aid, struct StaTimInfo *out) {
  if (!ies) return 0;
  bool seen = false;
  struct StaTimInfo parsed = {0};
  for (size_t p = 0; p < len; ) {
    if (len - p < 2u) break;
    uint8_t id = ies[p], n = ies[p + 1];
    if ((size_t)n > len - p - 2u) break;
    if (id == 5u) {
      if (seen) return -1;
      if (staTimParseBody(ies + p + 2u, n, aid, &parsed)) return -1;
      seen = true;
    }
    p += (size_t)n + 2u;
  }
  if (!seen) return 0;
  if (out) *out = parsed;
  return 1;
}

// --- Station Power Save State Machine ---

enum { STA_PS_IDLE_MS = 200u, STA_PS_POLL_MIN_MS = 5u };

struct StaPsState {
  bool enabled;
  bool uapsd;
  bool sleeping;
  bool pollPending;
  bool mcastExpected;
  uint64_t lastActivityMs;
  uint64_t lastPollMs;
  uint64_t lastTimMs;
  unsigned idleThresholdMs;
  uint8_t lastDtimCount;
  uint8_t lastDtimPeriod;
  unsigned sleepEnters;
  unsigned sleepExits;
  unsigned pollsSent;
  unsigned triggersSent;
};

static void staPsInit(struct StaPsState *ps, bool enabled, bool uapsd, uint64_t now) {
  *ps = (struct StaPsState){
    .enabled = enabled || uapsd,
    .uapsd = uapsd,
    .lastActivityMs = now,
    .idleThresholdMs = STA_PS_IDLE_MS,
  };
}

static void staPsRecordActivity(struct StaPsState *ps, uint64_t now) {
  if (ps && now != UINT64_MAX) ps->lastActivityMs = now;
}

static void staPsOnTim(struct StaPsState *ps, const struct StaTimInfo *tim, uint64_t now) {
  if (!ps || !ps->enabled || !tim || now == UINT64_MAX) return;
  ps->lastDtimCount = tim->dtimCount;
  ps->lastDtimPeriod = tim->dtimPeriod;
  ps->lastTimMs = now;
  if (tim->mcast) ps->mcastExpected = true;
  else if (tim->dtimCount == 0) ps->mcastExpected = false;
  if (tim->unicast) ps->pollPending = true;
}

static void staPsOnDataRx(struct StaPsState *ps, bool moreData, bool isGroup, uint64_t now) {
  if (!ps || !ps->enabled || now == UINT64_MAX) return;
  if (isGroup) {
    if (!moreData) ps->mcastExpected = false;
    return;
  }
  ps->lastActivityMs = now;
  if (ps->sleeping) ps->pollPending = moreData;
}

static bool staPsShouldSleep(const struct StaPsState *ps, uint64_t now) {
  if (!ps || !ps->enabled || ps->sleeping || ps->pollPending || ps->mcastExpected) return false;
  if (now == UINT64_MAX || ps->lastActivityMs == UINT64_MAX || now < ps->lastActivityMs) return false;
  return now - ps->lastActivityMs >= ps->idleThresholdMs;
}

static bool staPsShouldPoll(const struct StaPsState *ps, uint16_t aid, uint64_t now) {
  if (!ps || !ps->enabled || !ps->sleeping || !ps->pollPending) return false;
  if (aid < 1u || aid > 2007u || now == UINT64_MAX) return false;
  if (ps->lastPollMs && (now < ps->lastPollMs || now - ps->lastPollMs < STA_PS_POLL_MIN_MS))
    return false;
  return true;
}

// --- Off-channel Passive Background Scan State Machine ---

enum { BG_SCAN_DWELL_MS = 60u, BG_SCAN_MAX_SEEN = 16u };

struct BgScanState {
  bool enabled;
  bool active;
  unsigned intervalSec;
  unsigned nextIndex;
  uint8_t scanChannel;
  uint64_t nextDueMs;
  uint64_t dwellEndMs;
  uint32_t savedTxPause;
  uint32_t savedRcr;
  unsigned homeChannel;
  unsigned homeWidth;
  int homeSecDir;
  unsigned ticks;
  unsigned beaconsEmitted;
  uint8_t seenBssids[BG_SCAN_MAX_SEEN][6];
  unsigned seenCount;
};

static void bgScanInit(struct BgScanState *bg, unsigned intervalSec, uint64_t now) {
  *bg = (struct BgScanState){
    .enabled = staPsValidBgScanSec(intervalSec),
    .intervalSec = intervalSec,
    .nextDueMs = (staPsValidBgScanSec(intervalSec) && now != UINT64_MAX &&
                  now <= UINT64_MAX - (uint64_t)intervalSec * 1000u)
                   ? now + (uint64_t)intervalSec * 1000u
                   : UINT64_MAX,
  };
}

// Round-robin over non-ch14 2.4/5 GHz channels (includes DFS since passive RX only),
// never returning homeChannel.
static uint8_t bgScanNextChannel(unsigned homeChannel, unsigned *cursor) {
  static const uint8_t list[] = {
    1,2,3,4,5,6,7,8,9,10,11,12,13,
    36,40,44,48,52,56,60,64,
    100,104,108,112,116,120,124,128,132,136,140,144,
    149,153,157,161,165
  };
  const unsigned total = (unsigned)(sizeof(list) / sizeof(list[0]));
  unsigned idx = cursor ? (*cursor % total) : 0u;
  for (unsigned step = 0; step < total; step++) {
    uint8_t ch = list[(idx + step) % total];
    if (ch != homeChannel) {
      if (cursor) *cursor = (idx + step + 1u) % total;
      return ch;
    }
  }
  return 0;
}

static bool bgScanShouldStart(const struct BgScanState *bg, bool connected, bool blocked, uint64_t now) {
  if (!bg || !bg->enabled || bg->active || !connected || blocked) return false;
  if (now == UINT64_MAX || bg->nextDueMs == UINT64_MAX) return false;
  return now >= bg->nextDueMs;
}

static bool bgScanShouldFinish(const struct BgScanState *bg, uint64_t now) {
  if (!bg || !bg->active) return false;
  if (now == UINT64_MAX || now >= bg->dwellEndMs) return true;
  return false;
}

static bool bgScanRecordBssid(struct BgScanState *bg, const uint8_t bssid[6]) {
  if (!bg || !bssid) return false;
  for (unsigned i = 0; i < bg->seenCount; i++)
    if (!memcmp(bg->seenBssids[i], bssid, 6)) return false;
  if (bg->seenCount >= BG_SCAN_MAX_SEEN) return false;
  memcpy(bg->seenBssids[bg->seenCount++], bssid, 6);
  return true;
}

static size_t bgScanFormatBeaconJson(char *out, size_t outCap, unsigned channel,
                                     const uint8_t bssid[6], const uint8_t *ssid,
                                     size_t ssidLen, bool hasSignal, int8_t rssiDbm,
                                     bool privacy) {
  if (!out || outCap < 128u || !bssid) return 0;
  char escaped[32 * 6 + 1];
  size_t ep = 0;
  if (ssid) {
    size_t lim = ssidLen > 32u ? 32u : ssidLen;
    for (size_t i = 0; i < lim && ep + 6u < sizeof(escaped); i++) {
      uint8_t c = ssid[i];
      if (c == '"' || c == '\\') {
        escaped[ep++] = '\\';
        escaped[ep++] = (char)c;
      } else if (c >= 0x20u && c <= 0x7eu) {
        escaped[ep++] = (char)c;
      } else {
        ep += (size_t)snprintf(escaped + ep, sizeof(escaped) - ep, "\\u%04x", c);
      }
    }
  }
  escaped[ep] = '\0';
  char rssiBuf[16];
  if (hasSignal) snprintf(rssiBuf, sizeof(rssiBuf), "%d", (int)rssiDbm);
  else snprintf(rssiBuf, sizeof(rssiBuf), "null");
  int n = snprintf(out, outCap,
                   "{\"type\":\"bg_beacon\",\"channel\":%u,"
                   "\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
                   "\"ssid\":\"%s\",\"rssi_dbm\":%s,\"privacy\":%s}\n",
                   channel, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
                   escaped, rssiBuf, privacy ? "true" : "false");
  return (n > 0 && (size_t)n < outCap) ? (size_t)n : 0;
}

// --- FragAttacks-safe RX Defragmentation Cache ---

enum {
  RX_FRAG_SLOTS = 4,
  RX_FRAG_TIMEOUT_MS = 2000,
  RX_FRAG_MAX_PAYLOAD = 4096,
  RX_FRAG_SLOT_OPEN = 0xff,
  RX_FRAG_SLOT_PREV_PTK = 5
};

struct RxFragEntry {
  bool active;
  bool protectedFrame;
  bool qos;
  uint8_t ta[6];
  uint8_t ra[6];
  uint8_t tid;
  uint8_t keySlot;
  uint32_t keyGen;
  uint16_t seqNum;
  uint8_t expectedFrag;
  uint64_t lastPn;
  uint64_t startedMs;
  size_t length;
  uint8_t data[RX_FRAG_MAX_PAYLOAD];
};

struct RxFragCache {
  struct RxFragEntry slot[RX_FRAG_SLOTS];
  uint32_t keyGen;
  unsigned completed;
  unsigned dropped;
  unsigned expired;
  unsigned securityRejects;
};

static size_t dataHeaderLengthFrag(const uint8_t *frame, size_t length) {
  if (!frame || length < 24u || (frame[0] != 8u && frame[0] != 0x88u) ||
      (frame[1] & 3u) == 3u) return 0;
  if (frame[0] == 8u) return (frame[1] & 0x80u) ? 0 : 24u;
  size_t header = (frame[1] & 0x80u) ? 30u : 26u;
  return length < header ? 0 : header;
}

// IEEE 802.11 §12.5.3.3.3 CCMP AAD/nonce preserving More Fragments (FC byte 1 bit 2)
// and fragment number (SC bits 0..3). Identical to ccmpHeader when fragNum == 0.
static size_t ccmpHeaderFrag(const uint8_t *frame, size_t length, uint64_t pn,
                             uint8_t aad[24], uint8_t nonce[13]) {
  if (!dataHeaderLengthFrag(frame, length)) return 0;
  bool qos = frame[0] == 0x88u;
  aad[0] = frame[0] & 0x8fu;
  aad[1] = (frame[1] & (qos ? 0x47u : 0xc7u)) | 0x40u;
  memcpy(aad + 2, frame + 4, 18);
  aad[20] = frame[22] & 0x0fu;
  aad[21] = 0;
  nonce[0] = qos ? (frame[24] & 15u) : 0;
  if (qos) { aad[22] = nonce[0]; aad[23] = 0; }
  memcpy(nonce + 1, frame + 10, 6);
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8u * i));
  return qos ? 24u : 22u;
}

static void rxFragFlush(struct RxFragCache *c) {
  if (!c) return;
  for (unsigned i = 0; i < RX_FRAG_SLOTS; i++)
    forced_memzero(&c->slot[i], sizeof(c->slot[i]));
  c->keyGen++;
}

static void rxFragExpire(struct RxFragCache *c, uint64_t now) {
  if (!c) return;
  for (unsigned i = 0; i < RX_FRAG_SLOTS; i++) {
    struct RxFragEntry *e = &c->slot[i];
    if (!e->active) continue;
    if (now == UINT64_MAX || now < e->startedMs || now - e->startedMs >= RX_FRAG_TIMEOUT_MS) {
      forced_memzero(e, sizeof(*e));
      c->expired++;
    }
  }
}

static struct RxFragEntry *rxFragFind(struct RxFragCache *c, const uint8_t ta[6],
                                      const uint8_t ra[6], uint8_t tid, uint16_t seqNum) {
  if (!c || !ta || !ra) return NULL;
  for (unsigned i = 0; i < RX_FRAG_SLOTS; i++) {
    struct RxFragEntry *e = &c->slot[i];
    if (e->active && e->tid == tid && e->seqNum == seqNum &&
        !memcmp(e->ta, ta, 6) && !memcmp(e->ra, ra, 6))
      return e;
  }
  return NULL;
}

static void rxFragClearMatch(struct RxFragCache *c, const uint8_t ta[6],
                             const uint8_t ra[6], uint8_t tid, uint16_t seqNum) {
  struct RxFragEntry *e = rxFragFind(c, ta, ra, tid, seqNum);
  if (e) {
    forced_memzero(e, sizeof(*e));
    c->dropped++;
  }
}

// Pre-check before updating rxPn or accepting a continuation fragment (fragNum > 0).
// Enforces CVE-2020-24586/24587/24588 invariants: matching protection/keySlot/keyGen,
// no A-MSDU, strictly incrementing fragment number, and strictly consecutive PN (prevPn + 1).
static bool rxFragCanAcceptNext(struct RxFragCache *c, const uint8_t ta[6], const uint8_t ra[6],
                                uint8_t tid, uint16_t seqNum, uint8_t fragNum, bool moreFrags,
                                bool qos, bool isAmsdu, bool protectedFrame, uint8_t keySlot,
                                uint64_t pn, uint64_t now, size_t fragLen) {
  if (!c || isAmsdu || (ra[0] & 1u) || (fragNum == 15u && moreFrags) ||
      !fragLen || fragLen > RX_FRAG_MAX_PAYLOAD) {
    if (c) c->securityRejects++;
    return false;
  }
  rxFragExpire(c, now);
  if (fragNum == 0) return moreFrags && now != UINT64_MAX;
  struct RxFragEntry *e = rxFragFind(c, ta, ra, tid, seqNum);
  if (!e) {
    c->securityRejects++;
    return false;
  }
  if (e->protectedFrame != protectedFrame || e->qos != qos ||
      e->keySlot != keySlot || e->keyGen != c->keyGen ||
      fragNum != e->expectedFrag || fragLen > RX_FRAG_MAX_PAYLOAD - e->length) {
    c->securityRejects++;
    return false;
  }
  if (protectedFrame && (e->lastPn >= UINT64_C(0xffffffffffff) || pn != e->lastPn + 1u)) {
    c->securityRejects++;
    return false;
  }
  return true;
}

// Reject fragmented EAPOL (including SNAP prefix split across frag 0/1) before advancing rxPn.
static bool rxFragRejectsEapol(struct RxFragCache *c, const uint8_t ta[6], const uint8_t ra[6],
                               uint8_t tid, uint16_t seqNum, uint8_t fragNum,
                               const uint8_t *fragData, size_t fragLen) {
  static const uint8_t eapolSnap[8] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  if (!c || !fragData) return true;
  uint8_t head[8];
  size_t have = 0;
  if (fragNum == 0) {
    have = fragLen < 8u ? fragLen : 8u;
    memcpy(head, fragData, have);
  } else {
    struct RxFragEntry *e = rxFragFind(c, ta, ra, tid, seqNum);
    if (!e) return false;
    have = e->length < 8u ? e->length : 8u;
    memcpy(head, e->data, have);
    if (have < 8u) {
      size_t take = fragLen < (8u - have) ? fragLen : (8u - have);
      memcpy(head + have, fragData, take);
      have += take;
    }
  }
  if (have == 8u && !memcmp(head, eapolSnap, sizeof(eapolSnap))) {
    if (fragNum > 0) rxFragClearMatch(c, ta, ra, tid, seqNum);
    c->securityRejects++;
    return true;
  }
  return false;
}

// Feed an already-authenticated fragment payload into the bounded 4-slot reassembly cache.
// Returns total reassembled payload length into `out` when the final fragment completes,
// or 0 when buffered, expired, invalid, or rejected by FragAttacks guards.
static size_t rxFragFeed(struct RxFragCache *c, const uint8_t ta[6], const uint8_t ra[6],
                         uint8_t tid, uint16_t seqNum, uint8_t fragNum, bool moreFrags,
                         bool qos, bool isAmsdu, bool protectedFrame, uint8_t keySlot,
                         uint64_t pn, uint64_t now, const uint8_t *fragData, size_t fragLen,
                         uint8_t out[RX_FRAG_MAX_PAYLOAD]) {
  static const uint8_t eapolSnap[8] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  if (!c || !ta || !ra || !fragData || !out || !fragLen || fragLen > RX_FRAG_MAX_PAYLOAD ||
      isAmsdu || (ra[0] & 1u) || (fragNum == 15u && moreFrags) || now == UINT64_MAX) {
    if (c) c->securityRejects++;
    return 0;
  }
  rxFragExpire(c, now);
  if (fragNum == 0) {
    if (!moreFrags) {
      rxFragClearMatch(c, ta, ra, tid, seqNum);
      memcpy(out, fragData, fragLen);
      return fragLen;
    }
    if (fragLen >= 8u && !memcmp(fragData, eapolSnap, sizeof(eapolSnap))) {
      c->securityRejects++;
      return 0;
    }
    struct RxFragEntry *target = rxFragFind(c, ta, ra, tid, seqNum);
    if (!target) {
      for (unsigned i = 0; i < RX_FRAG_SLOTS; i++) {
        if (!c->slot[i].active && c->slot[i].tid == tid &&
            !memcmp(c->slot[i].ta, ta, 6) && !memcmp(c->slot[i].ra, ra, 6)) {
          target = &c->slot[i];
          break;
        }
      }
    }
    if (!target) {
      for (unsigned i = 0; i < RX_FRAG_SLOTS; i++) {
        if (!c->slot[i].active) { target = &c->slot[i]; break; }
      }
    }
    if (!target) {
      target = &c->slot[0];
      for (unsigned i = 1; i < RX_FRAG_SLOTS; i++)
        if (c->slot[i].startedMs < target->startedMs) target = &c->slot[i];
      c->dropped++;
    }
    forced_memzero(target, sizeof(*target));
    target->active = true;
    target->protectedFrame = protectedFrame;
    target->qos = qos;
    memcpy(target->ta, ta, 6);
    memcpy(target->ra, ra, 6);
    target->tid = tid;
    target->keySlot = keySlot;
    target->keyGen = c->keyGen;
    target->seqNum = seqNum;
    target->expectedFrag = 1u;
    target->lastPn = pn;
    target->startedMs = now;
    target->length = fragLen;
    memcpy(target->data, fragData, fragLen);
    return 0;
  }

  struct RxFragEntry *e = rxFragFind(c, ta, ra, tid, seqNum);
  if (!e || e->protectedFrame != protectedFrame || e->qos != qos ||
      e->keySlot != keySlot || e->keyGen != c->keyGen ||
      fragNum != e->expectedFrag ||
      (protectedFrame && (e->lastPn >= UINT64_C(0xffffffffffff) || pn != e->lastPn + 1u))) {
    c->securityRejects++;
    return 0;
  }
  if (fragLen > RX_FRAG_MAX_PAYLOAD - e->length) {
    forced_memzero(e, sizeof(*e));
    c->dropped++;
    return 0;
  }
  memcpy(e->data + e->length, fragData, fragLen);
  e->length += fragLen;
  e->expectedFrag = (uint8_t)(fragNum + 1u);
  e->lastPn = pn;
  if (moreFrags) return 0;

  if (e->length >= 8u && !memcmp(e->data, eapolSnap, sizeof(eapolSnap))) {
    forced_memzero(e, sizeof(*e));
    c->securityRejects++;
    return 0;
  }
  size_t total = e->length;
  memcpy(out, e->data, total);
  forced_memzero(e, sizeof(*e));
  c->completed++;
  return total;
}

#endif // Core

#if defined(T2U_PS_DEFRAG_CRYPTO) && !defined(T2U_PS_DEFRAG_CRYPTO_H)
#define T2U_PS_DEFRAG_CRYPTO_H

// Null Data (0x48), 24B MPDU + 40B TX descriptor = 64B.
static size_t staBuildNullData(const uint8_t bssid[6], const uint8_t own[6],
                               unsigned channel, bool pm, uint8_t out[64]) {
  if (!bssid || !own || !out) return 0;
  memset(out, 0, 64);
  uint8_t *f = out + 40;
  f[0] = 0x48;
  f[1] = (uint8_t)(0x01u | (pm ? 0x10u : 0x00u));
  memcpy(f + 4, bssid, 6);
  memcpy(f + 10, own, 6);
  memcpy(f + 16, bssid, 6);
  txDescriptor(out, 24u, channel, 18u);
  return 64u;
}

// QoS Null (0xc8), 26B MPDU + 40B TX descriptor = 66B (U-APSD trigger when pm=true).
static size_t staBuildQosNull(const uint8_t bssid[6], const uint8_t own[6],
                              unsigned channel, uint8_t tid, uint16_t seq,
                              bool pm, uint8_t out[66]) {
  if (!bssid || !own || !out || tid > 7u) return 0;
  memset(out, 0, 66);
  uint8_t *f = out + 40;
  f[0] = 0xc8;
  f[1] = (uint8_t)(0x01u | (pm ? 0x10u : 0x00u));
  memcpy(f + 4, bssid, 6);
  memcpy(f + 10, own, 6);
  memcpy(f + 16, bssid, 6);
  WPA_PUT_LE16(f + 22, (uint16_t)((seq & 0x0fffu) << 4));
  f[24] = tid;
  txDescriptor(out, 26u, channel, 18u);
  WPA_PUT_LE32(out, WPA_GET_LE32(out) & ~(1u << 31));
  WPA_PUT_LE32(out + 32, 0);
  WPA_PUT_LE32(out + 36, (uint32_t)(seq & 0x0fffu) << 12);
  txChecksum(out);
  return 66u;
}

// IEEE 802.11 §9.3.1.5 PS-Poll (0xa4), 16B MPDU + 40B TX descriptor = 56B.
static size_t staBuildPsPoll(const uint8_t bssid[6], const uint8_t own[6],
                             uint16_t aid, unsigned channel, uint8_t out[56]) {
  if (!bssid || !own || !out || aid < 1u || aid > 2007u) return 0;
  memset(out, 0, 56);
  uint8_t *f = out + 40;
  f[0] = 0xa4;
  f[1] = 0x10; // PM=1 while remaining in PS mode.
  WPA_PUT_LE16(f + 2, (uint16_t)(0xc000u | (aid & 0x3fffu)));
  memcpy(f + 4, bssid, 6);
  memcpy(f + 10, own, 6);
  txDescriptor(out, 16u, channel, 18u);
  WPA_PUT_LE32(out, WPA_GET_LE32(out) & ~(1u << 31)); // Control frames have no seq ctrl.
  txChecksum(out);
  return 56u;
}

// Hardware-decrypted RX path wrapper adding FragAttacks-safe reassembly without
// modifying src/t2u_hwaccel.h.
static size_t ccmpHwDecryptDefrag(struct WpaSession *w, const uint8_t *frame, size_t length,
                                  bool appMic, uint8_t plain[4096]) {
  if (!w || !w->ap || !frame || !plain || length < 24u) return 0;
  bool moreFrags = (frame[1] & 0x04u) != 0;
  uint8_t fragNum = frame[22] & 0x0fu;
  if (!moreFrags && !fragNum) {
    size_t n = ccmpHwDecrypt(w, frame, length, appMic, plain);
    if (n) {
      uint8_t tid = frame[0] == 0x88u ? (frame[24] & 15u) : 16u;
      rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, tid, WPA_GET_LE16(frame + 22) >> 4);
    }
    return n;
  }
  if ((frame[1] & 0x43u) != 0x42u) {
    w->rxFrag.securityRejects++;
    return 0;
  }
  bool group = (frame[4] & 1u) != 0;
  if (group || memcmp(frame + 4, w->own, 6) || memcmp(frame + 10, w->ap->bssid, 6) ||
      !memcmp(frame + 16, w->own, 6) || w->state != WPA_COMPLETED) {
    w->rxFrag.securityRejects++;
    return 0;
  }
  size_t header = dataHeaderLengthFrag(frame, length);
  size_t trailer = appMic ? 20u : 12u;
  if (!header || length <= header + trailer) return 0;
  bool qos = frame[0] == 0x88u;
  bool isAmsdu = qos && ((frame[24] & 0x80u) != 0);
  if (isAmsdu) { w->rxFrag.securityRejects++; return 0; }
  const uint8_t *iv = frame + header;
  if (iv[2] || (iv[3] & 0x3fu) != 0x20u || (iv[3] >> 6) != 0) return 0;
  unsigned slot = 4u;
  if (!w->keySet[slot]) return 0;
  uint8_t tid = qos ? (frame[24] & 15u) : 16u;
  uint16_t seqNum = WPA_GET_LE16(frame + 22) >> 4;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8u * i);
  if (pn <= w->rxPn[slot][tid]) return 0;
  size_t size = length - header - trailer;
  if (!size || size > 4096u) return 0;
  uint64_t now = monotonicMs();
  if (!rxFragCanAcceptNext(&w->rxFrag, frame + 10, frame + 4, tid, seqNum, fragNum,
                           moreFrags, qos, false, true, (uint8_t)slot, pn, now, size) ||
      rxFragRejectsEapol(&w->rxFrag, frame + 10, frame + 4, tid, seqNum, fragNum,
                         iv + 8, size))
    return 0;
  w->rxPn[slot][tid] = pn;
  return rxFragFeed(&w->rxFrag, frame + 10, frame + 4, tid, seqNum, fragNum,
                    moreFrags, qos, false, true, (uint8_t)slot, pn, now,
                    iv + 8, size, plain);
}

// Compute fragmentation plan for outbound payload. Returns fragment count (2..16)
// when fragmentation applies, 1 when unfragmented, or 0 if invalid/too many fragments.
static unsigned ccmpPrepareFragPlan(const struct WpaSession *w, const uint8_t dest[6],
                                    const uint8_t *payload, size_t length, int tid,
                                    unsigned fragThreshold, size_t *maxPayloadOut) {
  if (!w || !w->ap || !dest || !payload || !length || length > 4000u || tid < -1 || tid > 7)
    return 0;
  if (!fragThreshold) {
    if (maxPayloadOut) *maxPayloadOut = length;
    return 1u;
  }
  if (!staPsValidFragThreshold(fragThreshold)) return 0;
  bool eapol = length >= 12u && !memcmp(payload, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
               !memcmp(dest, w->ap->bssid, 6);
  if (eapol || (dest[0] & 1u)) {
    if (maxPayloadOut) *maxPayloadOut = length;
    return 1u;
  }
  size_t header = tid < 0 ? 24u : 26u;
  size_t overhead = header + (w->open ? 0u : 16u) + 4u;
  if (fragThreshold <= overhead) return 0;
  size_t maxPayload = fragThreshold - overhead;
  if (length <= maxPayload) {
    if (maxPayloadOut) *maxPayloadOut = length;
    return 1u;
  }
  size_t count = (length + maxPayload - 1u) / maxPayload;
  if (count > 16u) return 0; // Fragment Number is 4 bits (0..15).
  if (!w->open && (!w->keySet[4] || w->txPn > UINT64_C(0xffffffffffff) - count)) return 0;
  if (maxPayloadOut) *maxPayloadOut = maxPayload;
  return (unsigned)count;
}

// Build one software-CCMP (or open) outbound fragment MPDU with shared `sequence`,
// fragment number `fragIdx` (0..15), `More Fragments` when `more`, never A-MSDU or A-MPDU.
static size_t ccmpEncryptOneFrag(struct WpaSession *w, const uint8_t dest[6],
                                 const uint8_t *payload, size_t length, int tid,
                                 uint16_t sequence, unsigned fragIdx,
                                 size_t maxPayload, bool more, uint8_t buffer[4096]) {
  if (!w || !w->ap || !dest || !payload || !buffer || !maxPayload || fragIdx > 15u ||
      tid < -1 || tid > 7 || (!w->open && !w->keySet[4]) || w->state != WPA_COMPLETED)
    return 0;
  size_t offset = (size_t)fragIdx * maxPayload;
  if (offset >= length) return 0;
  size_t chunk = more ? maxPayload : (length - offset);
  if (!chunk || chunk > maxPayload || chunk > 4000u) return 0;
  if (!w->open && w->txPn >= UINT64_C(0xffffffffffff)) return 0;

  memset(buffer, 0, 80);
  size_t header = tid < 0 ? 24u : 26u;
  uint8_t *frame = buffer + 40;
  frame[0] = tid < 0 ? 8u : 0x88u;
  frame[1] = (uint8_t)((w->open ? 0x01u : 0x41u) | (more ? 0x04u : 0x00u));
  memcpy(frame + 4, w->ap->bssid, 6);
  memcpy(frame + 10, w->own, 6);
  memcpy(frame + 16, dest, 6);
  WPA_PUT_LE16(frame + 22, (uint16_t)(((sequence & 0x0fffu) << 4) | (fragIdx & 0x0fu)));
  if (tid >= 0) frame[24] = (uint8_t)tid; // Never set bit 7 (A-MSDU).

  size_t mpduLength = header + chunk;
  if (w->open) {
    memcpy(frame + header, payload + offset, chunk);
  } else {
    uint64_t pn = ++w->txPn; // Consecutive PNs across fragments; never roll back.
    uint8_t *iv = frame + header;
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[3] = 0x20u;
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8u * i));
    uint8_t aad[24], nonce[13];
    size_t aadLen = ccmpHeaderFrag(frame, header, pn, aad, nonce);
    if (!aadLen || ccm(true, w->keys[4], nonce, aad, aadLen, payload + offset, chunk,
                       iv + 8, iv + 8 + chunk)) {
      forced_memzero(buffer, 40 + header + 16 + chunk);
      return 0;
    }
    mpduLength = header + 16u + chunk;
  }

  txDescriptor(buffer, mpduLength, w->ap->channel, tid < 0 ? 0u : (unsigned)tid);
  // Software sequence number across all fragments; never enable AGG_EN (A-MPDU).
  WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
  WPA_PUT_LE32(buffer + 32, 0);
  WPA_PUT_LE32(buffer + 36, (uint32_t)(sequence & 0x0fffu) << 12);
  if (tid >= 0 && w->ap->htEnabled) {
    unsigned rateId = w->ap->vht && !band24(w->ap->channel) ? 10u :
                      w->ap->channel > 14 ? 5u : w->ap->ht40 ? 1u : 3u;
    unsigned mcs = w->ap->htFirmware ? (w->ap->vht && !band24(w->ap->channel) && vhtRates(w->ap) ?
                                        vhtRates(w->ap) - 1u : 7u) :
                   (w->ap->htAdaptive ? w->rateMcs : w->ap->htTxMcs);
    WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(31u << 16)) | (rateId << 16));
    if (w->ap->htFirmware)
      WPA_PUT_LE32(buffer + 12, WPA_GET_LE32(buffer + 12) & ~0x500u); // Clear USE_RATE | DISDATAFB.
    if (w->ap->ht40)
      WPA_PUT_LE32(buffer + 20, WPA_GET_LE32(buffer + 20) |
                   ((w->ap->vht && !band24(w->ap->channel) && w->ap->vht80) ? 2u : 1u) << 5); // rtw88 DATA_BW.
    WPA_PUT_LE32(buffer + 16, 0x1f00u | ((w->ap->vht && !band24(w->ap->channel) ? 44u : 12u) + mcs));
    WPA_PUT_LE32(buffer + 8, WPA_GET_LE32(buffer + 8) & ~(1u << 12)); // Ensure AGG_EN=0.
  }
  txChecksum(buffer);
  return 40u + mpduLength;
}

static size_t psDefragBuildCcmpRx(const uint8_t key[16], const uint8_t bssid[6],
                                  const uint8_t own[6], const uint8_t sa[6],
                                  bool qos, uint8_t tid, bool amsdu, uint16_t seq,
                                  uint8_t frag, bool more, uint64_t pn,
                                  const uint8_t *payload, size_t len, uint8_t out[4096]) {
  size_t hdr = qos ? 26u : 24u;
  memset(out, 0, hdr + 20u + len);
  out[0] = qos ? 0x88u : 0x08u;
  out[1] = (uint8_t)(0x42u | (more ? 0x04u : 0x00u));
  memcpy(out + 4, own, 6);
  memcpy(out + 10, bssid, 6);
  memcpy(out + 16, sa, 6);
  WPA_PUT_LE16(out + 22, (uint16_t)(((seq & 0x0fffu) << 4) | (frag & 0x0fu)));
  if (qos) out[24] = (uint8_t)((tid & 0x0fu) | (amsdu ? 0x80u : 0u));
  uint8_t *iv = out + hdr;
  iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[3] = 0x20u;
  for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8u * i));
  uint8_t aad[24], nonce[13];
  size_t aadLen = ccmpHeaderFrag(out, hdr, pn, aad, nonce);
  if (!aadLen || ccm(true, key, nonce, aad, aadLen, payload, len, iv + 8, iv + 8 + len))
    return 0;
  size_t total = hdr + 16u + len + 4u;
  WPA_PUT_LE32(out + total - 4u, (uint32_t)crc32(0, out, (uInt)(total - 4u)));
  return total;
}

static int psDefragSelftest(void) {
#define PSD_CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "psDefragSelftest failed line %d: %s\n", __LINE__, #cond); \
    return 1; } } while (0)

  const uint8_t bssid[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
  const uint8_t own[6]   = {0x02,0x11,0x22,0x33,0x44,0x55};
  const uint8_t peer[6]  = {0x02,0x66,0x77,0x88,0x99,0xaa};
  const uint8_t key1[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  const uint8_t key2[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};

  // 1. TIM IE (IE 5) parsing per IEEE 802.11 §9.4.2.5.
  {
    struct StaTimInfo tim = {0};
    // DTIM count=0, period=3, bitmapCtrl=0x01 (mcast=1, N1=0), PVB={0x02, 0x00} (AID 1 set).
    const uint8_t ies1[] = {0, 4, 't', 'e', 's', 't', 5, 5, 0, 3, 0x01, 0x02, 0x00};
    PSD_CHECK(staTimParseIe(ies1, sizeof(ies1), 1, &tim) == 1);
    PSD_CHECK(tim.dtimCount == 0 && tim.dtimPeriod == 3 && tim.mcast && tim.unicast);
    PSD_CHECK(staTimParseIe(ies1, sizeof(ies1), 2, &tim) == 1 && !tim.unicast && tim.mcast);
    // Non-zero offset: bitmapCtrl = (4 << 1) | 0 -> N1 = 8 (AID 64..79 in 2 bytes).
    const uint8_t ies2[] = {5, 5, 1, 2, 0x08, 0x01, 0x80};
    PSD_CHECK(staTimParseIe(ies2, sizeof(ies2), 64, &tim) == 1 && tim.unicast && !tim.mcast);
    PSD_CHECK(staTimParseIe(ies2, sizeof(ies2), 79, &tim) == 1 && tim.unicast);
    PSD_CHECK(staTimParseIe(ies2, sizeof(ies2), 65, &tim) == 1 && !tim.unicast);
    PSD_CHECK(staTimParseIe(ies2, sizeof(ies2), 1, &tim) == 1 && !tim.unicast);
    // Max AID 2007 (byte 250, bit 7): N1 = 250 -> bitmapCtrl = 125 << 1 = 0xfa, pvbLen = 1.
    const uint8_t iesMax[] = {5, 4, 0, 1, 0xfa, 0x80};
    PSD_CHECK(staTimParseIe(iesMax, sizeof(iesMax), 2007, &tim) == 1 && tim.unicast);
    PSD_CHECK(staTimParseIe(iesMax, sizeof(iesMax), 2006, &tim) == 1 && !tim.unicast);
    // Absent TIM returns 0.
    const uint8_t noTim[] = {0, 2, 'h', 'i'};
    PSD_CHECK(staTimParseIe(noTim, sizeof(noTim), 1, &tim) == 0);
    // Malformed / duplicate TIM rejected.
    const uint8_t badPeriod[] = {5, 4, 0, 0, 0, 0};
    const uint8_t badCount[] = {5, 4, 2, 2, 0, 0};
    const uint8_t badShort[] = {5, 3, 0, 1, 0};
    const uint8_t badOffset[] = {5, 5, 0, 1, 0xfa, 0, 0}; // N1=250 + len=2 = 252 > 251.
    const uint8_t dupTim[] = {5, 4, 0, 1, 0, 0, 5, 4, 0, 1, 0, 0};
    PSD_CHECK(staTimParseIe(badPeriod, sizeof(badPeriod), 1, &tim) == -1);
    PSD_CHECK(staTimParseIe(badCount, sizeof(badCount), 1, &tim) == -1);
    PSD_CHECK(staTimParseIe(badShort, sizeof(badShort), 1, &tim) == -1);
    PSD_CHECK(staTimParseIe(badOffset, sizeof(badOffset), 1, &tim) == -1);
    PSD_CHECK(staTimParseIe(dupTim, sizeof(dupTim), 1, &tim) == -1);
  }

  // 2. Null Data, QoS Null, and PS-Poll frame builders + descriptor checksum.
  {
    uint8_t nullBuf[64], qosBuf[66], pollBuf[56];
    PSD_CHECK(staBuildNullData(bssid, own, 36, true, nullBuf) == 64u);
    PSD_CHECK(nullBuf[40] == 0x48 && nullBuf[41] == 0x11);
    PSD_CHECK(!memcmp(nullBuf + 44, bssid, 6) && !memcmp(nullBuf + 50, own, 6) &&
              !memcmp(nullBuf + 56, bssid, 6));
    uint16_t sum = 0;
    for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(nullBuf + j);
    PSD_CHECK(sum == 0);
    PSD_CHECK(staBuildNullData(bssid, own, 36, false, nullBuf) == 64u && nullBuf[41] == 0x01);

    PSD_CHECK(staBuildQosNull(bssid, own, 36, 0, 0x123, true, qosBuf) == 66u);
    PSD_CHECK(qosBuf[40] == 0xc8 && qosBuf[41] == 0x11 && qosBuf[64] == 0);
    PSD_CHECK(WPA_GET_LE16(qosBuf + 62) == (0x123u << 4));
    PSD_CHECK(!(WPA_GET_LE32(qosBuf) & (1u << 31)));
    PSD_CHECK(WPA_GET_LE32(qosBuf + 36) == (0x123u << 12));
    sum = 0;
    for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(qosBuf + j);
    PSD_CHECK(sum == 0);
    PSD_CHECK(staBuildQosNull(bssid, own, 36, 8, 1, true, qosBuf) == 0);

    PSD_CHECK(staBuildPsPoll(bssid, own, 42, 36, pollBuf) == 56u);
    PSD_CHECK(pollBuf[40] == 0xa4 && pollBuf[41] == 0x10);
    PSD_CHECK(WPA_GET_LE16(pollBuf + 42) == (0xc000u | 42u));
    PSD_CHECK(!memcmp(pollBuf + 44, bssid, 6) && !memcmp(pollBuf + 50, own, 6));
    PSD_CHECK(!(WPA_GET_LE32(pollBuf) & (1u << 31)));
    sum = 0;
    for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(pollBuf + j);
    PSD_CHECK(sum == 0);
    PSD_CHECK(staBuildPsPoll(bssid, own, 0, 36, pollBuf) == 0);
    PSD_CHECK(staBuildPsPoll(bssid, own, 2008, 36, pollBuf) == 0);
  }

  // 3. Station PS state machine.
  {
    struct StaPsState ps;
    staPsInit(&ps, true, false, 1000);
    PSD_CHECK(!staPsShouldSleep(&ps, 1199));
    PSD_CHECK(staPsShouldSleep(&ps, 1200));
    ps.sleeping = true;
    struct StaTimInfo tim = {.dtimCount=0, .dtimPeriod=1, .mcast=true, .unicast=true};
    staPsOnTim(&ps, &tim, 1250);
    PSD_CHECK(ps.pollPending && ps.mcastExpected);
    PSD_CHECK(staPsShouldPoll(&ps, 7, 1250));
    PSD_CHECK(!staPsShouldPoll(&ps, 0, 1250));
    ps.lastPollMs = 1250; ps.pollPending = false;
    // More Data keeps pollPending armed until drained.
    staPsOnDataRx(&ps, true, false, 1252);
    PSD_CHECK(ps.pollPending && !staPsShouldPoll(&ps, 7, 1254) && staPsShouldPoll(&ps, 7, 1255));
    staPsOnDataRx(&ps, false, false, 1260);
    PSD_CHECK(!ps.pollPending && ps.mcastExpected);
    staPsOnDataRx(&ps, false, true, 1262);
    PSD_CHECK(!ps.mcastExpected);
  }

  // 4. BG-scan state machine + JSON escaping.
  {
    struct BgScanState bg;
    bgScanInit(&bg, 10, 5000);
    PSD_CHECK(!bgScanShouldStart(&bg, true, false, 14999));
    PSD_CHECK(!bgScanShouldStart(&bg, false, false, 15000));
    PSD_CHECK(!bgScanShouldStart(&bg, true, true, 15000));
    PSD_CHECK(bgScanShouldStart(&bg, true, false, 15000));
    unsigned cursor = 0;
    bool sawDfs = false;
    for (unsigned i = 0; i < 40; i++) {
      uint8_t ch = bgScanNextChannel(36, &cursor);
      PSD_CHECK(ch != 0 && ch != 14 && ch != 36);
      if (ch == 52 || ch == 100) sawDfs = true;
    }
    PSD_CHECK(sawDfs);
    bg.active = true; bg.dwellEndMs = 15060;
    PSD_CHECK(!bgScanShouldFinish(&bg, 15059) && bgScanShouldFinish(&bg, 15060));
    PSD_CHECK(bgScanRecordBssid(&bg, bssid) && !bgScanRecordBssid(&bg, bssid));
    for (unsigned i = 1; i < BG_SCAN_MAX_SEEN; i++) {
      uint8_t m[6] = {2,0,0,0,0,(uint8_t)i};
      PSD_CHECK(bgScanRecordBssid(&bg, m));
    }
    uint8_t extra[6] = {2,0,0,0,1,1};
    PSD_CHECK(!bgScanRecordBssid(&bg, extra));
    char jbuf[512];
    const uint8_t weirdSsid[] = {'a', '"', '\\', '\n', 'b'};
    size_t jn = bgScanFormatBeaconJson(jbuf, sizeof(jbuf), 52, bssid,
                                       weirdSsid, sizeof(weirdSsid), true, -62, true);
    PSD_CHECK(jn > 0 && strstr(jbuf, "\"type\":\"bg_beacon\"") &&
              strstr(jbuf, "\"ssid\":\"a\\\"\\\\\\u000ab\"") &&
              strstr(jbuf, "\"rssi_dbm\":-62") && strstr(jbuf, "\"privacy\":true"));
  }

  // 5. FragAttacks-safe RX defragmentation + all negative cases.
  {
    struct Beacon ap = {.bssid={0x02,0xaa,0xbb,0xcc,0xdd,0x01}, .channel=36, .qosEnabled=true};
    struct WpaSession w = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0x11,0x22,0x33,0x44,0x55}};
    memcpy(w.keys[4], key1, 16); w.keySet[4] = true;
    uint8_t f0[4096], f1[4096], f2[4096], plain[4096];
    const uint8_t p0[] = {0xaa,0xaa,3,0,0,0,8,0,0x45,0,0,60};
    const uint8_t p1[] = {1,2,3,4,5,6,7,8,9,10};
    const uint8_t p2[] = {11,12,13,14,15,16};
    uint8_t expected[sizeof(p0) + sizeof(p1) + sizeof(p2)];
    memcpy(expected, p0, sizeof(p0));
    memcpy(expected + sizeof(p0), p1, sizeof(p1));
    memcpy(expected + sizeof(p0) + sizeof(p1), p2, sizeof(p2));

    // 5a. Valid 3-fragment CCMP QoS reassembly (consecutive PNs 10, 11, 12).
    size_t n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 100, 0, true, 10, p0, sizeof(p0), f0);
    size_t n1 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 100, 1, true, 11, p1, sizeof(p1), f1);
    size_t n2 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 100, 2, false, 12, p2, sizeof(p2), f2);
    PSD_CHECK(n0 && n1 && n2);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0 && w.rxPn[4][0] == 10);
    PSD_CHECK(ccmpDecrypt(&w, f1, n1, plain) == 0 && w.rxPn[4][0] == 11);
    PSD_CHECK(ccmpDecrypt(&w, f2, n2, plain) == sizeof(expected));
    PSD_CHECK(!memcmp(plain, expected, sizeof(expected)) && w.rxFrag.completed == 1);

    // 5b. Non-consecutive PN (20 then 22) MUST be rejected without advancing rxPn (CVE-2020-24586).
    n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 101, 0, true, 20, p0, sizeof(p0), f0);
    n1 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 101, 1, false, 22, p1, sizeof(p1), f1);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0 && w.rxPn[4][0] == 20);
    unsigned rejBefore = w.rxFrag.securityRejects;
    PSD_CHECK(ccmpDecrypt(&w, f1, n1, plain) == 0 && w.rxPn[4][0] == 20 &&
              w.rxFrag.securityRejects > rejBefore);
    // Legitimate frag 1 with PN=21 still completes cleanly.
    n1 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 101, 1, false, 21, p1, sizeof(p1), f1);
    PSD_CHECK(ccmpDecrypt(&w, f1, n1, plain) == sizeof(p0) + sizeof(p1));

    // 5c. Mixed plaintext + encrypted fragments MUST be rejected (CVE-2020-24586).
    rxFragFlush(&w.rxFrag);
    rejBefore = w.rxFrag.securityRejects;
    n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 102, 0, true, 30, p0, sizeof(p0), f0);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0);
    uint8_t ptFrag[64] = {0x88, 0x02};
    memcpy(ptFrag + 4, own, 6); memcpy(ptFrag + 10, bssid, 6); memcpy(ptFrag + 16, peer, 6);
    WPA_PUT_LE16(ptFrag + 22, (102u << 4) | 1u);
    memcpy(ptFrag + 26, p1, sizeof(p1));
    PSD_CHECK(ccmpDecrypt(&w, ptFrag, 26 + sizeof(p1) + 4, plain) == 0 &&
              w.rxFrag.securityRejects > rejBefore);
    // Also test direct rxFragFeed plaintext frag 0 -> encrypted frag 1 rejection.
    struct RxFragCache mix = {0};
    PSD_CHECK(rxFragFeed(&mix, bssid, own, 0, 5, 0, true, false, false, false, RX_FRAG_SLOT_OPEN, 0, 1000, p0, sizeof(p0), plain) == 0);
    PSD_CHECK(rxFragFeed(&mix, bssid, own, 0, 5, 1, false, false, false, true, 4, 1, 1001, p1, sizeof(p1), plain) == 0);
    PSD_CHECK(mix.securityRejects == 1);

    // 5d. A-MSDU fragment MUST be rejected (CVE-2020-24588).
    rejBefore = w.rxFrag.securityRejects;
    n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, true, 103, 0, true, 40, p0, sizeof(p0), f0);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0 && w.rxFrag.securityRejects > rejBefore);
    n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 103, 0, true, 40, p0, sizeof(p0), f0);
    n1 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, true, 103, 1, false, 41, p1, sizeof(p1), f1);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0 && ccmpDecrypt(&w, f1, n1, plain) == 0);

    // 5e. Key-change flush & mixed key-slot rejection (CVE-2020-24587).
    w.rxPn[4][0] = 0;
    n0 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 104, 0, true, 50, p0, sizeof(p0), f0);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0);
    PSD_CHECK(wpaKey(&w, -1, WPA_ALG_CCMP, bssid, 0, 1, NULL, 0, key2, 16, KEY_FLAG_PAIRWISE_RX_TX) == 0);
    // Frag 1 with old key1 OR new key2 after rekey MUST fail because cache was flushed!
    n1 = psDefragBuildCcmpRx(key1, bssid, own, peer, true, 0, false, 104, 1, false, 51, p1, sizeof(p1), f1);
    PSD_CHECK(ccmpDecrypt(&w, f1, n1, plain) == 0);
    n1 = psDefragBuildCcmpRx(key2, bssid, own, peer, true, 0, false, 104, 1, false, 51, p1, sizeof(p1), f1);
    PSD_CHECK(ccmpDecrypt(&w, f1, n1, plain) == 0);
    // Also verify frag 0 under key2 flushed on WPA_DISCONNECTED.
    n0 = psDefragBuildCcmpRx(key2, bssid, own, peer, true, 0, false, 105, 0, true, 1, p0, sizeof(p0), f0);
    PSD_CHECK(ccmpDecrypt(&w, f0, n0, plain) == 0 && w.rxFrag.slot[0].active);
    wpaState(&w, WPA_DISCONNECTED);
    PSD_CHECK(!w.rxFrag.slot[0].active);

    // 5f. Duplicate, out-of-order, wrong seq/TID/TA/RA, frag 15 with moreFrags, EAPOL, overflow, timeout, 4-slot eviction.
    struct RxFragCache c = {0};
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 1, 1, false, true, false, true, 4, 2, 1000, p1, sizeof(p1), plain) == 0); // out-of-order
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 1, 0, true, true, false, true, 4, 1, 1000, p0, sizeof(p0), plain) == 0);
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 1, 0, true, true, false, true, 4, 1, 1001, p0, sizeof(p0), plain) == 0); // dup overwrites safely
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 1, 2, false, true, false, true, 4, 2, 1002, p1, sizeof(p1), plain) == 0); // skipped frag 1
    PSD_CHECK(rxFragFeed(&c, bssid, own, 1, 1, 1, false, true, false, true, 4, 2, 1002, p1, sizeof(p1), plain) == 0); // wrong TID
    PSD_CHECK(rxFragFeed(&c, peer, own, 0, 1, 1, false, true, false, true, 4, 2, 1002, p1, sizeof(p1), plain) == 0);  // wrong TA
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 1, 15, true, true, false, true, 4, 16, 1002, p1, sizeof(p1), plain) == 0); // frag 15+MF
    // EAPOL fragment rejected.
    const uint8_t eapolHdr[] = {0xaa,0xaa,3,0,0,0,0x88,0x8e,2,3,0,4};
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 2, 0, true, true, false, true, 4, 10, 1000, eapolHdr, sizeof(eapolHdr), plain) == 0);
    // Overflow (> 4096 bytes) rejected.
    uint8_t big[2100];
    memset(big, 0x5a, sizeof(big));
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 3, 0, true, true, false, true, 4, 20, 1000, big, sizeof(big), plain) == 0);
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 3, 1, false, true, false, true, 4, 21, 1001, big, sizeof(big), plain) == 0);
    PSD_CHECK(c.dropped >= 1);
    // Timeout (> 2000ms) expires slot.
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 4, 0, true, true, false, true, 4, 30, 1000, p0, sizeof(p0), plain) == 0);
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 4, 1, false, true, false, true, 4, 31, 3000, p1, sizeof(p1), plain) == 0);
    PSD_CHECK(c.expired >= 1);
    // 4-slot eviction: insert seq 10, 11, 12, 13, 14 -> oldest (10) evicted, 14 completes.
    for (uint16_t s = 10; s <= 14; s++)
      PSD_CHECK(rxFragFeed(&c, bssid, own, 0, s, 0, true, true, false, true, 4, 100u + s, 5000u + s, p0, sizeof(p0), plain) == 0);
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 10, 1, false, true, false, true, 4, 111, 5020, p1, sizeof(p1), plain) == 0);
    PSD_CHECK(rxFragFeed(&c, bssid, own, 0, 14, 1, false, true, false, true, 4, 115, 5020, p1, sizeof(p1), plain) == sizeof(p0) + sizeof(p1));

    // 5g. HW-decrypted multi-fragment reassembly + non-consecutive PN rejection.
    struct WpaSession hw = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0x11,0x22,0x33,0x44,0x55}, .hwCryptoActive=true};
    memcpy(hw.keys[4], key1, 16); hw.keySet[4] = true;
    uint8_t h0[128] = {0x88, 0x46}, h1[128] = {0x88, 0x42};
    memcpy(h0 + 4, own, 6); memcpy(h0 + 10, bssid, 6); memcpy(h0 + 16, peer, 6);
    WPA_PUT_LE16(h0 + 22, (200u << 4) | 0u); h0[26] = 60; h0[29] = 0x20;
    memcpy(h0 + 34, p0, sizeof(p0));
    memcpy(h1 + 4, own, 6); memcpy(h1 + 10, bssid, 6); memcpy(h1 + 16, peer, 6);
    WPA_PUT_LE16(h1 + 22, (200u << 4) | 1u); h1[26] = 62; h1[29] = 0x20; // gap!
    memcpy(h1 + 34, p1, sizeof(p1));
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, h0, 26 + 8 + sizeof(p0) + 4, false, plain) == 0);
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, h1, 26 + 8 + sizeof(p1) + 4, false, plain) == 0 && hw.rxPn[4][0] == 60);
    h1[26] = 61;
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, h1, 26 + 8 + sizeof(p1) + 4, false, plain) == sizeof(p0) + sizeof(p1));
    // Fragmented EAPOL (including split SNAP across frag 0/1) must NOT advance rxPn.
    uint8_t he0[64] = {0x88, 0x46}, he1[64] = {0x88, 0x42};
    memcpy(he0 + 4, own, 6); memcpy(he0 + 10, bssid, 6); memcpy(he0 + 16, peer, 6);
    WPA_PUT_LE16(he0 + 22, (201u << 4) | 0u); he0[26] = 70; he0[29] = 0x20;
    memcpy(he0 + 34, "\xaa\xaa\x03\x00\x00\x00\x88\x8e\x01\x00", 10);
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, he0, 26 + 8 + 10 + 4, false, plain) == 0 && hw.rxPn[4][0] == 61);
    WPA_PUT_LE16(he0 + 22, (202u << 4) | 0u); he0[26] = 71;
    memcpy(he0 + 34, "\xaa\xaa\x03\x00", 4);
    memcpy(he1 + 4, own, 6); memcpy(he1 + 10, bssid, 6); memcpy(he1 + 16, peer, 6);
    WPA_PUT_LE16(he1 + 22, (202u << 4) | 1u); he1[26] = 72; he1[29] = 0x20;
    memcpy(he1 + 34, "\x00\x00\x88\x8e", 4);
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, he0, 26 + 8 + 4 + 4, false, plain) == 0 && hw.rxPn[4][0] == 71);
    PSD_CHECK(ccmpHwDecryptDefrag(&hw, he1, 26 + 8 + 4 + 4, false, plain) == 0 && hw.rxPn[4][0] == 71);
    // Overflow fragLen must fail rxFragCanAcceptNext without advancing rxPn.
    PSD_CHECK(!rxFragCanAcceptNext(&hw.rxFrag, bssid, own, 0, 203, 0, true, true, false, true, 4, 80, 1000, RX_FRAG_MAX_PAYLOAD + 1u));
  }

  // 6. TX fragmentation threshold validation + round-trip through ccmpDecrypt (QoS & non-QoS & open).
  {
    PSD_CHECK(!staPsValidFragThreshold(0) && !staPsValidFragThreshold(254) &&
              !staPsValidFragThreshold(257) && !staPsValidFragThreshold(2348));
    PSD_CHECK(staPsValidFragThreshold(256) && staPsValidFragThreshold(512) &&
              staPsValidFragThreshold(2346));

    struct Beacon ap = {.bssid={0x02,0xaa,0xbb,0xcc,0xdd,0x01}, .channel=36,
                        .qosEnabled=true, .htEnabled=true, .htFirmware=true};
    struct WpaSession tx = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0x11,0x22,0x33,0x44,0x55},
                            .txBa={.pairs=4}, .hwCryptoActive=true};
    struct WpaSession rx = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0xaa,0xbb,0xcc,0xdd,0x01}};
    memcpy(tx.keys[4], key1, 16); tx.keySet[4] = true;
    memcpy(rx.keys[4], key1, 16); rx.keySet[4] = true;
    uint8_t msg[1200];
    msg[0] = 0xaa; msg[1] = 0xaa; msg[2] = 0x03; msg[3] = 0; msg[4] = 0; msg[5] = 0;
    msg[6] = 0x08; msg[7] = 0x00;
    for (size_t i = 8; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 37u + 11u);

    // Oversized payload requiring > 16 fragments at threshold 256 is refused.
    size_t maxPay = 0;
    PSD_CHECK(ccmpPrepareFragPlan(&tx, ap.bssid, msg, 3500, 0, 256, &maxPay) == 0);

    // QoS HT encrypted round-trip at threshold 400 (maxPay = 400 - 46 = 354, 4 fragments).
    unsigned count = ccmpPrepareFragPlan(&tx, ap.bssid, msg, sizeof(msg), 0, 400, &maxPay);
    PSD_CHECK(count == 4u && maxPay == 354u);
    uint16_t seq = tx.txSeq[0];
    tx.txSeq[0] = (uint16_t)((seq + 1u) & 0xfffu);
    uint8_t txBuf[4096], rxFrame[4096], out[4096];
    size_t gotLen = 0;
    uint64_t startPn = tx.txPn;
    for (unsigned i = 0; i < count; i++) {
      bool more = (i + 1u < count);
      size_t txLen = ccmpEncryptOneFrag(&tx, ap.bssid, msg, sizeof(msg), 0, seq, i, maxPay, more, txBuf);
      PSD_CHECK(txLen > 40u);
      PSD_CHECK(!(WPA_GET_LE32(txBuf) & (1u << 31)));          // SW_SEQ enabled
      PSD_CHECK(!(WPA_GET_LE32(txBuf + 12) & 0x500u));         // htFirmware clears USE_RATE|DISDATAFB
      PSD_CHECK(!(WPA_GET_LE32(txBuf + 8) & (1u << 12)));      // AGG_EN == 0 (no A-MPDU)
      PSD_CHECK((txBuf[40 + 24] & 0x80u) == 0u);               // A-MSDU == 0
      PSD_CHECK(((txBuf[41] & 0x04u) != 0) == more);           // More Fragments bit
      PSD_CHECK(WPA_GET_LE16(txBuf + 40 + 22) == ((seq << 4) | i));
      PSD_CHECK(tx.txPn == startPn + i + 1u);                  // strictly consecutive PNs
      size_t mpdu = txLen - 40u;
      // Verify payload matches slice via direct CCM decrypt with original AAD.
      {
        uint64_t fpn = txBuf[40u + 26u] | ((uint64_t)txBuf[40u + 27u] << 8);
        for (unsigned k = 2; k < 6; k++) fpn |= (uint64_t)txBuf[40u + 26u + k + 2] << (8u * k);
        uint8_t aad[24], nonce[13], dec[4096], tag[8];
        size_t al = ccmpHeaderFrag(txBuf + 40u, 26u, fpn, aad, nonce);
        size_t cl = mpdu - 26u - 16u;
        memcpy(tag, txBuf + 40u + mpdu - 8u, 8);
        PSD_CHECK(al == 24u && !ccm(false, key1, nonce, aad, al, txBuf + 40u + 34u, cl, dec, tag));
        PSD_CHECK(!memcmp(dec, msg + i * maxPay, cl));
        // Feed decrypted slice through RxFragCache to verify full reassembly round-trip.
        size_t r = rxFragFeed(&rx.rxFrag, txBuf + 40u + 10u, txBuf + 40u + 4u, 0,
                              seq, (uint8_t)i, more, true, false, true, 4, fpn, 2000u + i,
                              dec, cl, out);
        if (more) PSD_CHECK(r == 0);
        else gotLen = r;
      }
    }
    PSD_CHECK(gotLen == sizeof(msg) && !memcmp(out, msg, sizeof(msg)));

    // Open-mode non-QoS TX fragmentation direct round-trip via ccmpDecrypt.
    struct WpaSession otx = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0x11,0x22,0x33,0x44,0x55}, .open=true};
    struct WpaSession orx = {.state=WPA_COMPLETED, .ap=&ap, .own={0x02,0xaa,0xbb,0xcc,0xdd,0x01}, .open=true};
    ap.qosEnabled = false;
    unsigned oc = ccmpPrepareFragPlan(&otx, ap.bssid, msg, sizeof(msg), -1, 400, &maxPay);
    PSD_CHECK(oc == 4u && maxPay == 372u);
    gotLen = 0;
    for (unsigned i = 0; i < oc; i++) {
      bool more = (i + 1u < oc);
      size_t txLen = ccmpEncryptOneFrag(&otx, ap.bssid, msg, sizeof(msg), -1, 77, i, maxPay, more, txBuf);
      PSD_CHECK(txLen > 40u);
      size_t mpdu = txLen - 40u;
      memcpy(rxFrame, txBuf + 40u, mpdu);
      rxFrame[1] = (uint8_t)(0x02u | (more ? 0x04u : 0x00u)); // FromDS for AP->STA rx.
      // Open rx checks A1=own, A2=bssid.
      memcpy(rxFrame + 4, orx.own, 6);
      memcpy(rxFrame + 10, ap.bssid, 6);
      WPA_PUT_LE32(rxFrame + mpdu, (uint32_t)crc32(0, rxFrame, (uInt)mpdu));
      size_t r = ccmpDecrypt(&orx, rxFrame, mpdu + 4u, out);
      if (more) PSD_CHECK(r == 0);
      else gotLen = r;
    }
    PSD_CHECK(gotLen == sizeof(msg) && !memcmp(out, msg, sizeof(msg)));
  }

#undef PSD_CHECK
  puts("PASS: STA PS (TIM/Null-PM/PS-Poll/U-APSD), bg-scan, FragAttacks-safe defrag, and TX fragmentation");
  return 0;
}

#endif // T2U_PS_DEFRAG_CRYPTO

#if defined(T2U_PS_DEFRAG_RADIO) && !defined(T2U_PS_DEFRAG_RADIO_H)
#define T2U_PS_DEFRAG_RADIO_H

static int staPsSendFrame(libusb_device_handle *usb, struct WpaSession *w, bool pm, bool trigger) {
  if (!w || !w->ap || w->csaPaused || w->bgScan.active || w->dfsBeaconWait) return 0;
  uint8_t buf[66];
  size_t len = 0;
  if (w->ps.uapsd && w->ap->qosEnabled && (w->ap->wmmQosInfo & 0x80u)) {
    uint16_t seq = w->txSeq[0];
    w->txSeq[0] = (uint16_t)((seq + 1u) & 0x0fffu);
    len = staBuildQosNull(w->ap->bssid, w->own, w->ap->channel, 0, seq, pm, buf);
  } else if (trigger) {
    len = staBuildPsPoll(w->ap->bssid, w->own, w->ap->aid, w->ap->channel, buf);
  } else {
    len = staBuildNullData(w->ap->bssid, w->own, w->ap->channel, pm, buf);
  }
  if (!len) return LIBUSB_ERROR_INVALID_PARAM;
  return transmitFrame(usb, 0x09, buf, len);
}

static int staPsEnsureAwake(libusb_device_handle *usb, struct WpaSession *w, uint64_t now) {
  if (!w) return 0;
  staPsRecordActivity(&w->ps, now);
  if (!w->ps.sleeping || w->state != WPA_COMPLETED ||
      w->csaPaused || w->bgScan.active || w->dfsBeaconWait)
    return 0;
  int res = staPsSendFrame(usb, w, false, false);
  if (res == 0) {
    w->ps.sleeping = false;
    w->ps.pollPending = false;
    w->ps.sleepExits++;
  }
  return res;
}

static int serviceStaPs(libusb_device_handle *usb, struct WpaSession *w, uint64_t now) {
  if (interrupted || !w || !w->ap || !w->ps.enabled || w->state != WPA_COMPLETED ||
      w->csaPaused || w->bgScan.active || w->dfsBeaconWait)
    return 0;
  if (staPsShouldSleep(&w->ps, now)) {
    int res = staPsSendFrame(usb, w, true, false);
    if (res < 0) return res;
    w->ps.sleeping = true;
    w->ps.sleepEnters++;
    return 0;
  }
  if (staPsShouldPoll(&w->ps, w->ap->aid, now)) {
    int res = staPsSendFrame(usb, w, true, true);
    if (res < 0) return res;
    w->ps.lastPollMs = now;
    w->ps.pollPending = false;
    if (w->ps.uapsd && w->ap->qosEnabled && (w->ap->wmmQosInfo & 0x80u)) w->ps.triggersSent++;
    else w->ps.pollsSent++;
  }
  return 0;
}

// Tune to a 20 MHz passive off-channel, clearing 40/80 MHz BB/MAC/RF width bits if needed.
static int bgScanTune20MHz(libusb_device_handle *usb, const uint8_t efuse[512],
                           unsigned scanCh, unsigned homeWidth) {
  TRY(setChannel(usb, scanCh, efuse));
  if (homeWidth != 20u) {
    TRY(updateReg(usb, 0x668, 2, 0x180u, 0));
    TRY(writeReg(usb, 0x483, 1, 0));
    TRY(updateReg(usb, 0x8ac, 4, 0x003003c3u, 0x00300200u));
    TRY(updateReg(usb, 0x8c4, 4, 0x40000000u, 0));
    TRY(updateReg(usb, 0x848, 4, 0x03c00000u, 8u << 22));
    TRY(writeRf(usb, 0x18, 0xc00u, 0xc00u));
    usleep(2000);
  }
  return 0;
}

static void bgScanObserveBeacon(struct BgScanState *bg, const struct RxRecord *rx) {
  if (!bg || !bg->active || !rx || rx->bad || rx->c2h || !rx->frame ||
      rx->length < 40u || rx->length > 4096u) return;
  if (rx->frame[0] != 0x80u || (rx->frame[1] & 0xc7u) || (rx->frame[22] & 15u)) return;
  if ((uint32_t)crc32(0, rx->frame, (uInt)(rx->length - 4u)) !=
      WPA_GET_LE32(rx->frame + rx->length - 4u)) return;
  struct Beacon b;
  if (decodeBeacon(rx->frame, rx->length, &b)) return;
  if (!bgScanRecordBssid(bg, b.bssid)) return;
  unsigned ch = b.channel ? b.channel : bg->scanChannel;
  char line[512];
  size_t n = bgScanFormatBeaconJson(line, sizeof(line), ch, b.bssid, b.ssid, b.ssidLength,
                                    rx->hasSignal, rx->signalDbm, b.privacy);
  if (n) {
    if (jsonOutput) {
      fwrite(line, 1, n, stdout);
    } else {
      printf("bg-scan beacon ch=%u bssid=%02x:%02x:%02x:%02x:%02x:%02x rssi=%d privacy=%d\n",
             ch, b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4], b.bssid[5],
             rx->hasSignal ? (int)rx->signalDbm : 0, b.privacy ? 1 : 0);
    }
    bg->beaconsEmitted++;
  }
}

static int serviceBgScan(libusb_device_handle *usb, const uint8_t efuse[512],
                         struct WpaSession *w, uint64_t now) {
  if (interrupted || !efuse || !w || !w->ap || !w->bgScan.enabled) return 0;
  struct BgScanState *bg = &w->bgScan;

  if (!bg->active) {
    bool blocked = w->csa.pending || w->csaPaused || w->dfsBeaconWait;
    if (!bgScanShouldStart(bg, w->state == WPA_COMPLETED, blocked, now)) return 0;
    uint8_t scanCh = bgScanNextChannel(w->ap->channel, &bg->nextIndex);
    if (!scanCh) return 0;

    // Flush async TX before entering PS / pausing queues for off-channel retune.
    TRY(txAsyncFlush(usb));
    // 1. Inform AP we are entering PS before going off-channel.
    uint8_t nullBuf[64];
    if (!staBuildNullData(w->ap->bssid, w->own, w->ap->channel, true, nullBuf))
      return LIBUSB_ERROR_INVALID_PARAM;
    TRY(transmitFrame(usb, 0x09, nullBuf, sizeof(nullBuf)));
    w->ps.sleeping = true;

    // 2. Save TX pause + RCR, then pause all TX queues (0x522 = 0xff) and verify readback.
    uint32_t oldPaused = 0x6b, confirmPaused = 0, oldRcr = 0x900038ca;
    TRY(readReg(usb, 0x522, 1, &oldPaused));
    TRY(readReg(usb, 0x608, 4, &oldRcr));
    TRY(writeReg(usb, 0x522, 1, 0xff));
    TRY(readReg(usb, 0x522, 1, &confirmPaused));
    if (confirmPaused != 0xff) return LIBUSB_ERROR_IO;

    bg->savedTxPause = oldPaused;
    bg->savedRcr = oldRcr;
    bg->homeChannel = w->ap->channel;
    bg->homeWidth = apWidth(w->ap);
    bg->homeSecDir = htSecondaryDir(w->ap);
    bg->scanChannel = scanCh;
    bg->seenCount = 0;

    // 3. Tune off-channel at 20 MHz, passive RX only (all BSSIDs, no TX/probes, DFS-safe).
    int res = bgScanTune20MHz(usb, efuse, scanCh, bg->homeWidth);
    if (res == 0) res = writeReg(usb, 0x608, 4, 0x90003b2fu);
    if (res < 0) {
      // Fail-closed: restore home channel and RCR; resume TX only if home readback passes.
      unsigned thresh = 8u;
      if (setRadioChannelDir(usb, efuse, bg->homeChannel, bg->homeWidth, bg->homeSecDir, &thresh) == 0 &&
          radioChannelReadbackDir(usb, bg->homeChannel, bg->homeWidth, bg->homeSecDir, thresh) == 0 &&
          writeReg(usb, 0x608, 4, bg->savedRcr) == 0) {
        (void)writeReg(usb, 0x522, 1, bg->savedTxPause);
        uint8_t wakeBuf[64];
        if (staBuildNullData(w->ap->bssid, w->own, bg->homeChannel, false, wakeBuf))
          (void)transmitFrame(usb, 0x09, wakeBuf, sizeof(wakeBuf));
        w->ps.sleeping = false;
      } else {
        w->csaPaused = true;
      }
      return res;
    }
    bg->active = true;
    bg->dwellEndMs = (now <= UINT64_MAX - BG_SCAN_DWELL_MS) ? now + BG_SCAN_DWELL_MS : UINT64_MAX;
    bg->ticks++;
    return 0;
  }

  if (!bgScanShouldFinish(bg, now)) return 0;

  // 4. Retune back to home channel/width and verify readback before resuming TX.
  unsigned threshold = 8u;
  int res = setRadioChannelDir(usb, efuse, bg->homeChannel, bg->homeWidth, bg->homeSecDir, &threshold);
  if (res == 0) res = radioChannelReadbackDir(usb, bg->homeChannel, bg->homeWidth, bg->homeSecDir, threshold);
  if (res == 0) res = writeReg(usb, 0x608, 4, bg->savedRcr);
  if (res == 0) {
    uint32_t rcrCheck = 0;
    res = readReg(usb, 0x608, 4, &rcrCheck);
    if (res == 0 && rcrCheck != bg->savedRcr) res = LIBUSB_ERROR_IO;
  }
  if (res < 0) {
    // Keep 0x522 = 0xff paused on unverified home channel readback.
    bg->active = false;
    w->csaPaused = true;
    return res;
  }

  // 5. Resume TX queues and send Null(PM=0).
  res = writeReg(usb, 0x522, 1, bg->savedTxPause);
  if (res < 0) { bg->active = false; w->csaPaused = true; return res; }
  bg->active = false;
  if (now != UINT64_MAX && now <= UINT64_MAX - (uint64_t)bg->intervalSec * 1000u)
    bg->nextDueMs = now + (uint64_t)bg->intervalSec * 1000u;
  else
    bg->nextDueMs = UINT64_MAX;

  uint8_t wakeBuf[64];
  if (staBuildNullData(w->ap->bssid, w->own, bg->homeChannel, false, wakeBuf))
    res = transmitFrame(usb, 0x09, wakeBuf, sizeof(wakeBuf));
  w->ps.sleeping = false;
  staPsRecordActivity(&w->ps, now);
  return res;
}

// Transmit an outbound payload as sequential fragmented MPDUs (count >= 2).
static int sendTxFragments(libusb_device_handle *usb, struct WpaSession *w,
                           const uint8_t dest[6], const uint8_t *payload, size_t length,
                           int tid, size_t maxPayload, unsigned count, bool reportTx) {
  uint16_t seqSlot = tid < 0 ? 0u : (unsigned)tid;
  uint16_t seq = w->txSeq[seqSlot];
  w->txSeq[seqSlot] = (uint16_t)((seq + 1u) & 0x0fffu);
  uint8_t fragBuf[4096];
  int result = 0;
  for (unsigned i = 0; i < count; i++) {
    bool more = (i + 1u < count);
    size_t txLen = ccmpEncryptOneFrag(w, dest, payload, length, tid, seq, i, maxPayload, more, fragBuf);
    if (!txLen) { result = LIBUSB_ERROR_ACCESS; break; }
    if (reportTx && w->ap->txReports) {
      unsigned serial = ++w->txReportCount;
      unsigned index = ((serial - 1u) % 63u) + 1u;
      if (requestTxReport(fragBuf, txLen, (uint8_t)(index << 2))) {
        w->txReportSeq[index] = serial;
        w->txReportPending |= UINT64_C(1) << index;
      }
    }
    result = transmitFrame(usb, 0x08, fragBuf, txLen);
    if (result < 0) break;
    if (w->ap->qosEnabled) w->qosSends++;
    if (sidecar.fd >= 0 && txLen > 40u)
      (void)sidecarRecordTxMpdu(&sidecar, fragBuf + 40u, txLen - 40u,
                                w->ap->channel, sidecarNowWallUs());
  }
  forced_memzero(fragBuf, sizeof(fragBuf));
  return result;
}

#endif // T2U_PS_DEFRAG_RADIO
