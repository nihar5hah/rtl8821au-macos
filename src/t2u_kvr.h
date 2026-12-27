// 802.11k Neighbor Report and 802.11v BSS Transition Management (BTM) visibility.
// Pure parsing and NDJSON formatting; no USB, allocation, or roaming side effects.
#ifndef T2U_KVR_H
#define T2U_KVR_H

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>
#include "common/ieee802_11_defs.h"

enum { KVR_MAX_NEIGHBORS = 8 };

struct NeighborInfo {
  uint8_t bssid[6];
  uint32_t bssidInfo;
  uint8_t opClass, channel, phyType;
  uint8_t preference;
  bool hasPreference;
  bool inconsistent;
};

struct RoamCandidate {
  uint8_t bssid[6];
  uint8_t channel, opClass, width;
  int8_t rssiDbm;
  bool hasSignal;
  uint8_t btmPref;
  bool hasBtmPref;
  bool fromBtm, abridged, preferred, inconsistent;
  uint32_t bssidInfo;
};

struct BtmInfo {
  uint8_t dialogToken, mode;
  uint16_t disassocTimer;
  unsigned candidateCount, parsedCandidates;
  struct NeighborInfo candidates[KVR_MAX_NEIGHBORS];
};

static bool kvrFcsOk(const uint8_t *frame, size_t lengthWithFcs) {
  if (!frame || lengthWithFcs < 4) return false;
  return (uint32_t)crc32(0, frame, (uInt)(lengthWithFcs - 4)) ==
         WPA_GET_LE32(frame + lengthWithFcs - 4);
}

static bool kvrOpClassBand(uint8_t opClass, bool *is24) {
  if (opClass >= 81 && opClass <= 84) {
    *is24 = true;
    return true;
  }
  if ((opClass >= 1 && opClass <= 5) || (opClass >= 115 && opClass <= 130)) {
    *is24 = false;
    return true;
  }
  return false;
}

static bool kvrNeighborInconsistent(uint8_t opClass, uint8_t channel) {
  bool is24 = false;
  if (!kvrOpClassBand(opClass, &is24)) return false;
  if (is24) return !(channel >= 1 && channel <= 14);
  return !(channel >= 32 && channel <= 177);
}

unsigned kvrParseNeighborIe(const uint8_t *body, size_t len,
                            struct NeighborInfo *out) {
  if (!body || !out || len < 13) return 0;
  memcpy(out->bssid, body, 6);
  out->bssidInfo = WPA_GET_LE32(body + 6);
  out->opClass = body[10];
  out->channel = body[11];
  out->phyType = body[12];
  out->preference = 0;
  out->hasPreference = false;
  out->inconsistent = kvrNeighborInconsistent(out->opClass, out->channel);
  const uint8_t *sub = body + 13;
  size_t rem = len - 13;
  while (rem >= 2) {
    uint8_t subId = sub[0], subLen = sub[1];
    sub += 2; rem -= 2;
    if (subLen > rem) break;
    // IEEE 802.11v BSS Transition Candidate Preference subelement (ID 3, len 1).
    if (subId == 3 && subLen == 1) {
      out->preference = sub[0];
      out->hasPreference = true;
    }
    sub += subLen; rem -= subLen;
  }
  return 1;
}

static bool kvrValidUnicastMac(const uint8_t mac[6]) {
  static const uint8_t zero[6] = {0};
  return mac && !(mac[0] & 1) && memcmp(mac, zero, 6) != 0;
}

static size_t kvrPutActionHdr(uint8_t *buf, size_t cap, const uint8_t own[6],
                              const uint8_t bssid[6], uint8_t cat, uint8_t act) {
  if (!buf || !own || !bssid || cap < 26) return 0;
  memset(buf, 0, 24);
  buf[0] = 0xd0;
  memcpy(buf + 4, bssid, 6);
  memcpy(buf + 10, own, 6);
  memcpy(buf + 16, bssid, 6);
  buf[24] = cat;
  buf[25] = act;
  return 26;
}

// Build unprotected 802.11k Neighbor Report Request (Cat 5, Act 4) without FCS.
// Caller wraps with ccmpMgmtEncrypt when PMF is active.
size_t kvrBuildNeighborReq(uint8_t *buf, size_t cap, const uint8_t own[6],
                           const uint8_t bssid[6], uint8_t dialogToken,
                           const uint8_t *ssid, size_t ssidLen) {
  if ((ssidLen && !ssid) || ssidLen > 32) return 0;
  size_t need = 27 + (ssidLen ? 2 + ssidLen : 0);
  if (cap < need || !kvrPutActionHdr(buf, cap, own, bssid,
                                     WLAN_ACTION_RADIO_MEASUREMENT,
                                     WLAN_RRM_NEIGHBOR_REPORT_REQUEST))
    return 0;
  buf[26] = dialogToken;
  if (ssidLen) {
    buf[27] = WLAN_EID_SSID;
    buf[28] = (uint8_t)ssidLen;
    memcpy(buf + 29, ssid, ssidLen);
  }
  return need;
}

// Build unprotected 802.11v BTM Query (Cat 10, Act 6) without FCS.
size_t kvrBuildBtmQuery(uint8_t *buf, size_t cap, const uint8_t own[6],
                        const uint8_t bssid[6], uint8_t dialogToken,
                        uint8_t reason) {
  if (cap < 28 || !kvrPutActionHdr(buf, cap, own, bssid, WLAN_ACTION_WNM,
                                   WNM_BSS_TRANS_MGMT_QUERY))
    return 0;
  buf[26] = dialogToken;
  buf[27] = reason;
  return 28;
}

// Build unprotected 802.11v BTM Response (Cat 10, Act 8) without FCS.
// Target BSSID (6B) is included only when status == WNM_BSS_TM_ACCEPT (0).
size_t kvrBuildBtmResponse(uint8_t *buf, size_t cap, const uint8_t own[6],
                           const uint8_t bssid[6], uint8_t dialogToken,
                           uint8_t status, uint8_t termDelay,
                           const uint8_t *targetBssid) {
  bool withTarget = (status == WNM_BSS_TM_ACCEPT && targetBssid != NULL);
  if (withTarget && !kvrValidUnicastMac(targetBssid)) return 0;
  size_t need = 29 + (withTarget ? 6 : 0);
  if (cap < need || !kvrPutActionHdr(buf, cap, own, bssid, WLAN_ACTION_WNM,
                                     WNM_BSS_TRANS_MGMT_RESP))
    return 0;
  buf[26] = dialogToken;
  buf[27] = status;
  buf[28] = termDelay;
  if (withTarget) memcpy(buf + 29, targetBssid, 6);
  return need;
}

// Score roam candidates combining BTM preference, signal strength, band/width,
// and non-abridged/preferred flags. Excludes current/invalid/inconsistent BSSIDs
// and BTM preference 0 (explicitly excluded by AP). Returns best index or -1.
int kvrSelectRoamTarget(const uint8_t currentBssid[6],
                        const struct RoamCandidate *cands, size_t count,
                        int currentRssiDbm, int *outScore) {
  if (outScore) *outScore = 0;
  if (!cands || !count) return -1;
  (void)currentRssiDbm;
  int bestIdx = -1, bestScore = INT32_MIN;
  for (size_t i = 0; i < count; i++) {
    const struct RoamCandidate *c = &cands[i];
    if (!kvrValidUnicastMac(c->bssid)) continue;
    if (currentBssid && !memcmp(c->bssid, currentBssid, 6)) continue;
    if (c->inconsistent || !c->channel) continue;
    if (c->hasBtmPref && c->btmPref == 0) continue;
    if (c->hasSignal && c->rssiDbm <= -95) continue;
    int score = c->hasSignal ? (int)c->rssiDbm : -85;
    if (c->channel >= 32) score += 15; // Prefer 5 GHz over 2.4 GHz.
    if (c->width >= 80) score += 8;
    else if (c->width >= 40) score += 4;
    if (c->hasBtmPref) score += (int)c->btmPref / 4; // 0..63
    if (c->preferred) score += 6;
    if (c->fromBtm && !c->abridged) score += 3;
    if (bestIdx < 0 || score > bestScore) {
      bestIdx = (int)i;
      bestScore = score;
    }
  }
  if (bestIdx >= 0 && outScore) *outScore = bestScore;
  return bestIdx;
}

static void kvrPrintMac(const uint8_t mac[6]);

static void kvrPrintJsonString(const char *s) {
  putchar('"');
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '"' || *p == '\\') printf("\\%c", *p);
    else if (*p == '\n') fputs("\\n", stdout);
    else if (*p == '\r') fputs("\\r", stdout);
    else if (*p == '\t') fputs("\\t", stdout);
    else if (*p < 0x20 || *p >= 0x7f) printf("\\u%04x", *p);
    else putchar((int)*p);
  }
  putchar('"');
}

void kvrPrintRoamCandidateJson(const struct RoamCandidate *c, int score,
                               int currentRssiDbm, const char *reason) {
  if (!c) return;
  printf("{\"type\":\"roam_candidate\",\"bssid\":\"");
  kvrPrintMac(c->bssid);
  printf("\",\"channel\":%u,\"width\":%u,\"rssi_dbm\":%d,\"has_signal\":%s,"
         "\"btm_pref\":%d,\"from_btm\":%s,\"preferred\":%s,\"abridged\":%s,"
         "\"score\":%d,\"current_rssi_dbm\":%d,\"reason\":",
         (unsigned)c->channel, (unsigned)c->width,
         c->hasSignal ? (int)c->rssiDbm : -100,
         c->hasSignal ? "true" : "false",
         c->hasBtmPref ? (int)c->btmPref : -1,
         c->fromBtm ? "true" : "false",
         c->preferred ? "true" : "false",
         c->abridged ? "true" : "false",
         score, currentRssiDbm);
  kvrPrintJsonString(reason ? reason : "roam");
  fputs("}\n", stdout);
}

// Parse unprotected Neighbor Report Response (category 5, action 5) IEs.
static bool kvrActionHeaderOk(const uint8_t *frame, size_t lengthWithFcs,
                              const uint8_t own[6], const uint8_t bssid[6],
                              uint8_t category, uint8_t action) {
  if (!frame || !own || !bssid || lengthWithFcs < 24 + 2 + 4) return false;
  if (frame[0] != 0xd0 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return false;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, bssid, 6) ||
      memcmp(frame + 16, bssid, 6)) return false;
  if (!kvrFcsOk(frame, lengthWithFcs)) return false;
  return frame[24] == category && frame[25] == action;
}

unsigned kvrParseNeighborFrame(const uint8_t *frame, size_t lengthWithFcs,
                               const uint8_t own[6], const uint8_t bssid[6],
                               struct NeighborInfo out[KVR_MAX_NEIGHBORS],
                               unsigned *truncated) {
  if (truncated) *truncated = 0;
  // 24 MAC + 2 action + 1 dialog token + 4 FCS = 31 bytes minimum.
  if (!out || lengthWithFcs < 31 ||
      !kvrActionHeaderOk(frame, lengthWithFcs, own, bssid,
                         WLAN_ACTION_RADIO_MEASUREMENT,
                         WLAN_RRM_NEIGHBOR_REPORT_RESPONSE))
    return 0;
  const uint8_t *pos = frame + 27;
  const uint8_t *end = frame + lengthWithFcs - 4;
  unsigned count = 0, more = 0;
  while ((size_t)(end - pos) >= 2) {
    uint8_t id = pos[0], len = pos[1];
    pos += 2;
    if ((size_t)(end - pos) < len) break; // Truncated TLV: stop cleanly.
    if (id == WLAN_EID_NEIGHBOR_REPORT) {
      struct NeighborInfo n;
      if (kvrParseNeighborIe(pos, len, &n)) {
        if (count < KVR_MAX_NEIGHBORS) out[count++] = n;
        else more = 1;
      }
    }
    pos += len;
  }
  if (truncated) *truncated = more;
  return count;
}

// Parse unprotected WNM BTM Request (category 10, action 7). Offsets follow
// wpa_supplicant wnm_sta.c ieee802_11_rx_bss_trans_mgmt_req: dialog_token(1),
// mode(1), disassoc_timer(2), validity_interval(1), then optional BSS
// termination duration (12B when mode bit 3) and URL (len byte + bytes when
// mode bit 4), then IEs (Neighbor Report IE 52 candidates).
int kvrParseBtmRequest(const uint8_t *frame, size_t lengthWithFcs,
                       const uint8_t own[6], const uint8_t bssid[6],
                       struct BtmInfo *out) {
  if (!out) return 0;
  if (!kvrActionHeaderOk(frame, lengthWithFcs, own, bssid, WLAN_ACTION_WNM,
                         WNM_BSS_TRANS_MGMT_REQ))
    return 0;
  // 24 MAC + 2 action + 5 fixed BTM fields + 4 FCS = 35 bytes minimum.
  if (lengthWithFcs < 35) return 0;
  memset(out, 0, sizeof(*out));
  out->dialogToken = frame[26];
  out->mode = frame[27];
  out->disassocTimer = WPA_GET_LE16(frame + 28);
  const uint8_t *pos = frame + 31;
  const uint8_t *end = frame + lengthWithFcs - 4;
  if (out->mode & WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED) {
    if ((size_t)(end - pos) < 12) return 0;
    pos += 12;
  }
  if (out->mode & WNM_BSS_TM_REQ_ESS_DISASSOC_IMMINENT) {
    if ((size_t)(end - pos) < 1 || (size_t)(end - pos - 1) < pos[0]) return 0;
    pos += 1 + pos[0];
  }
  while ((size_t)(end - pos) >= 2) {
    uint8_t id = pos[0], len = pos[1];
    pos += 2;
    if ((size_t)(end - pos) < len) break;
    if (id == WLAN_EID_NEIGHBOR_REPORT) {
      struct NeighborInfo n;
      if (kvrParseNeighborIe(pos, len, &n)) {
        out->candidateCount++;
        if (out->parsedCandidates < KVR_MAX_NEIGHBORS)
          out->candidates[out->parsedCandidates++] = n;
      }
    }
    pos += len;
  }
  return 1;
}

static void kvrPrintMac(const uint8_t mac[6]) {
  printf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
         mac[4], mac[5]);
}

void kvrPrintNeighborJson(const struct NeighborInfo *n) {
  if (!n) return;
  printf("{\"type\":\"neighbor\",\"bssid\":\"");
  kvrPrintMac(n->bssid);
  printf("\",\"channel\":%u,\"op_class\":%u,\"phy\":%u,\"bssid_info\":%" PRIu32
         ",\"inconsistent\":%s}\n",
         (unsigned)n->channel, (unsigned)n->opClass, (unsigned)n->phyType,
         n->bssidInfo, n->inconsistent ? "true" : "false");
}

void kvrPrintBtmJson(const struct BtmInfo *b) {
  if (!b) return;
  printf("{\"type\":\"btm_request\",\"dialog_token\":%u,\"mode\":%u,"
         "\"disassoc_timer\":%u,\"candidates\":[",
         (unsigned)b->dialogToken, (unsigned)b->mode,
         (unsigned)b->disassocTimer);
  for (unsigned i = 0; i < b->parsedCandidates && i < KVR_MAX_NEIGHBORS; i++) {
    if (i) putchar(',');
    printf("{\"bssid\":\"");
    kvrPrintMac(b->candidates[i].bssid);
    printf("\",\"channel\":%u}", (unsigned)b->candidates[i].channel);
  }
  fputs("]}\n", stdout);
}

static size_t kvrTestBuildFrame(uint8_t *buf, size_t cap, const uint8_t da[6],
                                const uint8_t sa[6], uint8_t cat, uint8_t act,
                                const uint8_t *body, size_t bodyLen) {
  if (24 + 2 + bodyLen + 4 > cap) return 0;
  memset(buf, 0, 24);
  buf[0] = 0xd0;
  memcpy(buf + 4, da, 6);
  memcpy(buf + 10, sa, 6);
  memcpy(buf + 16, sa, 6);
  buf[24] = cat;
  buf[25] = act;
  if (bodyLen) memcpy(buf + 26, body, bodyLen);
  size_t n = 24 + 2 + bodyLen;
  uint32_t crc = (uint32_t)crc32(0, buf, (uInt)n);
  for (unsigned i = 0; i < 4; i++) buf[n + i] = (uint8_t)(crc >> (8 * i));
  return n + 4;
}

static size_t kvrTestPutNeighbor(uint8_t *p, unsigned idx, uint8_t opClass,
                                 uint8_t channel) {
  for (unsigned i = 0; i < 6; i++) p[i] = (uint8_t)(0x10 + idx * 8 + i);
  p[0] &= 0xfe; // unicast
  memset(p + 6, 0x5a, 4);
  p[10] = opClass;
  p[11] = channel;
  p[12] = 9; // PHY type (opaque value for parser)
  return 13;
}

#define KVR_TEST_CHECK(cond)                                                    \
  do {                                                                          \
    if (!(cond)) {                                                              \
      fprintf(stderr, "kvr selftest FAIL at line %d: %s\n", __LINE__, #cond);    \
      return 1;                                                                 \
    }                                                                           \
  } while (0)

int kvrSelftest(void) {
  const uint8_t own[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t ap[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  uint8_t ieBody[64];
  for (unsigned i = 0; i < sizeof(ieBody); i++) ieBody[i] = (uint8_t)i;
  struct NeighborInfo ni;
  KVR_TEST_CHECK(kvrParseNeighborIe(NULL, 13, &ni) == 0);
  KVR_TEST_CHECK(kvrParseNeighborIe(ieBody, 13, NULL) == 0);
  KVR_TEST_CHECK(kvrParseNeighborIe(ieBody, 12, &ni) == 0);
  KVR_TEST_CHECK(kvrParseNeighborIe(ieBody, 13, &ni) == 1);
  KVR_TEST_CHECK(kvrParseNeighborIe(ieBody, 40, &ni) == 1); // subelements ok

  uint8_t cleanIe[20];
  memset(cleanIe, 0, sizeof(cleanIe));
  cleanIe[6] = 0x78; cleanIe[7] = 0x56; cleanIe[8] = 0x34; cleanIe[9] = 0x12;
  cleanIe[10] = 81; cleanIe[11] = 6; cleanIe[12] = 7;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1);
  KVR_TEST_CHECK(ni.bssidInfo == 0x12345678u && ni.opClass == 81 &&
                 ni.channel == 6 && ni.phyType == 7 && !ni.inconsistent);
  cleanIe[11] = 36; // 5GHz channel in 2.4GHz op class
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  cleanIe[10] = 115; cleanIe[11] = 36;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[11] = 11;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  cleanIe[10] = 82; cleanIe[11] = 14;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[10] = 83; cleanIe[11] = 36;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  cleanIe[10] = 84; cleanIe[11] = 11;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[10] = 124; cleanIe[11] = 149;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[10] = 124; cleanIe[11] = 6;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  cleanIe[10] = 127; cleanIe[11] = 153;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[10] = 129; cleanIe[11] = 36;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
  cleanIe[10] = 130; cleanIe[11] = 11;
  KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  for (uint8_t oc = 1; oc <= 5; oc++) {
    cleanIe[10] = oc; cleanIe[11] = 36;
    KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && !ni.inconsistent);
    cleanIe[11] = 6;
    KVR_TEST_CHECK(kvrParseNeighborIe(cleanIe, 13, &ni) == 1 && ni.inconsistent);
  }
  puts("PASS: kvr Neighbor Report IE fixed fields, bounds and band consistency");

  uint8_t body[2048], frame[2200];
  struct NeighborInfo out[KVR_MAX_NEIGHBORS];
  unsigned truncated = 99;
  // 1, 8 and 12 Neighbor Report IEs (+ unrelated IE 0 in between), preceded by Dialog Token.
  const unsigned counts[] = {1, 8, 12};
  for (unsigned t = 0; t < 3; t++) {
    size_t bpos = 0;
    body[bpos++] = (uint8_t)(t == 0 ? 52 : t + 1); // Byte 26: Dialog Token (even when == 52).
    unsigned want = counts[t];
    for (unsigned i = 0; i < want; i++) {
      if (i == 1) { body[bpos++] = 0; body[bpos++] = 2; body[bpos++] = 'x'; body[bpos++] = 'y'; }
      uint8_t nbody[20];
      size_t nlen = kvrTestPutNeighbor(nbody, i + 1, i % 2 ? 115 : 81, i % 2 ? 36 : 6);
      nbody[nlen] = 3; nbody[nlen + 1] = 2; nbody[nlen + 2] = 0xab; nbody[nlen + 3] = 0xcd; // subelement
      body[bpos++] = WLAN_EID_NEIGHBOR_REPORT;
      body[bpos++] = (uint8_t)(nlen + 4);
      memcpy(body + bpos, nbody, nlen + 4);
      bpos += nlen + 4;
    }
    size_t flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap,
                                   WLAN_ACTION_RADIO_MEASUREMENT,
                                   WLAN_RRM_NEIGHBOR_REPORT_RESPONSE, body, bpos);
    KVR_TEST_CHECK(flen > 0);
    unsigned gotTrunc = 99;
    unsigned got = kvrParseNeighborFrame(frame, flen, own, ap, out, &gotTrunc);
    KVR_TEST_CHECK(got == (want < KVR_MAX_NEIGHBORS ? want : KVR_MAX_NEIGHBORS));
    KVR_TEST_CHECK(gotTrunc == (want > KVR_MAX_NEIGHBORS ? 1u : 0u));
    KVR_TEST_CHECK(out[0].opClass == 81 && out[0].channel == 6 && out[0].phyType == 9);

    // Wrong SA, wrong DA, bad FCS, protected bit, wrong cat/action, short lengths.
    uint8_t other[6] = {0x02, 1, 2, 3, 4, 5};
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, other, out, &truncated) == 0);
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, other, ap, out, &truncated) == 0);
    frame[flen - 1] ^= 0x80;
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
    frame[flen - 1] ^= 0x80;
    frame[1] |= 0x40;
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
    frame[1] &= ~0x40;
    {
      uint8_t badBits[] = {0x01, 0x02, 0x04, 0x80};
      for (unsigned bi = 0; bi < sizeof(badBits); bi++) {
        frame[1] |= badBits[bi];
        uint32_t crc = (uint32_t)crc32(0, frame, (uInt)(flen - 4));
        WPA_PUT_LE32(frame + flen - 4, crc);
        KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
        frame[1] &= (uint8_t)~badBits[bi];
      }
      frame[22] |= 0x01;
      WPA_PUT_LE32(frame + flen - 4, (uint32_t)crc32(0, frame, (uInt)(flen - 4)));
      KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
      frame[22] &= 0xf0;
      frame[16] ^= 0x02;
      WPA_PUT_LE32(frame + flen - 4, (uint32_t)crc32(0, frame, (uInt)(flen - 4)));
      KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
      frame[16] ^= 0x02;
      WPA_PUT_LE32(frame + flen - 4, (uint32_t)crc32(0, frame, (uInt)(flen - 4)));
    }
    frame[24] = WLAN_ACTION_WNM;
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
    frame[24] = WLAN_ACTION_RADIO_MEASUREMENT;
    frame[25] = WLAN_RRM_NEIGHBOR_REPORT_REQUEST;
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
    frame[25] = WLAN_RRM_NEIGHBOR_REPORT_RESPONSE;
    for (size_t shortLen = 0; shortLen < 31; shortLen++)
      KVR_TEST_CHECK(kvrParseNeighborFrame(frame, shortLen, own, ap, out, &truncated) == 0);
    KVR_TEST_CHECK(kvrParseNeighborFrame(NULL, flen, own, ap, out, &truncated) == 0);
  }
  // Empty Neighbor Report Response (dialog token only, 31 bytes with FCS) returns 0.
  {
    body[0] = 9;
    size_t flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap,
                                   WLAN_ACTION_RADIO_MEASUREMENT,
                                   WLAN_RRM_NEIGHBOR_REPORT_RESPONSE, body, 1);
    KVR_TEST_CHECK(flen == 31);
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
  }
  // Truncated TLV length inside otherwise valid FCS frame.
  {
    uint8_t nbody[13] = {0};
    nbody[10] = 81; nbody[11] = 1; nbody[12] = 4;
    size_t bpos = 0;
    body[bpos++] = 3; // dialog token
    body[bpos++] = WLAN_EID_NEIGHBOR_REPORT; body[bpos++] = 13;
    memcpy(body + bpos, nbody, 13); bpos += 13;
    body[bpos++] = WLAN_EID_NEIGHBOR_REPORT; body[bpos++] = 250; // impossible len
    body[bpos++] = 0x01; body[bpos++] = 0x02;
    size_t flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap,
                                   WLAN_ACTION_RADIO_MEASUREMENT,
                                   WLAN_RRM_NEIGHBOR_REPORT_RESPONSE, body, bpos);
    truncated = 7;
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 1);
    KVR_TEST_CHECK(truncated == 0);
    // Huge TLV length on a tiny buffer.
    body[2] = 255;
    flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap,
                             WLAN_ACTION_RADIO_MEASUREMENT,
                             WLAN_RRM_NEIGHBOR_REPORT_RESPONSE, body, 6);
    KVR_TEST_CHECK(kvrParseNeighborFrame(frame, flen, own, ap, out, &truncated) == 0);
  }
  puts("PASS: kvr Neighbor Report Response 1/8/12 IEs, truncation, filters and bad TLVs");

  struct BtmInfo btm;
  // BTM with 0 candidates (validity interval at byte 30, IEs at 31).
  body[0] = 7;     // dialog token
  body[1] = 0;     // mode
  body[2] = 0x34; body[3] = 0x12; // disassoc timer 0x1234
  body[4] = 10;    // validity interval
  size_t flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap,
                                 WLAN_ACTION_WNM, WNM_BSS_TRANS_MGMT_REQ, body, 5);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 1);
  KVR_TEST_CHECK(btm.dialogToken == 7 && btm.mode == 0 &&
                 btm.disassocTimer == 0x1234 && btm.candidateCount == 0 &&
                 btm.parsedCandidates == 0);

  // BTM with candidate-list bit set and 3 candidates.
  body[1] = WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED;
  size_t bpos = 5;
  for (unsigned i = 0; i < 3; i++) {
    uint8_t nbody[13] = {0};
    kvrTestPutNeighbor(nbody, i + 1, 81, (uint8_t)(1 + i));
    body[bpos++] = WLAN_EID_NEIGHBOR_REPORT; body[bpos++] = 13;
    memcpy(body + bpos, nbody, 13); bpos += 13;
  }
  flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap, WLAN_ACTION_WNM,
                           WNM_BSS_TRANS_MGMT_REQ, body, bpos);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 1);
  KVR_TEST_CHECK(btm.candidateCount == 3 && btm.parsedCandidates == 3);
  KVR_TEST_CHECK(btm.candidates[2].channel == 3);

  // BTM with BSS termination (bit 3 -> 12B) + ESS disassoc imminent (bit 4 -> URL)
  // + 10 candidates (parsedCandidates capped at 8, candidateCount = 10).
  memset(body, 0, sizeof(body));
  body[0] = 42;
  body[1] = WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED |
            WNM_BSS_TM_REQ_ESS_DISASSOC_IMMINENT;
  body[2] = 5; body[3] = 0; body[4] = 20;
  memset(body + 5, 0x11, 12); // 12-byte BSS termination duration
  body[17] = 5; memcpy(body + 18, "hello", 5);
  bpos = 23;
  for (unsigned i = 0; i < 10; i++) {
    uint8_t nbody[13] = {0};
    kvrTestPutNeighbor(nbody, i, 115, (uint8_t)(36 + i));
    body[bpos++] = WLAN_EID_NEIGHBOR_REPORT; body[bpos++] = 13;
    memcpy(body + bpos, nbody, 13); bpos += 13;
  }
  flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap, WLAN_ACTION_WNM,
                           WNM_BSS_TRANS_MGMT_REQ, body, bpos);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 1);
  KVR_TEST_CHECK(btm.dialogToken == 42 && btm.candidateCount == 10 &&
                 btm.parsedCandidates == KVR_MAX_NEIGHBORS);
  // Truncated URL and truncated BSS termination fields must fail.
  body[17] = 200;         // URL length exceeds remaining bytes
  flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap, WLAN_ACTION_WNM,
                           WNM_BSS_TRANS_MGMT_REQ, body, bpos);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 0);
  body[17] = 5;
  body[1] = WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED;
  flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap, WLAN_ACTION_WNM,
                           WNM_BSS_TRANS_MGMT_REQ, body, 10); // < 5+12 fixed
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 0);

  // BTM with 0 candidates but mode 0, wrong DA/SA/FCS/cat/act/short lengths.
  body[0] = 9; body[1] = 0;
  flen = kvrTestBuildFrame(frame, sizeof(frame), own, ap, WLAN_ACTION_WNM,
                           WNM_BSS_TRANS_MGMT_REQ, body, 5);
  uint8_t other[6] = {0x02, 9, 9, 9, 9, 9};
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, other, &btm) == 0);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, other, ap, &btm) == 0);
  frame[flen - 2] ^= 1;
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 0);
  frame[flen - 2] ^= 1;
  frame[24] = WLAN_ACTION_RADIO_MEASUREMENT;
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 0);
  frame[24] = WLAN_ACTION_WNM;
  frame[25] = WNM_BSS_TRANS_MGMT_RESP;
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, &btm) == 0);
  frame[25] = WNM_BSS_TRANS_MGMT_REQ;
  for (size_t shortLen = 0; shortLen < 34; shortLen++)
    KVR_TEST_CHECK(kvrParseBtmRequest(frame, shortLen, own, ap, &btm) == 0);
  KVR_TEST_CHECK(kvrParseBtmRequest(NULL, flen, own, ap, &btm) == 0);
  KVR_TEST_CHECK(kvrParseBtmRequest(frame, flen, own, ap, NULL) == 0);
  puts("PASS: kvr BTM Request offsets, optional fields, 0/3/10 candidates and errors");

  // 10,000 deterministic PRNG fuzz buffers through all parsers (random lengths,
  // TLVs, and periodic valid-FCS action headers to exercise deep IE walks).
  uint32_t prng = 0x12345678u;
  uint8_t fuzz[1200];
  for (unsigned iter = 0; iter < 10000; iter++) {
    size_t len = (prng = prng * 1664525u + 1013904223u) % sizeof(fuzz);
    for (size_t i = 0; i < len; i++) {
      prng = prng * 1664525u + 1013904223u;
      fuzz[i] = (uint8_t)(prng >> 24);
    }
    struct NeighborInfo nOut[KVR_MAX_NEIGHBORS];
    struct NeighborInfo one;
    struct BtmInfo bOut;
    unsigned tr = 0;
    (void)kvrParseNeighborIe(fuzz, len, &one);
    (void)kvrParseNeighborFrame(fuzz, len, own, ap, nOut, &tr);
    (void)kvrParseBtmRequest(fuzz, len, own, ap, &bOut);
    // Also exercise structured action frames with valid FCS and fuzzed bodies.
    if (len > 64 && (iter % 2 == 0)) {
      uint8_t fuzzBody[200];
      size_t bodyLen = (len % sizeof(fuzzBody));
      memcpy(fuzzBody, fuzz, bodyLen);
      size_t pos = (iter % 4 == 0) ? 1 : 0; // Leave byte 0 as dialog token for RRM.
      while (pos + 2 <= bodyLen) {
        uint8_t id = fuzzBody[pos], l = fuzzBody[pos + 1];
        if (id == 52) l = (l % 32); // bias toward plausible IE lengths
        fuzzBody[pos] = (iter % 4 == 0) ? WLAN_EID_NEIGHBOR_REPORT : id;
        fuzzBody[pos + 1] = l;
        pos += 2 + l;
      }
      size_t fl = kvrTestBuildFrame(fuzz, sizeof(fuzz), own, ap,
                                   (iter % 4 == 0) ? WLAN_ACTION_RADIO_MEASUREMENT : WLAN_ACTION_WNM,
                                   (iter % 4 == 0) ? WLAN_RRM_NEIGHBOR_REPORT_RESPONSE : WNM_BSS_TRANS_MGMT_REQ,
                                   fuzzBody, bodyLen);
      (void)kvrParseNeighborFrame(fuzz, fl, own, ap, nOut, &tr);
      (void)kvrParseBtmRequest(fuzz, fl, own, ap, &bOut);
    }
  }
  puts("PASS: kvr 10,000-iteration deterministic fuzz across all parsers");

  // Active 11k Neighbor Report Request & 11v BTM Query/Response builders + pref subelem.
  uint8_t tx[96];
  const uint8_t ssid[] = "CorpWiFi";
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, sizeof(tx), own, ap, 11, NULL, 0) == 27);
  KVR_TEST_CHECK(tx[0] == 0xd0 && !memcmp(tx + 4, ap, 6) && !memcmp(tx + 10, own, 6) &&
                 !memcmp(tx + 16, ap, 6) && tx[24] == WLAN_ACTION_RADIO_MEASUREMENT &&
                 tx[25] == WLAN_RRM_NEIGHBOR_REPORT_REQUEST && tx[26] == 11);
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, sizeof(tx), own, ap, 12, ssid, 8) == 37);
  KVR_TEST_CHECK(tx[27] == WLAN_EID_SSID && tx[28] == 8 && !memcmp(tx + 29, ssid, 8));
  uint8_t longSsid[33] = {0};
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, sizeof(tx), own, ap, 12, longSsid, 32) == 61);
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, sizeof(tx), own, ap, 12, longSsid, 33) == 0);
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, 36, own, ap, 12, ssid, 8) == 0);
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, 26, own, ap, 12, NULL, 0) == 0);
  KVR_TEST_CHECK(kvrBuildNeighborReq(tx, sizeof(tx), own, ap, 12, NULL, 4) == 0);
  KVR_TEST_CHECK(kvrBuildNeighborReq(NULL, sizeof(tx), own, ap, 12, NULL, 0) == 0);

  KVR_TEST_CHECK(kvrBuildBtmQuery(tx, sizeof(tx), own, ap, 21, 1) == 28);
  KVR_TEST_CHECK(tx[0] == 0xd0 && tx[24] == WLAN_ACTION_WNM &&
                 tx[25] == WNM_BSS_TRANS_MGMT_QUERY && tx[26] == 21 && tx[27] == 1);
  KVR_TEST_CHECK(kvrBuildBtmQuery(tx, 27, own, ap, 21, 1) == 0);
  KVR_TEST_CHECK(kvrBuildBtmQuery(NULL, sizeof(tx), own, ap, 21, 1) == 0);

  const uint8_t target[6] = {0x02, 0x22, 0x33, 0x44, 0x55, 0x66};
  const uint8_t mcast[6] = {0x01, 0x22, 0x33, 0x44, 0x55, 0x66};
  const uint8_t zeroMac[6] = {0};
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 31, WNM_BSS_TM_ACCEPT, 0, target) == 35);
  KVR_TEST_CHECK(tx[0] == 0xd0 && tx[24] == WLAN_ACTION_WNM &&
                 tx[25] == WNM_BSS_TRANS_MGMT_RESP && tx[26] == 31 &&
                 tx[27] == 0 && tx[28] == 0 && !memcmp(tx + 29, target, 6));
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, 34, own, ap, 31, WNM_BSS_TM_ACCEPT, 0, target) == 0);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 31, WNM_BSS_TM_ACCEPT, 0, mcast) == 0);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 31, WNM_BSS_TM_ACCEPT, 0, zeroMac) == 0);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 32, WNM_BSS_TM_ACCEPT, 5, NULL) == 29);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 33, WNM_BSS_TM_REJECT_UNSPECIFIED, 0, target) == 29);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, sizeof(tx), own, ap, 34, WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES, 2, target) == 29);
  KVR_TEST_CHECK(tx[27] == WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES && tx[28] == 2);
  KVR_TEST_CHECK(kvrBuildBtmResponse(tx, 28, own, ap, 34, WNM_BSS_TM_REJECT_UNSPECIFIED, 0, NULL) == 0);

  // Neighbor preference subelement (ID 3, len 1) parsing vs non-1-byte ignored.
  uint8_t prefIe[16] = {0};
  kvrTestPutNeighbor(prefIe, 2, 115, 36);
  prefIe[13] = 3; prefIe[14] = 1; prefIe[15] = 200;
  KVR_TEST_CHECK(kvrParseNeighborIe(prefIe, 16, &ni) == 1 && ni.hasPreference && ni.preference == 200);
  prefIe[14] = 2;
  KVR_TEST_CHECK(kvrParseNeighborIe(prefIe, 16, &ni) == 1 && !ni.hasPreference);

  // Roam candidate scoring & exclusions.
  struct RoamCandidate cands[6] = {0};
  // 0: current AP (excluded despite high signal & pref)
  memcpy(cands[0].bssid, ap, 6); cands[0].channel = 36; cands[0].width = 80;
  cands[0].rssiDbm = -40; cands[0].hasSignal = true; cands[0].hasBtmPref = true; cands[0].btmPref = 255;
  // 1: multicast BSSID (excluded)
  memcpy(cands[1].bssid, mcast, 6); cands[1].channel = 36; cands[1].rssiDbm = -45; cands[1].hasSignal = true;
  // 2: BTM preference 0 (excluded)
  memcpy(cands[2].bssid, (const uint8_t[6]){2,1,1,1,1,2}, 6); cands[2].channel = 36;
  cands[2].rssiDbm = -50; cands[2].hasSignal = true; cands[2].hasBtmPref = true; cands[2].btmPref = 0;
  // 3: inconsistent candidate (excluded)
  memcpy(cands[3].bssid, (const uint8_t[6]){2,1,1,1,1,3}, 6); cands[3].channel = 36; cands[3].inconsistent = true;
  // 4: 2.4 GHz 20 MHz, -68 dBm, abridged BTM pref 80
  memcpy(cands[4].bssid, (const uint8_t[6]){2,1,1,1,1,4}, 6); cands[4].channel = 6; cands[4].width = 20;
  cands[4].rssiDbm = -68; cands[4].hasSignal = true; cands[4].fromBtm = true; cands[4].abridged = true;
  cands[4].hasBtmPref = true; cands[4].btmPref = 80;
  // 5: 5 GHz 80 MHz, -70 dBm, non-abridged preferred BTM pref 160 -> must win
  memcpy(cands[5].bssid, target, 6); cands[5].channel = 36; cands[5].width = 80;
  cands[5].rssiDbm = -70; cands[5].hasSignal = true; cands[5].fromBtm = true; cands[5].abridged = false;
  cands[5].preferred = true; cands[5].hasBtmPref = true; cands[5].btmPref = 160;
  int bestScore = 0;
  KVR_TEST_CHECK(kvrSelectRoamTarget(ap, NULL, 0, -78, &bestScore) == -1);
  KVR_TEST_CHECK(kvrSelectRoamTarget(ap, cands, 4, -78, &bestScore) == -1);
  KVR_TEST_CHECK(kvrSelectRoamTarget(ap, cands, 6, -78, &bestScore) == 5 && bestScore > 0);
  // Abridged vs non-abridged tiebreak with equal signal/band/width/pref.
  cands[4] = cands[5];
  memcpy(cands[4].bssid, (const uint8_t[6]){2,1,1,1,1,4}, 6);
  cands[4].abridged = true;
  int s4 = 0, s5 = 0;
  KVR_TEST_CHECK(kvrSelectRoamTarget(ap, &cands[4], 1, -78, &s4) == 0);
  KVR_TEST_CHECK(kvrSelectRoamTarget(ap, &cands[5], 1, -78, &s5) == 0);
  KVR_TEST_CHECK(s5 > s4);
  puts("PASS: kvr active 11k Req, 11v Query/Resp builders, preference subelem and roam candidate scoring");
  return 0;
}

#endif // T2U_KVR_H
