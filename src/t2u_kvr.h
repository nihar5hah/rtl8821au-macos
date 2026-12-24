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
  bool inconsistent;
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
  if ((opClass >= 1 && opClass <= 5) || (opClass >= 81 && opClass <= 84)) {
    *is24 = true;
    return true;
  }
  if (opClass >= 115 && opClass <= 130) {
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
  out->inconsistent = kvrNeighborInconsistent(out->opClass, out->channel);
  return 1;
}

// Parse unprotected Neighbor Report Response (category 5, action 5) IEs.
static bool kvrActionHeaderOk(const uint8_t *frame, size_t lengthWithFcs,
                              const uint8_t own[6], const uint8_t bssid[6],
                              uint8_t category, uint8_t action) {
  if (!frame || !own || !bssid || lengthWithFcs < 24 + 2 + 4) return false;
  if (frame[0] != 0xd0 || (frame[1] & 0x40)) return false;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, bssid, 6)) return false;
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
  return 0;
}

#endif // T2U_KVR_H
