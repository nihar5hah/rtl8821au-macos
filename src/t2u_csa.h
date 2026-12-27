// Channel Switch Announcement (IE 37, Extended CSA IE 60, and Spectrum Mgmt Action cat 0 / action 4).
// Pure parsing and state math only: no libusb, no clock, no global state.
#ifndef T2U_CSA_H
#define T2U_CSA_H

struct StaCsa {
  bool pending;
  uint8_t mode, targetChannel, lastCount;
  unsigned width;
  int secondaryDir;
  uint64_t firstSeenMs, switchAtMs, lastSeenMs;
  unsigned events;
};

static bool staCsaQuiet(const struct StaCsa *csa) {
  return csa && csa->pending && csa->mode == 1;
}

static uint32_t staCsaCrc32(const uint8_t *p, size_t n) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (unsigned b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}

static bool staCsaCaptureChannel(unsigned ch) {
  static const uint8_t allowed[] = {1,2,3,4,5,6,7,8,9,10,11,12,13,
    36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165};
  for (unsigned i = 0; i < sizeof(allowed); i++) if (allowed[i] == ch) return true;
  return false;
}

// Cross-band CSA (2.4 <-> 5 GHz) and ch 14 are unsafe for a single-BSS STA session.
static bool staCsaChannelAllowed(unsigned current, unsigned target) {
  if (!staCsaCaptureChannel(target)) return false;
  if (current >= 1 && current <= 13) return target <= 13;
  if (current > 14) return target > 14;
  return false;
}

static bool staCsaExpired(const struct StaCsa *csa, uint64_t now) {
  if (!csa || !csa->pending) return false;
  if (now == UINT64_MAX || now < csa->lastSeenMs) return true;
  return now - csa->lastSeenMs > 3000u;
}

// Returns 1 for a valid IE 37 / Extended CSA IE 60, 0 when none is present,
// -1 for malformed, duplicate, conflicting, invalid-mode, or invalid-channel CSA IE.
// A truncated trailing TLV after complete TLVs stops the walk safely without looping.
static int staCsaParseIe(const uint8_t *ies, size_t len, uint8_t *mode, uint8_t *ch, uint8_t *count) {
  size_t p = 0;
  bool seen37 = false, seen60 = false;
  uint8_t outMode = 0, outCh = 0, outCount = 0;
  if (!ies) return 0;
  while (p < len) {
    if (len - p < 2) break;
    uint8_t id = ies[p], n = ies[p + 1];
    if ((size_t)n > len - p - 2) break;
    if (id == 37 || id == 60) {
      uint8_t m, target, cnt;
      if (id == 37) {
        if (n != 3 || seen37) return -1;
        seen37 = true;
        m = ies[p + 2]; target = ies[p + 3]; cnt = ies[p + 4];
      } else {
        if (n != 4 || seen60) return -1;
        seen60 = true;
        m = ies[p + 2];
        uint8_t opClass = ies[p + 3];
        target = ies[p + 4]; cnt = ies[p + 5];
        if (!opClass ||
            (opClass >= 81 && opClass <= 84 && target > 13) ||
            (opClass >= 115 && opClass <= 130 && target < 36)) return -1;
      }
      if (m > 1 || !staCsaCaptureChannel(target)) return -1;
      if (seen37 && seen60 && (m != outMode || target != outCh || cnt != outCount)) return -1;
      outMode = m; outCh = target; outCount = cnt;
    }
    p += (size_t)n + 2;
  }
  if (!seen37 && !seen60) return 0;
  if (mode) *mode = outMode;
  if (ch) *ch = outCh;
  if (count) *count = outCount;
  return 1;
}

// Beacon interval for CSA countdown (102 ms TU + margin). count=0 switches now.
static uint64_t staCsaDelayMs(uint8_t count) {
  return count == 0 ? 0 : (uint64_t)count * 102u + 20u;
}

// Records/updates a pending switch. Returns true when target changed (or new/expired session).
static bool staCsaObserve(struct StaCsa *csa, uint8_t mode, uint8_t ch, uint8_t count,
                          unsigned width, int secDir, uint64_t now) {
  if (!csa || mode > 1 || now == UINT64_MAX || !staCsaCaptureChannel(ch))
    return false;
  uint64_t delay = staCsaDelayMs(count);
  if (delay > 5000u) delay = 5000u;
  if (now > UINT64_MAX - delay) return false;
  bool changed = !csa->pending || csa->targetChannel != ch || staCsaExpired(csa, now);
  uint64_t proposed = now + delay;
  if (changed) {
    csa->firstSeenMs = now;
    csa->switchAtMs = proposed;
  } else if (count < csa->lastCount) {
    // Earlier countdown wins: pull switchAt earlier, never push it later.
    if (proposed < csa->switchAtMs) csa->switchAtMs = proposed;
  } else if (count > csa->lastCount) {
    // Postponement (count jumped up): accept later deadline, bounded to 5 s from now.
    csa->firstSeenMs = now;
    csa->switchAtMs = proposed;
  }
  // Same count on repeat beacon keeps existing switchAtMs so deadline never drifts.
  csa->pending = true;
  csa->mode = mode;
  csa->targetChannel = ch;
  csa->lastCount = count;
  csa->width = width;
  csa->secondaryDir = secDir;
  csa->lastSeenMs = now;
  return changed;
}

static bool staCsaDue(const struct StaCsa *csa, uint64_t now) {
  return csa && csa->pending && now != UINT64_MAX && now >= csa->switchAtMs;
}

// Unprotected Spectrum Management CSA Action frame WITH trailing 4-byte FCS.
// Minimum length is 24 (hdr) + 2 (cat/action) + 5 (IE 37) + 4 (FCS) = 35 bytes.
static bool staCsaValidAction(const uint8_t *frame, size_t length,
                              const uint8_t ownMac[6], const uint8_t apBssid[6],
                              bool pmfActive, const uint8_t **body, size_t *bodyLen) {
  static const uint8_t bcast[6] = {255,255,255,255,255,255};
  if (!frame || !ownMac || !apBssid || pmfActive || length < 35 || length > 4096) return false;
  if (frame[0] != 0xd0 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return false; // Reject DS/MoreFrag/Protected/Order; allow Retry (0x08).
  uint32_t fcs = (uint32_t)frame[length - 4] | ((uint32_t)frame[length - 3] << 8) |
                 ((uint32_t)frame[length - 2] << 16) | ((uint32_t)frame[length - 1] << 24);
  if (staCsaCrc32(frame, length - 4) != fcs) return false;
  if (memcmp(frame + 4, ownMac, 6) != 0 && memcmp(frame + 4, bcast, 6) != 0) return false;
  if (memcmp(frame + 10, apBssid, 6) != 0 || memcmp(frame + 16, apBssid, 6) != 0) return false;
  if (frame[24] != 0 || frame[25] != 4) return false;
  if (body) *body = frame + 26;
  if (bodyLen) *bodyLen = length - 26 - 4;
  return true;
}

static int csaSelftest(void) {
  if (staCsaCrc32((const uint8_t *)"123456789", 9) != 0xcbf43926u) return 1;
  const uint8_t goodIe[] = {1, 1, 0x82, 37, 3, 1, 100, 4, 2, 1, 36};
  uint8_t mode = 9, ch = 0, count = 0;
  if (staCsaParseIe(goodIe, sizeof(goodIe), &mode, &ch, &count) != 1 ||
      mode != 1 || ch != 100 || count != 4) return 1;
  // Extended CSA IE 60: standalone, matching IE 37, and conflicting/invalid cases.
  const uint8_t ecsaGood[] = {60, 4, 1, 115, 44, 3};
  const uint8_t bothMatch[] = {37, 3, 1, 44, 3, 60, 4, 1, 115, 44, 3};
  const uint8_t bothConflict[] = {37, 3, 0, 44, 3, 60, 4, 1, 115, 48, 3};
  const uint8_t ecsaBadLen[] = {60, 3, 0, 115, 44};
  const uint8_t ecsaDup[] = {60, 4, 0, 115, 44, 2, 60, 4, 0, 115, 44, 2};
  const uint8_t ecsaZeroClass[] = {60, 4, 0, 0, 44, 2};
  const uint8_t ecsaBandMismatch[] = {60, 4, 0, 81, 44, 2};
  const uint8_t ecsaBandMismatch5[] = {60, 4, 0, 115, 6, 2};
  if (staCsaParseIe(ecsaGood, sizeof(ecsaGood), &mode, &ch, &count) != 1 ||
      mode != 1 || ch != 44 || count != 3) return 1;
  if (staCsaParseIe(bothMatch, sizeof(bothMatch), &mode, &ch, &count) != 1 ||
      mode != 1 || ch != 44 || count != 3) return 1;
  if (staCsaParseIe(bothConflict, sizeof(bothConflict), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ecsaBadLen, sizeof(ecsaBadLen), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ecsaDup, sizeof(ecsaDup), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ecsaZeroClass, sizeof(ecsaZeroClass), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ecsaBandMismatch, sizeof(ecsaBandMismatch), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ecsaBandMismatch5, sizeof(ecsaBandMismatch5), NULL, NULL, NULL) != -1) return 1;
  const uint8_t badLen[] = {37, 2, 0, 36};
  const uint8_t dup[] = {37, 3, 0, 36, 1, 37, 3, 0, 40, 1};
  const uint8_t unkMode[] = {37, 3, 2, 36, 1};
  const uint8_t ch14[] = {37, 3, 0, 14, 1};
  if (staCsaParseIe(badLen, sizeof(badLen), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(dup, sizeof(dup), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(unkMode, sizeof(unkMode), NULL, NULL, NULL) != -1 ||
      staCsaParseIe(ch14, sizeof(ch14), NULL, NULL, NULL) != -1) return 1;
  const uint8_t tail[] = {0, 3, 'a', 'b', 'c', 3, 10};
  if (staCsaParseIe(tail, sizeof(tail), NULL, NULL, NULL) != 0) return 1;
  if (!staCsaChannelAllowed(36, 52) || staCsaChannelAllowed(36, 6) ||
      !staCsaChannelAllowed(6, 11) || staCsaChannelAllowed(6, 36) ||
      staCsaChannelAllowed(36, 14)) return 1;

  struct StaCsa csa = {0};
  uint64_t t0 = 100000;
  if (staCsaQuiet(&csa)) return 1;
  if (!staCsaObserve(&csa, 0, 44, 4, 20, 0, t0)) return 1;
  if (staCsaQuiet(&csa)) return 1;
  uint64_t expected = t0 + 4 * 102 + 20;
  if (!csa.pending || csa.targetChannel != 44 || csa.switchAtMs != expected ||
      staCsaDue(&csa, expected - 1) || !staCsaDue(&csa, expected)) return 1;
  if (staCsaObserve(&csa, 1, 44, 4, 20, 0, t0 + 50) || csa.switchAtMs != expected ||
      !staCsaQuiet(&csa)) return 1;
  if (staCsaObserve(&csa, 0, 44, 1, 20, 0, t0 + 200) || csa.switchAtMs >= expected ||
      staCsaQuiet(&csa)) return 1;
  uint64_t pulled = csa.switchAtMs;
  if (staCsaObserve(&csa, 0, 44, 200, 20, 0, t0 + 250) ||
      csa.switchAtMs <= pulled || csa.switchAtMs > t0 + 250 + 5000) return 1;
  if (!staCsaObserve(&csa, 0, 48, 1, 20, 0, t0 + 300)) return 1;
  if (staCsaExpired(&csa, t0 + 300 + 3000) || !staCsaExpired(&csa, t0 + 300 + 3001)) return 1;
  struct StaCsa imm = {0};
  if (staCsaObserve(&imm, 1, 36, 0, 20, 0, t0) != true || !staCsaDue(&imm, t0) ||
      !staCsaQuiet(&imm)) return 1;
  if (staCsaObserve(&imm, 0, 36, 4, 20, 0, UINT64_MAX - 10)) return 1;

  uint8_t f[40] = {0xd0};
  const uint8_t own[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0, 0, 0, 0, 2};
  memcpy(f + 4, own, 6); memcpy(f + 10, ap, 6); memcpy(f + 16, ap, 6);
  f[24] = 0; f[25] = 4; f[26] = 37; f[27] = 3; f[28] = 0; f[29] = 44; f[30] = 2;
  uint32_t fcrc = staCsaCrc32(f, 31);
  memcpy(f + 31, &fcrc, 4);
  const uint8_t *body = NULL; size_t bodyLen = 0;
  if (!staCsaValidAction(f, 35, own, ap, false, &body, &bodyLen) || bodyLen != 5 ||
      staCsaParseIe(body, bodyLen, &mode, &ch, &count) != 1 || ch != 44 || count != 2) return 1;
  if (staCsaValidAction(f, 29, own, ap, false, NULL, NULL) ||
      staCsaValidAction(f, 34, own, ap, false, NULL, NULL) ||
      staCsaValidAction(f, 35, own, ap, true, NULL, NULL)) return 1;
  // Action frame carrying Extended CSA IE 60.
  f[26] = 60; f[27] = 4; f[28] = 1; f[29] = 115; f[30] = 48; f[31] = 0;
  fcrc = staCsaCrc32(f, 32); memcpy(f + 32, &fcrc, 4);
  if (!staCsaValidAction(f, 36, own, ap, false, &body, &bodyLen) || bodyLen != 6 ||
      staCsaParseIe(body, bodyLen, &mode, &ch, &count) != 1 ||
      mode != 1 || ch != 48 || count != 0) return 1;
  // Retry bit (0x08) must be accepted; DS/MoreFrag/Protected/Order (0xc7) must be rejected.
  f[1] = 0x08; fcrc = staCsaCrc32(f, 32); memcpy(f + 32, &fcrc, 4);
  if (!staCsaValidAction(f, 36, own, ap, false, &body, &bodyLen)) return 1;
  {
    static const uint8_t badFc1[] = {0x01, 0x02, 0x04, 0x40, 0x80};
    for (unsigned i = 0; i < sizeof(badFc1); i++) {
      f[1] = badFc1[i]; fcrc = staCsaCrc32(f, 32); memcpy(f + 32, &fcrc, 4);
      if (staCsaValidAction(f, 36, own, ap, false, NULL, NULL)) return 1;
    }
    f[1] = 0;
  }
  f[4] = 9; uint32_t fc2 = staCsaCrc32(f, 32); memcpy(f + 32, &fc2, 4);
  if (staCsaValidAction(f, 36, own, ap, false, NULL, NULL)) return 1;
  return 0;
}
#endif
