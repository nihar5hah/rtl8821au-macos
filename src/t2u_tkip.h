// Strictly opt-in legacy WPA1-TKIP support (IEEE 802.11-2020 §12.5.2).
// Included by src/t2u.c:
//   1. Immediately after struct WpaSession (core crypto, IE helpers, key install).
//   2. With T2U_TKIP_SELFTEST defined right after t2u_security.h (offline selftests).
// NEVER enabled automatically: requires explicit --wpa1 CLI opt-in.
#if !defined(T2U_TKIP_SELFTEST) && !defined(T2U_TKIP_CORE_H)
#define T2U_TKIP_CORE_H

#include "crypto/crypto.h"
#include "crypto/md5.h"

static uint32_t tkipRotl32(uint32_t x, unsigned n) {
  return (x << n) | (x >> (32u - n));
}

static uint32_t tkipRotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static uint16_t tkipRotr16(uint16_t x, unsigned n) {
  return (uint16_t)((x >> n) | (x << (16u - n)));
}

static void michaelBlock(uint32_t *l, uint32_t *r, uint32_t m) {
  *l ^= m;
  *r ^= tkipRotl32(*l, 17);
  *l += *r;
  *r ^= ((*l & 0x00ff00ffu) << 8) | ((*l & 0xff00ff00u) >> 8); // XSWAP
  *l += *r;
  *r ^= tkipRotl32(*l, 3);
  *l += *r;
  *r ^= tkipRotr32(*l, 2);
  *l += *r;
}

static void michaelFeedBytes(uint32_t *l, uint32_t *r, uint8_t buf[4], size_t *pos,
                             const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    buf[(*pos)++] = data[i];
    if (*pos == 4) {
      michaelBlock(l, r, WPA_GET_LE32(buf));
      *pos = 0;
    }
  }
}

static void michaelFinish(uint32_t *l, uint32_t *r, uint8_t buf[4], size_t *pos,
                          uint8_t out[8]) {
  static const uint8_t pad[8] = {0x5a, 0, 0, 0, 0, 0, 0, 0};
  // Append 0x5a, zero-pad to a 4-byte boundary, then process one zero word.
  size_t zeros = (4u - ((*pos + 1u) & 3u)) & 3u;
  michaelFeedBytes(l, r, buf, pos, pad, 1u + zeros + 4u);
  WPA_PUT_LE32(out, *l);
  WPA_PUT_LE32(out + 4, *r);
  forced_memzero(buf, 4);
  *l = 0;
  *r = 0;
}

// Raw Michael MIC over data[0..len-1] (IEEE 802.11-2020 §12.5.2.3).
static void michaelMic(const uint8_t key[8], const uint8_t *data, size_t len, uint8_t out[8]) {
  uint32_t l = WPA_GET_LE32(key);
  uint32_t r = WPA_GET_LE32(key + 4);
  uint8_t buf[4] = {0};
  size_t pos = 0;
  if (len) michaelFeedBytes(&l, &r, buf, &pos, data, len);
  michaelFinish(&l, &r, buf, &pos, out);
}

// Michael MIC over 802.11 MSDU pseudo-header (DA || SA || priority || 0x000000) || payload.
static void michaelMicFrame(const uint8_t key[8], const uint8_t da[6], const uint8_t sa[6],
                            uint8_t priority, const uint8_t *payload, size_t len, uint8_t out[8]) {
  uint32_t l = WPA_GET_LE32(key);
  uint32_t r = WPA_GET_LE32(key + 4);
  uint8_t hdr[16], buf[4] = {0};
  size_t pos = 0;
  memcpy(hdr, da, 6);
  memcpy(hdr + 6, sa, 6);
  hdr[12] = priority & 7u;
  hdr[13] = 0;
  hdr[14] = 0;
  hdr[15] = 0;
  michaelFeedBytes(&l, &r, buf, &pos, hdr, sizeof(hdr));
  if (len) michaelFeedBytes(&l, &r, buf, &pos, payload, len);
  michaelFinish(&l, &r, buf, &pos, out);
}

// Generate IEEE 802.11-2020 §12.5.2.1.1 TKIP 16-bit S-box from AES S-box over GF(2^8):
// Sbox[x] = (gf2(aes_sbox[x]) << 8) | (gf3(aes_sbox[x])).
static uint8_t tkipGfMul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (unsigned i = 0; i < 8; i++) {
    if (b & 1u) p ^= a;
    uint8_t hi = (uint8_t)(a & 0x80u);
    a = (uint8_t)(a << 1);
    if (hi) a ^= 0x1bu;
    b >>= 1;
  }
  return p;
}

static uint16_t tkipSbox[256];
static bool tkipSboxReady;

static void tkipSboxInit(void) {
  if (tkipSboxReady) return;
  for (unsigned x = 0; x < 256; x++) {
    uint8_t inv = 0;
    if (x) {
      inv = 1;
      for (unsigned i = 0; i < 254; i++) inv = tkipGfMul(inv, (uint8_t)x);
    }
    uint8_t s = inv;
    for (unsigned n = 1; n <= 4; n++) s ^= (uint8_t)((inv << n) | (inv >> (8u - n)));
    s ^= 0x63u;
    uint8_t g2 = tkipGfMul(s, 2u);
    uint8_t g3 = (uint8_t)(g2 ^ s);
    tkipSbox[x] = (uint16_t)(((uint16_t)g2 << 8) | g3);
  }
  tkipSboxReady = true;
}

static uint16_t tkipS16(uint16_t val) {
  tkipSboxInit();
  uint16_t lo = tkipSbox[val & 0xffu];
  uint16_t hi = tkipSbox[val >> 8];
  return (uint16_t)(lo ^ (uint16_t)((hi << 8) | (hi >> 8)));
}

// IEEE 802.11-2020 §12.5.2.1.2 TKIP Phase 1: 10-byte TTAK (5 x uint16_t LE).
static void tkipPhase1(uint16_t ttak[5], const uint8_t tk[16], const uint8_t ta[6], uint32_t iv32) {
  ttak[0] = (uint16_t)(iv32 & 0xffffu);
  ttak[1] = (uint16_t)(iv32 >> 16);
  ttak[2] = WPA_GET_LE16(ta);
  ttak[3] = WPA_GET_LE16(ta + 2);
  ttak[4] = WPA_GET_LE16(ta + 4);
  for (unsigned i = 0; i < 8; i++) {
    unsigned j = 2u * (i & 1u);
    ttak[0] = (uint16_t)(ttak[0] + tkipS16((uint16_t)(ttak[4] ^ WPA_GET_LE16(tk + j))));
    ttak[1] = (uint16_t)(ttak[1] + tkipS16((uint16_t)(ttak[0] ^ WPA_GET_LE16(tk + j + 4))));
    ttak[2] = (uint16_t)(ttak[2] + tkipS16((uint16_t)(ttak[1] ^ WPA_GET_LE16(tk + j + 8))));
    ttak[3] = (uint16_t)(ttak[3] + tkipS16((uint16_t)(ttak[2] ^ WPA_GET_LE16(tk + j + 12))));
    ttak[4] = (uint16_t)(ttak[4] + tkipS16((uint16_t)(ttak[3] ^ WPA_GET_LE16(tk + j))) + i);
  }
}

// IEEE 802.11-2020 §12.5.2.1.3 TKIP Phase 2: 16-byte per-packet RC4 WEP seed.
static void tkipPhase2(uint8_t rc4key[16], const uint8_t tk[16], const uint16_t ttak[5], uint16_t iv16) {
  uint16_t ppk[6];
  for (unsigned i = 0; i < 5; i++) ppk[i] = ttak[i];
  ppk[5] = (uint16_t)(ttak[4] + iv16);

  ppk[0] = (uint16_t)(ppk[0] + tkipS16((uint16_t)(ppk[5] ^ WPA_GET_LE16(tk + 0))));
  ppk[1] = (uint16_t)(ppk[1] + tkipS16((uint16_t)(ppk[0] ^ WPA_GET_LE16(tk + 2))));
  ppk[2] = (uint16_t)(ppk[2] + tkipS16((uint16_t)(ppk[1] ^ WPA_GET_LE16(tk + 4))));
  ppk[3] = (uint16_t)(ppk[3] + tkipS16((uint16_t)(ppk[2] ^ WPA_GET_LE16(tk + 6))));
  ppk[4] = (uint16_t)(ppk[4] + tkipS16((uint16_t)(ppk[3] ^ WPA_GET_LE16(tk + 8))));
  ppk[5] = (uint16_t)(ppk[5] + tkipS16((uint16_t)(ppk[4] ^ WPA_GET_LE16(tk + 10))));

  ppk[0] = (uint16_t)(ppk[0] + tkipRotr16((uint16_t)(ppk[5] ^ WPA_GET_LE16(tk + 12)), 1));
  ppk[1] = (uint16_t)(ppk[1] + tkipRotr16((uint16_t)(ppk[0] ^ WPA_GET_LE16(tk + 14)), 1));
  ppk[2] = (uint16_t)(ppk[2] + tkipRotr16(ppk[1], 1));
  ppk[3] = (uint16_t)(ppk[3] + tkipRotr16(ppk[2], 1));
  ppk[4] = (uint16_t)(ppk[4] + tkipRotr16(ppk[3], 1));
  ppk[5] = (uint16_t)(ppk[5] + tkipRotr16(ppk[4], 1));

  rc4key[0] = (uint8_t)(iv16 >> 8);
  rc4key[1] = (uint8_t)((rc4key[0] | 0x20u) & 0x7fu);
  rc4key[2] = (uint8_t)(iv16 & 0xffu);
  rc4key[3] = (uint8_t)(((ppk[5] ^ WPA_GET_LE16(tk)) >> 1) & 0xffu);
  for (unsigned i = 0; i < 6; i++) WPA_PUT_LE16(rc4key + 4 + 2u * i, ppk[i]);
  forced_memzero(ppk, sizeof(ppk));
}

// Standalone RC4 (skip=0) for WEP/TKIP MPDUs; always zeros state before return.
static void wepRc4(const uint8_t *key, size_t keyLen, uint8_t *data, size_t len) {
  uint8_t s[256];
  for (unsigned i = 0; i < 256; i++) s[i] = (uint8_t)i;
  unsigned j = 0;
  for (unsigned i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % keyLen]) & 0xffu;
    uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
  }
  unsigned x = 0;
  j = 0;
  for (size_t k = 0; k < len; k++) {
    x = (x + 1u) & 0xffu;
    j = (j + s[x]) & 0xffu;
    uint8_t t = s[x]; s[x] = s[j]; s[j] = t;
    data[k] ^= s[(s[x] + s[j]) & 0xffu];
  }
  forced_memzero(s, sizeof(s));
}

static void tkipRc4(const uint8_t key[16], uint8_t *data, size_t len) {
  wepRc4(key, 16u, data, len);
}

// IEEE 802.11-2020 §12.5.2.4 TKIP 60-second Michael MIC countermeasures lockout.
static uint64_t tkipCountermeasuresUntilMs;

static bool tkipCountermeasuresBlocked(uint64_t nowMs) {
  if (!tkipCountermeasuresUntilMs) return false;
  if (nowMs == UINT64_MAX) return true; // Fail closed on invalid clock.
  if (nowMs >= tkipCountermeasuresUntilMs) {
    tkipCountermeasuresUntilMs = 0;
    return false;
  }
  return true;
}

// Record a Michael MIC failure, send EAPOL-Key MIC Failure Report, and trigger
// 60s countermeasures (disconnect/deauth + lockout) on a second failure within 60,000 ms.
static bool tkipHandleMicFailure(struct WpaSession *w, bool pairwise, uint64_t nowMs) {
  if (!w || !w->wpa1 || w->state == WPA_DISCONNECTED) return false;
  if (w->sm) {
    if (!w->pendingLength) wpa_sm_key_request(w->sm, 1, pairwise ? 1 : 0);
    else w->tkipMicFailQueuedMask |= (uint8_t)(pairwise ? 2u : 1u);
  }
  if (w->tkipMicFailValid &&
      (nowMs == UINT64_MAX || nowMs < w->tkipMicFailMs || nowMs - w->tkipMicFailMs <= 60000u)) {
    uint64_t until = (nowMs == UINT64_MAX || nowMs > UINT64_MAX - 60000u)
                       ? UINT64_MAX : nowMs + 60000u;
    w->tkipCountermeasuresUntilMs = until;
    w->tkipCountermeasuresActive = true;
    tkipCountermeasuresUntilMs = until;
    w->tkipMicFailValid = false;
    w->tkipMicFailMs = 0;
    w->failure = SESSION_LINK_LOST;
    fputs("TKIP Michael MIC countermeasures triggered (2 failures within 60s); disconnecting and locking out for 60s\n", stderr);
    return true;
  }
  w->tkipMicFailMs = nowMs;
  w->tkipMicFailValid = true;
  fprintf(stderr, "TKIP Michael MIC failure (%s); EAPOL-Key MIC Failure Report queued\n",
          pairwise ? "unicast" : "group");
  return false;
}

// Strictly opt-in legacy WEP helpers (cryptographically broken; never auto-selected).
static int wepHexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static int wepParseKey(const char *input, uint8_t outKey[13], size_t *outLen) {
  if (!input || !outKey || !outLen) return -1;
  forced_memzero(outKey, 13);
  *outLen = 0;
  size_t n = strlen(input);
  if (n == 5 || n == 13) {
    memcpy(outKey, input, n);
    *outLen = n;
    return 0;
  }
  if (n == 10 || n == 26) {
    uint8_t tmp[13] = {0};
    for (size_t i = 0; i < n / 2; i++) {
      int hi = wepHexNibble(input[2 * i]);
      int lo = wepHexNibble(input[2 * i + 1]);
      if (hi < 0 || lo < 0) {
        forced_memzero(tmp, sizeof(tmp));
        return -1;
      }
      tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(outKey, tmp, n / 2);
    forced_memzero(tmp, sizeof(tmp));
    *outLen = n / 2;
    return 0;
  }
  return -1;
}

static bool wepSelectAp(const struct Beacon *ap) {
  return ap && ap->privacy && !ap->rsnLength && !ap->wpaIeLen;
}

static bool tkipConstEq(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

// Parse AP WPA1 Vendor IE (221, 00:50:f2:01) and select PSK + TKIP group + CCMP/TKIP pairwise.
static bool tkipSelectWpa1(const struct Beacon *ap, int *outPairwise, int *outGroup) {
  if (outPairwise) *outPairwise = 0;
  if (outGroup) *outGroup = 0;
  if (!ap || !ap->privacy || ap->wpaIeLen < 8 || ap->wpaIeLen > sizeof(ap->wpaIe)) return false;
  struct wpa_ie_data sec;
  if (wpa_parse_wpa_ie_wpa(ap->wpaIe, ap->wpaIeLen, &sec)) return false;
  if (sec.proto != WPA_PROTO_WPA || !(sec.key_mgmt & WPA_KEY_MGMT_PSK)) return false;
  if (!(sec.group_cipher & WPA_CIPHER_TKIP)) return false;
  int pairwise = (sec.pairwise_cipher & WPA_CIPHER_CCMP) ? WPA_CIPHER_CCMP :
                 (sec.pairwise_cipher & WPA_CIPHER_TKIP) ? WPA_CIPHER_TKIP : 0;
  if (!pairwise) return false;
  if (outPairwise) *outPairwise = pairwise;
  if (outGroup) *outGroup = WPA_CIPHER_TKIP;
  return true;
}

// Build AssocReq WPA1 Vendor IE (24 bytes: 221, 22, 00:50:f2:01, ver=1, group, pairwise, PSK).
static size_t buildAssocWpa1Ie(int pairwise, int group, uint8_t out[64]) {
  if (!out || (pairwise != WPA_CIPHER_TKIP && pairwise != WPA_CIPHER_CCMP) ||
      group != WPA_CIPHER_TKIP)
    return 0;
  static const uint8_t hdr[8] = {221, 22, 0x00, 0x50, 0xf2, 0x01, 0x01, 0x00};
  static const uint8_t tkip[4] = {0x00, 0x50, 0xf2, 0x02};
  static const uint8_t ccmp[4] = {0x00, 0x50, 0xf2, 0x04};
  static const uint8_t psk[4]  = {0x00, 0x50, 0xf2, 0x02};
  memcpy(out, hdr, sizeof(hdr));
  memcpy(out + 8, tkip, 4);
  WPA_PUT_LE16(out + 12, 1);
  memcpy(out + 14, pairwise == WPA_CIPHER_CCMP ? ccmp : tkip, 4);
  WPA_PUT_LE16(out + 18, 1);
  memcpy(out + 20, psk, 4);
  return 24;
}

// Install a 32-byte TKIP key (16B TK + 8B TX MIC + 8B RX MIC) in software only (never HW CAM).
static int tkipSetKey(struct WpaSession *w, enum wpa_alg alg, const uint8_t *address,
                      int index, const uint8_t *seq, size_t seqLength,
                      const uint8_t *key, size_t keyLength, enum key_flag flags) {
  static const uint8_t broadcast[6] = {255, 255, 255, 255, 255, 255};
  if (!w || !w->ap || !w->wpa1 || w->state == WPA_DISCONNECTED || (flags & KEY_FLAG_NEXT)) return -1;
  bool pairwise = (flags & KEY_FLAG_PAIRWISE) != 0;
  if ((pairwise && flags != KEY_FLAG_PAIRWISE_RX_TX) ||
      (!pairwise && (flags != KEY_FLAG_GROUP_RX || !address || memcmp(address, broadcast, 6))))
    return -1;
  if (alg != WPA_ALG_TKIP || keyLength != 32 || !key || index < 0 || index > 3 ||
      seqLength > 6 || (seqLength && !seq) ||
      (pairwise && (index != 0 || !address || memcmp(address, w->ap->bssid, 6))))
    return -1;
  if (pairwise ? (w->pairwiseCipher != WPA_CIPHER_TKIP) : (w->groupCipher != WPA_CIPHER_TKIP))
    return -1;
  unsigned slot = pairwise ? 4u : (unsigned)index;
  uint64_t now = 0;
  if (pairwise && w->keySet[slot]) {
    now = monotonicMs();
    bool invalidClock = now == UINT64_MAX || (w->previousPairwise.valid &&
                        now < w->previousPairwise.installedAt);
    bool rollback = w->previousPairwise.valid && !memcmp(w->previousPairwise.key, key, 16);
    (void)previousPairwiseAlive(w, now);
    if (invalidClock || rollback) return -1;
  }
  if (w->keySet[slot] && w->keyCipher[slot] == WPA_CIPHER_TKIP &&
      !memcmp(w->keys[slot], key, 16) &&
      !memcmp(w->tkipTxMic[slot], key + 16, 8) &&
      !memcmp(w->tkipRxMic[slot], key + 24, 8))
    return 0;
  if (pairwise && w->keySet[slot]) {
    forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
    memcpy(w->previousPairwise.key, w->keys[slot], 16);
    memcpy(w->previousPairwise.tkipRxMic, w->tkipRxMic[slot], 8);
    memcpy(w->previousPairwise.rxPn, w->rxPn[slot], sizeof(w->rxPn[slot]));
    w->previousPairwise.cipher = w->keyCipher[slot];
    w->previousPairwise.installedAt = now;
    w->previousPairwise.valid = true;
  }
  memcpy(w->keys[slot], key, 16);
  memcpy(w->tkipTxMic[slot], key + 16, 8);
  memcpy(w->tkipRxMic[slot], key + 24, 8);
  w->keyCipher[slot] = WPA_CIPHER_TKIP;
  uint64_t tsc = 0;
  for (unsigned i = 0; i < seqLength; i++) tsc |= (uint64_t)seq[i] << (8 * i);
  for (unsigned i = 0; i < 17; i++) w->rxPn[slot][i] = tsc;
  if (pairwise) w->txPn = 0;
  w->keySet[slot] = true;
  rxFragFlush(&w->rxFrag);
  w->keyInstalls++;
  if (pairwise) w->pairwiseInstalls++;
  return 0;
}

static size_t tkipEncryptWithSlot(struct WpaSession *w, unsigned slot, uint8_t keyId,
                                  const uint8_t a1[6], const uint8_t a2[6], const uint8_t a3[6],
                                  const uint8_t da[6], const uint8_t sa[6], uint8_t fc1,
                                  const uint8_t *payload, size_t length, int tid,
                                  uint8_t buffer[4096], uint64_t tsc) {
  if (!w || !w->ap || !payload || !buffer || slot > 4 || keyId > 3 || tid < -1 || tid > 7 ||
      !w->keySet[slot] || w->keyCipher[slot] != WPA_CIPHER_TKIP ||
      !length || length > 4000 || !tsc || tsc > UINT64_C(0xffffffffffff))
    return 0;
  memset(buffer, 0, 80);
  size_t header = tid < 0 ? 24u : 26u;
  uint8_t *frame = buffer + 40;
  frame[0] = tid < 0 ? 0x08 : 0x88;
  frame[1] = (uint8_t)(fc1 | 0x40u);
  uint16_t sequence = 0;
  if (tid >= 0) {
    sequence = w->txSeq[tid];
    w->txSeq[tid] = (uint16_t)((sequence + 1u) & 0xfffu);
    WPA_PUT_LE16(frame + 22, (uint16_t)(sequence << 4));
    frame[24] = (uint8_t)tid;
  }
  memcpy(frame + 4, a1, 6);
  memcpy(frame + 10, a2, 6);
  memcpy(frame + 16, a3, 6);

  uint8_t *iv = frame + header;
  iv[0] = (uint8_t)(tsc >> 8);
  iv[1] = (uint8_t)((iv[0] | 0x20u) & 0x7fu);
  iv[2] = (uint8_t)(tsc & 0xffu);
  iv[3] = (uint8_t)(((keyId & 3u) << 6) | 0x20u);
  iv[4] = (uint8_t)(tsc >> 16);
  iv[5] = (uint8_t)(tsc >> 24);
  iv[6] = (uint8_t)(tsc >> 32);
  iv[7] = (uint8_t)(tsc >> 40);

  uint8_t *body = iv + 8;
  memcpy(body, payload, length);
  uint8_t mic[8];
  michaelMicFrame(w->tkipTxMic[slot], da, sa, tid >= 0 ? (uint8_t)(tid & 7) : 0,
                  payload, length, mic);
  memcpy(body + length, mic, 8);
  uint32_t icv = (uint32_t)crc32(0, body, (uInt)(length + 8u));
  WPA_PUT_LE32(body + length + 8u, icv);

  uint16_t ttak[5];
  uint8_t rc4key[16];
  tkipPhase1(ttak, w->keys[slot], a2, (uint32_t)(tsc >> 16));
  tkipPhase2(rc4key, w->keys[slot], ttak, (uint16_t)(tsc & 0xffffu));
  tkipRc4(rc4key, body, length + 12u);
  forced_memzero(mic, sizeof(mic));
  forced_memzero(ttak, sizeof(ttak));
  forced_memzero(rc4key, sizeof(rc4key));

  size_t mpduLength = header + 8u + length + 12u;
  txDescriptor(buffer, mpduLength, w->ap->channel, tid < 0 ? 0 : tid);
  if (tid >= 0) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)sequence << 12);
    txChecksum(buffer);
  }
  return 40u + mpduLength;
}

// Encrypt a STA->AP ToDS MPDU using TKIP pairwise key (slot 4, SW crypto only).
static size_t tkipEncrypt(struct WpaSession *w, const uint8_t dest[6],
                          const uint8_t *payload, size_t length, int tid,
                          uint8_t buffer[4096]) {
  if (!w || !w->ap || !dest || !payload || !buffer || tid < -1 || tid > 7) return 0;
  bool eapol = length >= 12 && !memcmp(payload, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
    !memcmp(dest, w->ap->bssid, 6);
  if (!w->keySet[4] || w->keyCipher[4] != WPA_CIPHER_TKIP ||
      (w->state != WPA_COMPLETED &&
       !(eapol && (w->state == WPA_4WAY_HANDSHAKE || w->state == WPA_GROUP_HANDSHAKE))) ||
      !length || length > 4000 || (eapol && tid >= 0) ||
      w->txPn >= UINT64_C(0xffffffffffff))
    return 0;
  uint64_t tsc = ++w->txPn; // Never roll back on failure.
  size_t out = tkipEncryptWithSlot(w, 4u, 0u, w->ap->bssid, w->own, dest, dest, w->own,
                                   0x01u, payload, length, tid, buffer, tsc);
  if (!out) forced_memzero(buffer, 4096);
  return out;
}

// Decrypt and verify a FromDS TKIP MPDU (input retains 4-byte FCS).
// Enforces ExtIV layout, strict 48-bit monotonic TSC replay protection, ICV, and Michael MIC.
static size_t tkipDecrypt(struct WpaSession *w, const uint8_t *frame, size_t length,
                          uint8_t plain[4096]) {
  if (!w || !w->ap || !frame || !plain || length < 49 || (frame[1] & 0x47) != 0x42)
    return 0;
  uint64_t nowMs = monotonicMs();
  if (w->tkipCountermeasuresActive || tkipCountermeasuresBlocked(nowMs)) return 0;
  if (memcmp(frame + 10, w->ap->bssid, 6)) return 0;
  bool group = is_multicast_ether_addr(frame + 4);
  if (!group && memcmp(frame + 4, w->own, 6)) return 0;
  size_t header = dataHeaderLength(frame, length);
  if (!header || length <= header + 24u) return 0; // 8B ExtIV + 8B MIC + 4B ICV + 4B FCS.
  bool qos = frame[0] == 0x88;
  if (qos && (frame[24] & 0x80u)) return 0; // A-MSDU forbidden with TKIP.
  const uint8_t *iv = frame + header;
  if ((iv[3] & 0x3fu) != 0x20u || iv[1] != (uint8_t)((iv[0] | 0x20u) & 0x7fu)) return 0;
  unsigned keyId = iv[3] >> 6;
  if (!group && keyId != 0) return 0;
  unsigned slot = group ? keyId : 4u;
  if (!w->keySet[slot] || w->keyCipher[slot] != WPA_CIPHER_TKIP) return 0;
  unsigned tid = qos ? (frame[24] & 15u) : 16u;
  uint64_t tsc = (uint64_t)iv[2] | ((uint64_t)iv[0] << 8) | ((uint64_t)iv[4] << 16) |
                 ((uint64_t)iv[5] << 24) | ((uint64_t)iv[6] << 32) | ((uint64_t)iv[7] << 40);
  if (!tsc) return 0;
  size_t payloadLen = length - header - 24u;
  if (!payloadLen || payloadLen > 4084u) return 0;

  uint8_t scratch[4096], rc4key[16], calcMic[8], icvBytes[4];
  uint16_t ttak[5];
  size_t result = 0;
  bool primaryMicFailed = false;
  uint8_t prio = qos ? (uint8_t)(frame[24] & 7u) : 0;
  if (tsc > w->rxPn[slot][tid]) {
    memcpy(scratch, iv + 8, payloadLen + 12u);
    tkipPhase1(ttak, w->keys[slot], frame + 10, (uint32_t)(tsc >> 16));
    tkipPhase2(rc4key, w->keys[slot], ttak, (uint16_t)(tsc & 0xffffu));
    tkipRc4(rc4key, scratch, payloadLen + 12u);
    uint32_t calcIcv = (uint32_t)crc32(0, scratch, (uInt)(payloadLen + 8u));
    WPA_PUT_LE32(icvBytes, calcIcv);
    if (tkipConstEq(icvBytes, scratch + payloadLen + 8u, 4u)) {
      michaelMicFrame(w->tkipRxMic[slot], frame + 4, frame + 16, prio, scratch, payloadLen, calcMic);
      if (tkipConstEq(calcMic, scratch + payloadLen, 8u)) {
        w->rxPn[slot][tid] = tsc;
        if (!group) forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
        rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, (uint8_t)tid,
                         (uint16_t)(WPA_GET_LE16(frame + 22) >> 4));
        memcpy(plain, scratch, payloadLen);
        result = payloadLen;
        goto out;
      }
      primaryMicFailed = true;
    }
  }
  if (!group && previousPairwiseAlive(w, nowMs) &&
      w->previousPairwise.cipher == WPA_CIPHER_TKIP &&
      tsc > w->previousPairwise.rxPn[tid]) {
    memcpy(scratch, iv + 8, payloadLen + 12u);
    tkipPhase1(ttak, w->previousPairwise.key, frame + 10, (uint32_t)(tsc >> 16));
    tkipPhase2(rc4key, w->previousPairwise.key, ttak, (uint16_t)(tsc & 0xffffu));
    tkipRc4(rc4key, scratch, payloadLen + 12u);
    uint32_t calcIcv = (uint32_t)crc32(0, scratch, (uInt)(payloadLen + 8u));
    WPA_PUT_LE32(icvBytes, calcIcv);
    if (tkipConstEq(icvBytes, scratch + payloadLen + 8u, 4u)) {
      michaelMicFrame(w->previousPairwise.tkipRxMic, frame + 4, frame + 16, prio,
                      scratch, payloadLen, calcMic);
      if (tkipConstEq(calcMic, scratch + payloadLen, 8u)) {
        w->previousPairwise.rxPn[tid] = tsc;
        rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, (uint8_t)tid,
                         (uint16_t)(WPA_GET_LE16(frame + 22) >> 4));
        memcpy(plain, scratch, payloadLen);
        result = payloadLen;
        goto out;
      }
      primaryMicFailed = true;
    }
  }
  if (primaryMicFailed) (void)tkipHandleMicFailure(w, !group, nowMs);
out:
  forced_memzero(scratch, payloadLen + 12u);
  forced_memzero(ttak, sizeof(ttak));
  forced_memzero(rc4key, sizeof(rc4key));
  forced_memzero(calcMic, sizeof(calcMic));
  forced_memzero(icvBytes, sizeof(icvBytes));
  return result;
}

// SW-only legacy WEP encrypt: 24-bit IV + KeyID + RC4 + CRC-32 ICV (no HW CAM).
static size_t wepEncryptFrame(struct WpaSession *w, const uint8_t dest[6],
                              const uint8_t *payload, size_t length, int tid,
                              uint8_t buffer[4096]) {
  if (!w || !w->ap || !w->wep || (w->wepKeyLen != 5u && w->wepKeyLen != 13u) ||
      w->state != WPA_COMPLETED || !dest || !payload || !buffer ||
      tid < -1 || tid > 7 || !length || length > 4000u)
    return 0;
  memset(buffer, 0, 80);
  size_t header = tid < 0 ? 24u : 26u;
  uint8_t *frame = buffer + 40;
  frame[0] = tid < 0 ? 0x08 : 0x88;
  frame[1] = 0x41u; // ToDS + Protected
  uint16_t sequence = 0;
  if (tid >= 0) {
    sequence = w->txSeq[tid];
    w->txSeq[tid] = (uint16_t)((sequence + 1u) & 0xfffu);
    WPA_PUT_LE16(frame + 22, (uint16_t)(sequence << 4));
    frame[24] = (uint8_t)tid;
  }
  memcpy(frame + 4, w->ap->bssid, 6);
  memcpy(frame + 10, w->own, 6);
  memcpy(frame + 16, dest, 6);

  w->wepIv = (w->wepIv + 1u) & 0xffffffu;
  uint8_t *iv = frame + header;
  iv[0] = (uint8_t)(w->wepIv & 0xffu);
  iv[1] = (uint8_t)((w->wepIv >> 8) & 0xffu);
  iv[2] = (uint8_t)((w->wepIv >> 16) & 0xffu);
  iv[3] = (uint8_t)((w->wepKeyIndex & 3u) << 6); // ExtIV bit 5 stays 0.

  uint8_t *body = iv + 4;
  memcpy(body, payload, length);
  uint32_t icv = (uint32_t)crc32(0, body, (uInt)length);
  WPA_PUT_LE32(body + length, icv);

  uint8_t rc4Key[16] = {0};
  memcpy(rc4Key, iv, 3);
  memcpy(rc4Key + 3, w->wepKey, w->wepKeyLen);
  wepRc4(rc4Key, 3u + w->wepKeyLen, body, length + 4u);
  forced_memzero(rc4Key, sizeof(rc4Key));

  size_t mpduLength = header + 4u + length + 4u;
  txDescriptor(buffer, mpduLength, w->ap->channel, tid < 0 ? 0 : tid);
  if (tid >= 0) {
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)sequence << 12);
    txChecksum(buffer);
  }
  return 40u + mpduLength;
}

// SW-only legacy WEP decrypt (input retains 4-byte FCS); constant-time ICV check.
static size_t wepDecryptFrame(struct WpaSession *w, const uint8_t *frame, size_t length,
                              uint8_t plain[4096]) {
  if (!w || !w->ap || !w->wep || (w->wepKeyLen != 5u && w->wepKeyLen != 13u) ||
      w->state != WPA_COMPLETED || !frame || !plain || length < 37u ||
      (frame[1] & 0x47u) != 0x42u)
    return 0;
  if (memcmp(frame + 10, w->ap->bssid, 6)) return 0;
  bool group = is_multicast_ether_addr(frame + 4);
  if (!group && memcmp(frame + 4, w->own, 6)) return 0;
  size_t header = dataHeaderLength(frame, length);
  if (!header || length <= header + 12u) return 0; // 4B IV + 4B ICV + 4B FCS.
  bool qos = frame[0] == 0x88;
  if (qos && (frame[24] & 0x80u)) return 0; // A-MSDU forbidden with WEP.
  const uint8_t *iv = frame + header;
  if ((iv[3] & 0x3fu) != 0 || (iv[3] >> 6) != (w->wepKeyIndex & 3u)) return 0;
  size_t payloadLen = length - header - 12u;
  if (!payloadLen || payloadLen > 4084u) return 0;

  uint8_t scratch[4096], rc4Key[16] = {0}, icvBytes[4];
  size_t result = 0;
  memcpy(scratch, iv + 4, payloadLen + 4u);
  memcpy(rc4Key, iv, 3);
  memcpy(rc4Key + 3, w->wepKey, w->wepKeyLen);
  wepRc4(rc4Key, 3u + w->wepKeyLen, scratch, payloadLen + 4u);

  uint32_t calcIcv = (uint32_t)crc32(0, scratch, (uInt)payloadLen);
  WPA_PUT_LE32(icvBytes, calcIcv);
  if (!tkipConstEq(icvBytes, scratch + payloadLen, 4u)) goto out;

  uint8_t tid = qos ? (uint8_t)(frame[24] & 15u) : 16u;
  rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, tid,
                   (uint16_t)(WPA_GET_LE16(frame + 22) >> 4));
  memcpy(plain, scratch, payloadLen);
  result = payloadLen;
out:
  forced_memzero(scratch, payloadLen + 4u);
  forced_memzero(rc4Key, sizeof(rc4Key));
  forced_memzero(icvBytes, sizeof(icvBytes));
  return result;
}

#endif // !T2U_TKIP_SELFTEST && !T2U_TKIP_CORE_H

#if defined(T2U_TKIP_SELFTEST) && !defined(T2U_TKIP_SELFTEST_H)
#define T2U_TKIP_SELFTEST_H

static int tkipSelftest(void) {
#define TKIP_CHECK(cond) do { if (!(cond)) { fprintf(stderr, "tkipSelftest failed: %s\n", #cond); return 1; } } while (0)
  // 1. IEEE 802.11-2020 §12.5.2.1.1 S-box verification (indices 0..15, 255, and _S_(0x0100)).
  tkipSboxInit();
  static const uint16_t sbox0_15[16] = {
    0xc6a5, 0xf884, 0xee99, 0xf68d, 0xff0d, 0xd6bd, 0xdeb1, 0x9154,
    0x6050, 0x0203, 0xcea9, 0x567d, 0xe719, 0xb562, 0x4de6, 0xec9a
  };
  for (unsigned i = 0; i < 16; i++) TKIP_CHECK(tkipSbox[i] == sbox0_15[i]);
  TKIP_CHECK(tkipSbox[255] == 0x2c3a);
  TKIP_CHECK(tkipS16(0x0100u) == 0x425du);

  // 2. Official IEEE 802.11-02/020r0 chained Michael MIC test vectors.
  static const struct {
    uint8_t key[8];
    const char *msg;
    uint8_t expected[8];
  } micVecs[] = {
    {{0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, "",
     {0x82,0x92,0x5c,0x1c,0xa1,0xd1,0x30,0xb8}},
    {{0x82,0x92,0x5c,0x1c,0xa1,0xd1,0x30,0xb8}, "M",
     {0x43,0x47,0x21,0xca,0x40,0x63,0x9b,0x3f}},
    {{0x43,0x47,0x21,0xca,0x40,0x63,0x9b,0x3f}, "Mi",
     {0xe8,0xf9,0xbe,0xca,0xe9,0x7e,0x5d,0x29}},
    {{0xe8,0xf9,0xbe,0xca,0xe9,0x7e,0x5d,0x29}, "Mic",
     {0x90,0x03,0x8f,0xc6,0xcf,0x13,0xc1,0xdb}},
    {{0x90,0x03,0x8f,0xc6,0xcf,0x13,0xc1,0xdb}, "Mich",
     {0xd5,0x5e,0x10,0x05,0x10,0x12,0x89,0x86}},
    {{0xd5,0x5e,0x10,0x05,0x10,0x12,0x89,0x86}, "Michael",
     {0x0a,0x94,0x2b,0x12,0x4e,0xca,0xa5,0x46}},
  };
  for (unsigned i = 0; i < COUNT(micVecs); i++) {
    uint8_t got[8];
    michaelMic(micVecs[i].key, (const uint8_t *)micVecs[i].msg, strlen(micVecs[i].msg), got);
    TKIP_CHECK(!memcmp(got, micVecs[i].expected, 8));
  }

  // 3. TKIP Phase 1 (TTAK) & Phase 2 (16-byte RC4 WEP seed) cross-checked against Python ref.
  static const uint8_t tk1[16] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
  };
  static const uint8_t ta1[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
  static const uint16_t expTtak1[5] = {0x4a3b, 0xd7ca, 0xf5ae, 0x983a, 0xf4e6};
  static const uint8_t expRc4_1[16] = {
    0x00,0x20,0x01,0x95,0x35,0x3e,0x20,0x69,0x55,0x9b,0xdb,0x98,0xd8,0x56,0x3a,0xe6
  };
  uint16_t ttak[5];
  uint8_t rc4k[16];
  tkipPhase1(ttak, tk1, ta1, 0x00000001u);
  TKIP_CHECK(!memcmp(ttak, expTtak1, sizeof(ttak)));
  tkipPhase2(rc4k, tk1, ttak, 0x0001u);
  TKIP_CHECK(!memcmp(rc4k, expRc4_1, sizeof(rc4k)));

  static const uint8_t tk2[16] = {
    0x5a,0x49,0x59,0x10,0x43,0x0b,0xbe,0x78,0x33,0x1d,0x1e,0xa9,0x67,0x22,0x84,0x0f
  };
  static const uint8_t ta2[6] = {0x00,0x01,0x02,0x03,0x04,0x05};
  static const uint16_t expTtak2[5] = {0xb9c6, 0xc815, 0x00fb, 0x37af, 0xf437};
  static const uint8_t expRc4_2[16] = {
    0x9a,0x3a,0xbc,0x74,0xaf,0xd1,0x3f,0x8c,0x45,0x09,0x66,0x6d,0x59,0x0c,0xb3,0xfd
  };
  tkipPhase1(ttak, tk2, ta2, 0x12345678u);
  TKIP_CHECK(!memcmp(ttak, expTtak2, sizeof(ttak)));
  tkipPhase2(rc4k, tk2, ttak, 0x9abcu);
  TKIP_CHECK(!memcmp(rc4k, expRc4_2, sizeof(rc4k)));
  TKIP_CHECK(rc4k[0] == 0x9au && rc4k[1] == ((0x9au | 0x20u) & 0x7fu) && rc4k[2] == 0xbcu);

  // Verify wpa_supplicant rc4_skip() works without CONFIG_NO_RC4 (OpenSSL 3 legacy provider).
  uint8_t rc4Buf[16], rc4Orig[16];
  memcpy(rc4Buf, "WPA1-RC4-KeyData", 16);
  memcpy(rc4Orig, rc4Buf, sizeof(rc4Buf));
  uint8_t ek[32];
  for (unsigned i = 0; i < 32; i++) ek[i] = (uint8_t)(0x40 + i);
  TKIP_CHECK(rc4_skip(ek, sizeof(ek), 256, rc4Buf, sizeof(rc4Buf)) == 0);
  TKIP_CHECK(memcmp(rc4Buf, rc4Orig, sizeof(rc4Buf)) != 0);
  TKIP_CHECK(rc4_skip(ek, sizeof(ek), 256, rc4Buf, sizeof(rc4Buf)) == 0);
  TKIP_CHECK(!memcmp(rc4Buf, rc4Orig, sizeof(rc4Buf)));

  // 4. Full tkipEncrypt / tkipDecrypt round-trip (unicast non-QoS/QoS, group GTK, replay, tamper).
  const uint8_t bssid[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
  const uint8_t own[6]   = {0x02,0x00,0x00,0x00,0x00,0x02};
  const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  static const uint8_t ptk32[32] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27, // STA TX MIC (AP RX MIC)
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37  // STA RX MIC (AP TX MIC)
  };
  uint8_t apPtk32[32];
  memcpy(apPtk32, ptk32, 16);
  memcpy(apPtk32 + 16, ptk32 + 24, 8);
  memcpy(apPtk32 + 24, ptk32 + 16, 8);
  struct Beacon ap = {.bssid={0x02,0x00,0x00,0x00,0x00,0x01}, .ssid="LegacyNet", .ssidLength=9,
    .channel=6, .rates={0x82,0x84,0x8b,0x96,12,24,48,108}, .rateCount=8,
    .capability=0x11, .privacy=true};
  struct WpaSession sta = {.state=WPA_COMPLETED, .ap=&ap, .wpa1=true,
    .pairwiseCipher=WPA_CIPHER_TKIP, .groupCipher=WPA_CIPHER_TKIP};
  memcpy(sta.own, own, 6);
  struct WpaSession apSide = {.state=WPA_COMPLETED, .ap=&ap, .wpa1=true,
    .pairwiseCipher=WPA_CIPHER_TKIP, .groupCipher=WPA_CIPHER_TKIP};
  memcpy(apSide.own, bssid, 6);
  uint8_t zeroRsc[6] = {0};
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == 0);
  TKIP_CHECK(sta.camDirtyMask == 0 && !sta.hwCryptoActive);
  TKIP_CHECK(tkipSetKey(&apSide, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, apPtk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == 0);
  // Reject bad key lengths/flags/index/rollback.
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 16, KEY_FLAG_PAIRWISE_RX_TX) == -1);
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 1, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == -1);
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 1, zeroRsc, 6, ptk32, 32, KEY_FLAG_GROUP_RX) == -1);
  uint8_t ptkNew[32]; memcpy(ptkNew, ptk32, 32); ptkNew[0] ^= 0xff;
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptkNew, 32, KEY_FLAG_PAIRWISE_RX_TX) == 0);
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == -1);
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == -1);
  // Reset sta to original ptk32 cleanly.
  forced_memzero(&sta.previousPairwise, sizeof(sta.previousPairwise));
  sta.keySet[4] = false;
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == 0);
  // Rekey overlap: late frame under old key decrypts via previousPairwise.tkipRxMic.
  {
    uint8_t oldWire[4096], oldPlain[4096];
    const uint8_t ovPay[] = {0xaa,0xaa,3,0,0,0,8,0,0x45,0,0,28,9,8,7,6,5,4,3,2};
    size_t ovN = tkipEncryptWithSlot(&apSide, 4u, 0u, own, bssid, bssid, own, bssid,
                                     0x02u, ovPay, sizeof(ovPay), -1, oldWire, 42);
    size_t ovMpdu = ovN - 40;
    memmove(oldWire, oldWire + 40, ovMpdu);
    WPA_PUT_LE32(oldWire + ovMpdu, (uint32_t)crc32(0, oldWire, (uInt)ovMpdu));
    uint8_t rekeyPtk[32];
    memcpy(rekeyPtk, ptk32, 32);
    rekeyPtk[0] ^= 0x55; rekeyPtk[24] ^= 0xaa;
    TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, rekeyPtk, 32,
                          KEY_FLAG_PAIRWISE_RX_TX) == 0);
    TKIP_CHECK(sta.previousPairwise.valid && sta.previousPairwise.cipher == WPA_CIPHER_TKIP);
    TKIP_CHECK(tkipDecrypt(&sta, oldWire, ovMpdu + 4, oldPlain) == sizeof(ovPay));
    TKIP_CHECK(!memcmp(oldPlain, ovPay, sizeof(ovPay)));
    TKIP_CHECK(tkipDecrypt(&sta, oldWire, ovMpdu + 4, oldPlain) == 0); // replay rejected
    // Restore original ptk32 cleanly.
    forced_memzero(&sta.previousPairwise, sizeof(sta.previousPairwise));
    sta.keySet[4] = false;
    TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, ptk32, 32, KEY_FLAG_PAIRWISE_RX_TX) == 0);
  }

  // Unicast STA TX (non-QoS) and AP->STA RX (non-QoS + QoS TID 0 and TID 5).
  static const uint8_t payload[] = {0xaa,0xaa,3,0,0,0,8,0,0x45,0,0,28,1,2,3,4,5,6,7,8};
  uint8_t txBuf[4096], wire[4096], plain[4096];
  size_t txLen = tkipEncrypt(&sta, bssid, payload, sizeof(payload), -1, txBuf);
  TKIP_CHECK(txLen == 40 + 24 + 8 + sizeof(payload) + 12 && sta.txPn == 1);
  // Verify TX desc SEC_TYPE == 0 (SW crypto only).
  TKIP_CHECK(((WPA_GET_LE32(txBuf + 4) >> 22) & 3u) == 0);
  // Verify ExtIV bytes for TSC=1, KeyID=0: {0x00, 0x20, 0x01, 0x20, 0, 0, 0, 0}.
  const uint8_t expIv1[8] = {0x00, 0x20, 0x01, 0x20, 0, 0, 0, 0};
  TKIP_CHECK(!memcmp(txBuf + 40 + 24, expIv1, 8));

  // Build FromDS AP->STA non-QoS frame (TSC=1), QoS TID0 (TSC=2), QoS TID5 (TSC=1).
  int tids[3] = {-1, 0, 5};
  uint64_t tscs[3] = {1, 2, 1};
  for (unsigned i = 0; i < 3; i++) {
    size_t n = tkipEncryptWithSlot(&apSide, 4u, 0u, own, bssid, bssid, own, bssid,
                                   0x02u, payload, sizeof(payload), tids[i], txBuf, tscs[i]);
    TKIP_CHECK(n > 40);
    size_t mpdu = n - 40;
    memcpy(wire, txBuf + 40, mpdu);
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    size_t hdr = tids[i] < 0 ? 24u : 26u;
    // Tamper ciphertext byte -> ICV fails, rxPn unchanged.
    wire[hdr + 8] ^= 0x01;
    memset(plain, 0xcc, sizeof(payload));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    TKIP_CHECK(sta.rxPn[4][tids[i] < 0 ? 16 : tids[i]] == 0);
    wire[hdr + 8] ^= 0x01;
    // Tamper ICV byte -> ICV fails, rxPn unchanged.
    wire[mpdu - 1] ^= 0x80;
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    wire[mpdu - 1] ^= 0x80;
    // Tamper ExtIV WEPSeed[1] / ExtIV bit / reserved bit / keyId.
    wire[hdr + 1] ^= 0x01;
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    wire[hdr + 1] ^= 0x01;
    wire[hdr + 3] ^= 0x20;
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    wire[hdr + 3] ^= 0x20;
    wire[hdr + 3] |= 0x40;
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    wire[hdr + 3] &= (uint8_t)~0x40;
    // Valid frame decrypts cleanly and advances rxPn only for that TID.
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == sizeof(payload));
    TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));
    TKIP_CHECK(sta.rxPn[4][tids[i] < 0 ? 16 : tids[i]] == tscs[i]);
    // Replay rejected.
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    // Truncated frames rejected.
    size_t minLen = mpdu + 4 < 49 ? mpdu + 4 : 49;
    for (size_t cut = 0; cut < minLen; cut++)
      TKIP_CHECK(tkipDecrypt(&sta, wire, cut, plain) == 0);
  }

  // Tampered Michael MIC with valid recomputed ICV (must fail MIC and NOT advance rxPn).
  {
    uint8_t badMicPayload[sizeof(payload)];
    memcpy(badMicPayload, payload, sizeof(payload));
    size_t n = tkipEncryptWithSlot(&apSide, 4u, 0u, own, bssid, bssid, own, bssid,
                                   0x02u, badMicPayload, sizeof(badMicPayload), -1, txBuf, 10);
    size_t mpdu = n - 40;
    // Decrypt body with same RC4 key, flip 1 byte of plaintext, recompute valid ICV, re-encrypt.
    uint16_t t[5]; uint8_t rk[16];
    tkipPhase1(t, ptk32, bssid, 0);
    tkipPhase2(rk, ptk32, t, 10);
    memcpy(wire, txBuf + 40, mpdu);
    tkipRc4(rk, wire + 32, sizeof(payload) + 12u);
    wire[32] ^= 0x01; // Flip plaintext byte without updating Michael MIC.
    WPA_PUT_LE32(wire + 32 + sizeof(payload) + 8u,
                 (uint32_t)crc32(0, wire + 32, (uInt)(sizeof(payload) + 8u)));
    tkipRc4(rk, wire + 32, sizeof(payload) + 12u);
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    memset(plain, 0xaa, sizeof(payload));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0);
    TKIP_CHECK(sta.rxPn[4][16] == 1);
    TKIP_CHECK(plain[0] == 0xaa);
  }

  // Lower out-of-order TSC rejected, A-MSDU bit rejected.
  {
    size_t n = tkipEncryptWithSlot(&apSide, 4u, 0u, own, bssid, bssid, own, bssid,
                                   0x02u, payload, sizeof(payload), 0, txBuf, 1);
    size_t mpdu = n - 40;
    memcpy(wire, txBuf + 40, mpdu);
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0); // TSC 1 < rxPn 2
    n = tkipEncryptWithSlot(&apSide, 4u, 0u, own, bssid, bssid, own, bssid,
                            0x02u, payload, sizeof(payload), 0, txBuf, 9);
    mpdu = n - 40;
    memcpy(wire, txBuf + 40, mpdu);
    wire[24] |= 0x80u;
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0); // A-MSDU rejected
  }

  // Group GTK (keyId 1 & 2) with broadcast DA and swapped MIC keys.
  static const uint8_t gtk32[32] = {
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
  };
  uint8_t apGtk32[32];
  memcpy(apGtk32, gtk32, 16);
  memcpy(apGtk32 + 16, gtk32 + 24, 8);
  memcpy(apGtk32 + 24, gtk32 + 16, 8);
  uint8_t rsc5[6] = {5, 0, 0, 0, 0, 0};
  TKIP_CHECK(tkipSetKey(&sta, WPA_ALG_TKIP, bcast, 2, rsc5, 6, gtk32, 32, KEY_FLAG_GROUP_RX) == 0);
  TKIP_CHECK(tkipSetKey(&apSide, WPA_ALG_TKIP, bcast, 2, rsc5, 6, apGtk32, 32, KEY_FLAG_GROUP_RX) == 0);
  TKIP_CHECK(sta.camDirtyMask == 0 && !sta.hwCryptoActive);
  {
    const uint8_t srcMac[6] = {0x02,0x99,0x88,0x77,0x66,0x55};
    size_t n = tkipEncryptWithSlot(&apSide, 2u, 2u, bcast, bssid, srcMac, bcast, srcMac,
                                   0x02u, payload, sizeof(payload), -1, txBuf, 5);
    size_t mpdu = n - 40;
    memcpy(wire, txBuf + 40, mpdu);
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0); // TSC 5 == RSC 5 rejected
    n = tkipEncryptWithSlot(&apSide, 2u, 2u, bcast, bssid, srcMac, bcast, srcMac,
                            0x02u, payload, sizeof(payload), -1, txBuf, 6);
    mpdu = n - 40;
    memcpy(wire, txBuf + 40, mpdu);
    WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == sizeof(payload));
    TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));
    TKIP_CHECK(sta.rxPn[2][16] == 6);
    TKIP_CHECK(tkipDecrypt(&sta, wire, mpdu + 4, plain) == 0); // Replay rejected
  }

  // 5. WPA1 IE decodeBeacon + opt-in guard (auto MUST refuse WPA1-only AP) + AssocReq IE + startWpa.
  struct SecurityConfig savedCfg = secCfg;
  uint8_t wpa1Beacon[128] = {0};
  wpa1Beacon[0] = 0x80;
  memcpy(wpa1Beacon + 4, bcast, 6);
  memcpy(wpa1Beacon + 10, bssid, 6);
  memcpy(wpa1Beacon + 16, bssid, 6);
  WPA_PUT_LE16(wpa1Beacon + 34, 0x0011); // ESS + Privacy
  size_t bp = 36;
  wpa1Beacon[bp++] = 0; wpa1Beacon[bp++] = 9; memcpy(wpa1Beacon + bp, "LegacyNet", 9); bp += 9;
  const uint8_t rates[] = {1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108};
  memcpy(wpa1Beacon + bp, rates, sizeof(rates)); bp += sizeof(rates);
  wpa1Beacon[bp++] = 3; wpa1Beacon[bp++] = 1; wpa1Beacon[bp++] = 6;
  uint8_t wpaIe[64];
  size_t wpaIeLen = buildAssocWpa1Ie(WPA_CIPHER_TKIP, WPA_CIPHER_TKIP, wpaIe);
  TKIP_CHECK(wpaIeLen == 24);
  memcpy(wpa1Beacon + bp, wpaIe, wpaIeLen); bp += wpaIeLen;
  WPA_PUT_LE32(wpa1Beacon + bp, (uint32_t)crc32(0, wpa1Beacon, (uInt)bp));
  struct Beacon parsed = {0};
  TKIP_CHECK(decodeBeacon(wpa1Beacon, bp + 4, &parsed) == 0);
  TKIP_CHECK(parsed.wpaIeLen == 24 && !memcmp(parsed.wpaIe, wpaIe, 24) && !parsed.rsnLength);

  // Auto mode MUST refuse WPA1-only AP!
  int akm = 0; unsigned mfp = 0; bool h2e = false;
  secCfg = (struct SecurityConfig){.hasPassphrase = true};
  TKIP_CHECK(!selectApSecurity(&parsed, &akm, &mfp, &h2e));
  TKIP_CHECK(!supportedTarget(&parsed));

  // Explicit --wpa1 accepts WPA1-PSK TKIP/TKIP and emits valid WPA1 IE in AssocReq.
  secCfg = (struct SecurityConfig){.wpa1Mode = true, .hasPassphrase = true};
  TKIP_CHECK(selectApSecurity(&parsed, &akm, &mfp, &h2e) && akm == WPA_KEY_MGMT_PSK && mfp == 0 && !h2e);
  TKIP_CHECK(supportedTarget(&parsed));
  uint8_t assocBuf[512];
  size_t assocLen = managementFrame(assocBuf, &parsed, own, 0);
  TKIP_CHECK(assocLen > 68);
  bool foundWpaIe = false, foundRsnIe = false;
  for (size_t p = 40 + 28; p + 2 <= assocLen;) {
    uint8_t id = assocBuf[p], n = assocBuf[p + 1];
    if (n > assocLen - p - 2) break;
    if (id == 48) foundRsnIe = true;
    if (id == 221 && n == 22 && !memcmp(assocBuf + p + 2, "\x00\x50\xf2\x01", 4)) {
      struct wpa_ie_data ieData;
      TKIP_CHECK(wpa_parse_wpa_ie_wpa(assocBuf + p, (size_t)n + 2, &ieData) == 0);
      TKIP_CHECK(ieData.proto == WPA_PROTO_WPA && ieData.pairwise_cipher == WPA_CIPHER_TKIP &&
                 ieData.group_cipher == WPA_CIPHER_TKIP && ieData.key_mgmt == WPA_KEY_MGMT_PSK);
      foundWpaIe = true;
    }
    p += (size_t)n + 2;
  }
  TKIP_CHECK(foundWpaIe && !foundRsnIe);

  // Also accept WPA1-PSK CCMP pairwise + TKIP group, reject WEP/EAP/PMF-required.
  uint8_t ccmpWpaIe[64];
  size_t ccmpWpaIeLen = buildAssocWpa1Ie(WPA_CIPHER_CCMP, WPA_CIPHER_TKIP, ccmpWpaIe);
  struct Beacon ccmpParsed = parsed;
  memcpy(ccmpParsed.wpaIe, ccmpWpaIe, ccmpWpaIeLen);
  ccmpParsed.wpaIeLen = (uint16_t)ccmpWpaIeLen;
  int selPw = 0, selGr = 0;
  TKIP_CHECK(tkipSelectWpa1(&ccmpParsed, &selPw, &selGr) &&
             selPw == WPA_CIPHER_CCMP && selGr == WPA_CIPHER_TKIP);
  secCfg.pmfMode = PMF_REQUIRED;
  TKIP_CHECK(!selectApSecurity(&parsed, &akm, &mfp, &h2e));
  secCfg.pmfMode = PMF_OPTIONAL;
  struct Beacon eapWpa1 = parsed;
  eapWpa1.wpaIe[23] = 0x01; // 802.1X AKM instead of PSK
  TKIP_CHECK(!selectApSecurity(&eapWpa1, &akm, &mfp, &h2e));
  struct Beacon wpa2Only = parsed;
  wpa2Only.wpaIeLen = 0;
  TKIP_CHECK(!selectApSecurity(&wpa2Only, &akm, &mfp, &h2e));

  // Verify startWpa configures wpa_sm with WPA_PROTO_WPA + TKIP cleanly.
  if (eloop_init() == 0) {
    uint8_t pmk[32]; memset(pmk, 0x77, sizeof(pmk));
    struct WpaSession ws = {0};
    TKIP_CHECK(startWpa(&ws, &parsed, own, pmk, 1000) == 0);
    TKIP_CHECK(ws.wpa1 && !ws.pmfActive && ws.pairwiseCipher == WPA_CIPHER_TKIP &&
               ws.groupCipher == WPA_CIPHER_TKIP && ws.sm != NULL);
    // End-to-end wpa_sm WPA1-TKIP 4-way handshake (M1->M2->M3->M4) + RC4-encrypted GTK M1/2.
    const uint8_t anonce[32] = {
      0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,
      0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x12
    };
    uint8_t m1[99] = {1, 3, 0, 95, EAPOL_KEY_TYPE_WPA};
    WPA_PUT_BE16(m1 + 5, WPA_KEY_INFO_TYPE_HMAC_MD5_RC4 | WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_ACK);
    WPA_PUT_BE16(m1 + 7, 32);
    m1[16] = 1; // replay = 1
    memcpy(m1 + 17, anonce, 32);
    ws.pendingLength = 0;
    TKIP_CHECK(wpa_sm_rx_eapol(ws.sm, bssid, m1, sizeof(m1), FRAME_NOT_ENCRYPTED) > 0);
    TKIP_CHECK(ws.state == WPA_4WAY_HANDSHAKE && ws.pendingLength >= 72 + 99);
    uint8_t snonce[32];
    memcpy(snonce, ws.pending + 72 + 17, 32);
    struct wpa_ptk ptk = {0};
    TKIP_CHECK(wpa_pmk_to_ptk(pmk, 32, "Pairwise key expansion", own, bssid, snonce, anonce,
                              &ptk, WPA_KEY_MGMT_PSK, WPA_CIPHER_TKIP, NULL, 0, 0) == 0);
    // Verify M2 carries a valid HMAC-MD5 MIC under ptk.kck.
    uint8_t m2Copy[256];
    size_t m2Len = ws.pendingLength - 72;
    TKIP_CHECK(m2Len <= sizeof(m2Copy));
    memcpy(m2Copy, ws.pending + 72, m2Len);
    uint8_t m2Mic[16], calcM2Mic[16];
    memcpy(m2Mic, m2Copy + 81, 16);
    memset(m2Copy + 81, 0, 16);
    TKIP_CHECK(hmac_md5(ptk.kck, 16, m2Copy, m2Len, calcM2Mic) == 0);
    TKIP_CHECK(!memcmp(m2Mic, calcM2Mic, 16));

    // Send M3 (HMAC-MD5 MIC, INSTALL|ACK|SECURE, unencrypted AP WPA1 IE).
    uint8_t m3[99 + 24] = {1, 3, 0, 95 + 24, EAPOL_KEY_TYPE_WPA};
    WPA_PUT_BE16(m3 + 5, WPA_KEY_INFO_TYPE_HMAC_MD5_RC4 | WPA_KEY_INFO_KEY_TYPE |
                         WPA_KEY_INFO_INSTALL | WPA_KEY_INFO_ACK | WPA_KEY_INFO_MIC |
                         WPA_KEY_INFO_SECURE);
    WPA_PUT_BE16(m3 + 7, 32);
    m3[16] = 2; // replay = 2
    memcpy(m3 + 17, anonce, 32);
    WPA_PUT_BE16(m3 + 97, 24);
    memcpy(m3 + 99, wpaIe, 24);
    TKIP_CHECK(hmac_md5(ptk.kck, 16, m3, sizeof(m3), m3 + 81) == 0);
    ws.pendingLength = 0;
    TKIP_CHECK(wpa_sm_rx_eapol(ws.sm, bssid, m3, sizeof(m3), FRAME_NOT_ENCRYPTED) > 0);
    TKIP_CHECK(ws.pairwiseInstalls == 1 && ws.keySet[4] && ws.keyCipher[4] == WPA_CIPHER_TKIP);
    TKIP_CHECK(ws.camDirtyMask == 0 && !ws.hwCryptoActive);
    // Supplicant swaps MIC keys: STA TX = ptk.tk[24..31], STA RX = ptk.tk[16..23].
    TKIP_CHECK(!memcmp(ws.keys[4], ptk.tk, 16));
    TKIP_CHECK(!memcmp(ws.tkipTxMic[4], ptk.tk + 24, 8));
    TKIP_CHECK(!memcmp(ws.tkipRxMic[4], ptk.tk + 16, 8));

    // Send Group Key M1/2 with RC4-skip-256 encrypted 32-byte GTK (key index 1, RSC=5).
    uint8_t gm1[99 + 32] = {1, 3, 0, 95 + 32, EAPOL_KEY_TYPE_WPA};
    WPA_PUT_BE16(gm1 + 5, WPA_KEY_INFO_TYPE_HMAC_MD5_RC4 | (1u << WPA_KEY_INFO_KEY_INDEX_SHIFT) |
                          WPA_KEY_INFO_ACK | WPA_KEY_INFO_MIC | WPA_KEY_INFO_SECURE);
    WPA_PUT_BE16(gm1 + 7, 32);
    gm1[16] = 3; // replay = 3
    for (unsigned i = 0; i < 16; i++) gm1[49 + i] = (uint8_t)(0x80 + i);
    gm1[65] = 5; // key_rsc = 5
    memcpy(gm1 + 99, apGtk32, 32);
    uint8_t ekGm[32];
    memcpy(ekGm, gm1 + 49, 16);
    memcpy(ekGm + 16, ptk.kek, 16);
    TKIP_CHECK(rc4_skip(ekGm, sizeof(ekGm), 256, gm1 + 99, 32) == 0);
    forced_memzero(ekGm, sizeof(ekGm));
    WPA_PUT_BE16(gm1 + 97, 32);
    TKIP_CHECK(hmac_md5(ptk.kck, 16, gm1, sizeof(gm1), gm1 + 81) == 0);
    ws.pendingLength = 0;
    TKIP_CHECK(wpa_sm_rx_eapol(ws.sm, bssid, gm1, sizeof(gm1), FRAME_NOT_ENCRYPTED) > 0);
    TKIP_CHECK(ws.state == WPA_COMPLETED && ws.keyInstalls == 2 &&
               ws.keySet[1] && ws.keyCipher[1] == WPA_CIPHER_TKIP);
    TKIP_CHECK(ws.camDirtyMask == 0 && !ws.hwCryptoActive);
    TKIP_CHECK(!memcmp(ws.keys[1], apGtk32, 16));
    TKIP_CHECK(!memcmp(ws.tkipRxMic[1], apGtk32 + 16, 8)); // AP TX MIC == STA RX MIC
    TKIP_CHECK(!memcmp(ws.tkipTxMic[1], apGtk32 + 24, 8));
    forced_memzero(&ptk, sizeof(ptk));

    // Verify ccmpEncrypt/ccmpDecrypt dispatch TKIP using keys installed by wpa_sm.
    size_t ctLen = ccmpEncrypt(&ws, bssid, payload, sizeof(payload), -1, txBuf);
    TKIP_CHECK(ctLen == 40 + 24 + 8 + sizeof(payload) + 12);
    struct WpaSession hsAp = {.state = WPA_COMPLETED, .ap = &ap, .wpa1 = true,
      .pairwiseCipher = WPA_CIPHER_TKIP, .groupCipher = WPA_CIPHER_TKIP};
    memcpy(hsAp.own, bssid, 6);
    uint8_t hsApPtk[32];
    memcpy(hsApPtk, ws.keys[4], 16);
    memcpy(hsApPtk + 16, ws.tkipRxMic[4], 8);
    memcpy(hsApPtk + 24, ws.tkipTxMic[4], 8);
    TKIP_CHECK(tkipSetKey(&hsAp, WPA_ALG_TKIP, bssid, 0, zeroRsc, 6, hsApPtk, 32,
                          KEY_FLAG_PAIRWISE_RX_TX) == 0);
    size_t apCtLen = tkipEncryptWithSlot(&hsAp, 4u, 0u, own, bssid, bssid, own, bssid,
                                         0x02u, payload, sizeof(payload), -1, txBuf, 1);
    size_t apMpdu = apCtLen - 40;
    memcpy(wire, txBuf + 40, apMpdu);
    WPA_PUT_LE32(wire + apMpdu, (uint32_t)crc32(0, wire, (uInt)apMpdu));
    TKIP_CHECK(ccmpDecrypt(&ws, wire, apMpdu + 4, plain) == sizeof(payload));
    TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));
    // Also verify broadcast GTK frame encrypted by AP at TSC=6 (> RSC=5) decrypts via ccmpDecrypt.
    TKIP_CHECK(tkipSetKey(&hsAp, WPA_ALG_TKIP, bcast, 1, rsc5, 6, apGtk32, 32,
                          KEY_FLAG_GROUP_RX) == 0);
    size_t gkLen = tkipEncryptWithSlot(&hsAp, 1u, 1u, bcast, bssid, bssid, bcast, bssid,
                                       0x02u, payload, sizeof(payload), -1, txBuf, 6);
    size_t gkMpdu = gkLen - 40;
    memcpy(wire, txBuf + 40, gkMpdu);
    WPA_PUT_LE32(wire + gkMpdu, (uint32_t)crc32(0, wire, (uInt)gkMpdu));
    TKIP_CHECK(ccmpDecrypt(&ws, wire, gkMpdu + 4, plain) == sizeof(payload));
    TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));

    // 6. TKIP 60-second Michael MIC countermeasures (IEEE 802.11-2020 §12.5.2.4).
    tkipCountermeasuresUntilMs = 0;
    ws.tkipMicFailValid = false; ws.tkipMicFailMs = 0;
    ws.tkipCountermeasuresActive = false; ws.tkipCountermeasuresUntilMs = 0;
    ws.pendingLength = 0;
    // Build a valid-ICV, bad-MIC unicast frame from AP at TSC=11 to trigger 1st failure via tkipDecrypt.
    size_t mLen = tkipEncryptWithSlot(&hsAp, 4u, 0u, own, bssid, bssid, own, bssid,
                                      0x02u, payload, sizeof(payload), -1, txBuf, 11);
    size_t mMpdu = mLen - 40;
    {
      uint16_t t[5]; uint8_t rk[16];
      tkipPhase1(t, ws.keys[4], bssid, 0);
      tkipPhase2(rk, ws.keys[4], t, 11);
      memcpy(wire, txBuf + 40, mMpdu);
      tkipRc4(rk, wire + 32, sizeof(payload) + 12u);
      wire[32] ^= 0x01; // Flip plaintext byte without updating Michael MIC.
      WPA_PUT_LE32(wire + 32 + sizeof(payload) + 8u,
                   (uint32_t)crc32(0, wire + 32, (uInt)(sizeof(payload) + 8u)));
      tkipRc4(rk, wire + 32, sizeof(payload) + 12u);
      WPA_PUT_LE32(wire + mMpdu, (uint32_t)crc32(0, wire, (uInt)mMpdu));
      forced_memzero(t, sizeof(t));
      forced_memzero(rk, sizeof(rk));
    }
    TKIP_CHECK(tkipDecrypt(&ws, wire, mMpdu + 4, plain) == 0);
    TKIP_CHECK(ws.tkipMicFailValid && !ws.tkipCountermeasuresActive &&
               ws.state == WPA_COMPLETED && !tkipCountermeasuresUntilMs);
    TKIP_CHECK(ws.pendingLength > 40 + 24 + 8 + 8 + 99);
    // Verify queued 1st EAPOL-Key MIC Failure Report (ERROR|REQUEST|SECURE|MIC|KEY_TYPE).
    {
      const uint8_t *piv = ws.pending + 40 + 24;
      uint64_t ptsc = (uint64_t)piv[2] | ((uint64_t)piv[0] << 8) | ((uint64_t)piv[4] << 16) |
                      ((uint64_t)piv[5] << 24) | ((uint64_t)piv[6] << 32) | ((uint64_t)piv[7] << 40);
      size_t pbody = ws.pendingLength - (40 + 24 + 8 + 12);
      uint8_t dec[512]; uint16_t t[5]; uint8_t rk[16];
      TKIP_CHECK(pbody <= sizeof(dec) && pbody >= 8 + 99);
      memcpy(dec, piv + 8, pbody);
      tkipPhase1(t, ws.keys[4], own, (uint32_t)(ptsc >> 16));
      tkipPhase2(rk, ws.keys[4], t, (uint16_t)(ptsc & 0xffffu));
      tkipRc4(rk, dec, pbody);
      uint16_t kinfo = WPA_GET_BE16(dec + 8 + 5);
      uint16_t reqBits = WPA_KEY_INFO_ERROR | WPA_KEY_INFO_REQUEST | WPA_KEY_INFO_SECURE |
                         WPA_KEY_INFO_MIC | WPA_KEY_INFO_KEY_TYPE;
      TKIP_CHECK(!memcmp(dec, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) && (kinfo & reqBits) == reqBits);
      forced_memzero(dec, sizeof(dec)); forced_memzero(t, sizeof(t)); forced_memzero(rk, sizeof(rk));
    }
    // Reset timestamp to deterministic base; failure > 60,000 ms later resets the window.
    uint64_t t0 = 100000u;
    ws.tkipMicFailMs = t0;
    ws.tkipMicFailValid = true;
    ws.pendingLength = 0;
    TKIP_CHECK(!tkipHandleMicFailure(&ws, false, t0 + 60001u));
    TKIP_CHECK(ws.tkipMicFailValid && ws.tkipMicFailMs == t0 + 60001u &&
               !ws.tkipCountermeasuresActive && ws.state == WPA_COMPLETED &&
               !tkipCountermeasuresUntilMs && ws.pendingLength > 40 + 24 + 8 + 8 + 99);
    // Verify group MIC Failure Report has ERROR|REQUEST|SECURE|MIC and KEY_TYPE cleared.
    {
      const uint8_t *piv = ws.pending + 40 + 24;
      uint64_t ptsc = (uint64_t)piv[2] | ((uint64_t)piv[0] << 8) | ((uint64_t)piv[4] << 16) |
                      ((uint64_t)piv[5] << 24) | ((uint64_t)piv[6] << 32) | ((uint64_t)piv[7] << 40);
      size_t pbody = ws.pendingLength - (40 + 24 + 8 + 12);
      uint8_t dec[512]; uint16_t t[5]; uint8_t rk[16];
      memcpy(dec, piv + 8, pbody);
      tkipPhase1(t, ws.keys[4], own, (uint32_t)(ptsc >> 16));
      tkipPhase2(rk, ws.keys[4], t, (uint16_t)(ptsc & 0xffffu));
      tkipRc4(rk, dec, pbody);
      uint16_t kinfo = WPA_GET_BE16(dec + 8 + 5);
      uint16_t grpBits = WPA_KEY_INFO_ERROR | WPA_KEY_INFO_REQUEST | WPA_KEY_INFO_SECURE | WPA_KEY_INFO_MIC;
      TKIP_CHECK((kinfo & grpBits) == grpBits && !(kinfo & WPA_KEY_INFO_KEY_TYPE));
      forced_memzero(dec, sizeof(dec)); forced_memzero(t, sizeof(t)); forced_memzero(rk, sizeof(rk));
    }
    // Second failure within 60,000 ms sends 2nd report, activates countermeasures & 60s lockout.
    ws.pendingLength = 0;
    TKIP_CHECK(tkipHandleMicFailure(&ws, true, t0 + 120001u));
    TKIP_CHECK(ws.tkipCountermeasuresActive && ws.pendingLength > 40 + 24 + 8 + 8 + 99);
    TKIP_CHECK(ws.tkipCountermeasuresUntilMs == t0 + 180001u &&
               tkipCountermeasuresUntilMs == t0 + 180001u);
    TKIP_CHECK(tkipCountermeasuresBlocked(t0 + 180000u));
    // Active countermeasures drop even valid TKIP frames.
    size_t validLate = tkipEncryptWithSlot(&hsAp, 4u, 0u, own, bssid, bssid, own, bssid,
                                           0x02u, payload, sizeof(payload), -1, txBuf, 99);
    memcpy(wire, txBuf + 40, validLate - 40);
    WPA_PUT_LE32(wire + (validLate - 40), (uint32_t)crc32(0, wire, (uInt)(validLate - 40)));
    TKIP_CHECK(tkipDecrypt(&ws, wire, validLate - 40 + 4, plain) == 0);
    stopWpa(&ws);
    // Re-association blocked during 60s lockout, then allowed after expiry.
    struct WpaSession blocked = {0};
    TKIP_CHECK(startWpa(&blocked, &parsed, own, pmk, t0 + 150000u) == -1);
    TKIP_CHECK(!tkipCountermeasuresBlocked(t0 + 180001u) && tkipCountermeasuresUntilMs == 0);
    tkipCountermeasuresUntilMs = 0;
    eloop_destroy();
  } else {
    secCfg = savedCfg;
    return 1;
  }

  // Verify mixed WPA1 (CCMP pairwise + TKIP group) dispatches unicast to CCMP and group to TKIP.
  {
    struct WpaSession mix = {.state = WPA_COMPLETED, .ap = &ccmpParsed, .wpa1 = true,
      .pairwiseCipher = WPA_CIPHER_CCMP, .groupCipher = WPA_CIPHER_TKIP};
    memcpy(mix.own, own, 6);
    uint8_t ccmpKey[16]; memset(ccmpKey, 0x55, sizeof(ccmpKey));
    TKIP_CHECK(wpaKey(&mix, -1, WPA_ALG_CCMP, bssid, 0, 1, zeroRsc, 6, ccmpKey, 16,
                      KEY_FLAG_PAIRWISE_RX_TX) == 0);
    TKIP_CHECK(wpaKey(&mix, -1, WPA_ALG_TKIP, bcast, 2, 0, zeroRsc, 6, gtk32, 32,
                      KEY_FLAG_GROUP_RX) == 0);
    TKIP_CHECK(mix.camDirtyMask == 0 && mix.keyCipher[4] == WPA_CIPHER_CCMP &&
               mix.keyCipher[2] == WPA_CIPHER_TKIP);
    const uint8_t srcMac[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
    size_t gn = tkipEncryptWithSlot(&apSide, 2u, 2u, bcast, bssid, srcMac, bcast, srcMac,
                                    0x02u, payload, sizeof(payload), -1, txBuf, 1);
    size_t gm = gn - 40;
    memcpy(wire, txBuf + 40, gm);
    WPA_PUT_LE32(wire + gm, (uint32_t)crc32(0, wire, (uInt)gm));
    TKIP_CHECK(ccmpDecrypt(&mix, wire, gm + 4, plain) == sizeof(payload));
    TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));
  }

  // 7. Strictly opt-in legacy WEP (WEP-40/WEP-104, auto refusal, tamper/ICV/truncation, secret wipe).
  {
    uint8_t wk[13]; size_t wkLen = 0;
    TKIP_CHECK(wepParseKey("abcde", wk, &wkLen) == 0 && wkLen == 5 && !memcmp(wk, "abcde", 5));
    TKIP_CHECK(wepParseKey("0123456789", wk, &wkLen) == 0 && wkLen == 5 &&
               wk[0] == 0x01 && wk[4] == 0x89);
    TKIP_CHECK(wepParseKey("AbCdEf0123", wk, &wkLen) == 0 && wkLen == 5 && wk[0] == 0xab);
    TKIP_CHECK(wepParseKey("1234567890abc", wk, &wkLen) == 0 && wkLen == 13);
    TKIP_CHECK(wepParseKey("00112233445566778899aabbcc", wk, &wkLen) == 0 && wkLen == 13 &&
               wk[0] == 0x00 && wk[12] == 0xcc);
    const char *badKeys[] = {"", "abcd", "abcdef", "012345678", "0123456789a",
                             "1234567890ab", "1234567890abcd", "012345678z",
                             "00112233445566778899aabbc", "00112233445566778899aabbccdd",
                             "00112233445566778899aabbgf"};
    for (unsigned i = 0; i < COUNT(badKeys); i++)
      TKIP_CHECK(wepParseKey(badKeys[i], wk, &wkLen) == -1);

    struct Beacon wepAp = {.bssid={0x02,0x00,0x00,0x00,0x00,0x11}, .ssid="WepOld", .ssidLength=6,
      .channel=6, .rates={0x82,0x84,0x8b,0x96,12,24,48,108}, .rateCount=8,
      .capability=0x11, .privacy=true};
    // Auto mode MUST refuse WEP-only AP.
    secCfg = (struct SecurityConfig){.hasPassphrase = true};
    TKIP_CHECK(!selectApSecurity(&wepAp, &akm, &mfp, &h2e));
    TKIP_CHECK(!supportedTarget(&wepAp));
    // Explicit --wep accepts WEP-only AP, rejects WPA1/WPA2/Open and PMF-required.
    secCfg = (struct SecurityConfig){.wepMode = true};
    TKIP_CHECK(wepParseKey("0123456789", secCfg.wepKey, &secCfg.wepKeyLen) == 0);
    TKIP_CHECK(selectApSecurity(&wepAp, &akm, &mfp, &h2e) && supportedTarget(&wepAp));
    TKIP_CHECK(!selectApSecurity(&parsed, &akm, &mfp, &h2e)); // WPA1 rejected
    struct Beacon openB = wepAp; openB.privacy = false;
    TKIP_CHECK(!selectApSecurity(&openB, &akm, &mfp, &h2e)); // Open rejected
    secCfg.pmfMode = PMF_REQUIRED;
    TKIP_CHECK(!selectApSecurity(&wepAp, &akm, &mfp, &h2e));
    secCfg.pmfMode = PMF_OPTIONAL;
    // AssocReq has NO RSN IE (48) and NO WPA1 IE (221, 00:50:f2:01).
    uint8_t wepAssoc[512];
    size_t wepAssocLen = managementFrame(wepAssoc, &wepAp, own, 0);
    TKIP_CHECK(wepAssocLen > 40 + 28);
    for (size_t p = 40 + 28; p + 2 <= wepAssocLen;) {
      uint8_t id = wepAssoc[p], n = wepAssoc[p + 1];
      if (n > wepAssocLen - p - 2) break;
      TKIP_CHECK(id != 48);
      TKIP_CHECK(!(id == 221 && n >= 4 && !memcmp(wepAssoc + p + 2, "\x00\x50\xf2\x01", 4)));
      p += (size_t)n + 2;
    }
    // Round-trip both WEP-40 (5B) and WEP-104 (13B).
    const char *wepKeys[2] = {"0123456789", "00112233445566778899aabbcc"};
    for (unsigned k = 0; k < 2; k++) {
      secCfg = (struct SecurityConfig){.wepMode = true, .wepKeyIndex = (uint8_t)k};
      TKIP_CHECK(wepParseKey(wepKeys[k], secCfg.wepKey, &secCfg.wepKeyLen) == 0);
      struct WpaSession wepSta = {0};
      TKIP_CHECK(startWpa(&wepSta, &wepAp, own, NULL, 1000) == 0);
      TKIP_CHECK(wepSta.wep && wepSta.state == WPA_COMPLETED && !wepSta.sm &&
                 !wepSta.rxHwDecrypted && !wepSta.hwCryptoActive);
      // Encrypt via ccmpEncrypt dispatch (SW only, SEC_TYPE=0, ExtIV=0).
      size_t encLen = ccmpEncrypt(&wepSta, wepAp.bssid, payload, sizeof(payload), -1, txBuf);
      TKIP_CHECK(encLen == 40 + 24 + 4 + sizeof(payload) + 4);
      TKIP_CHECK(((WPA_GET_LE32(txBuf + 4) >> 22) & 3u) == 0);
      TKIP_CHECK((txBuf[40 + 24 + 3] & 0x3fu) == 0 && (txBuf[40 + 24 + 3] >> 6) == k);
      // Flip to FromDS unicast with FCS and decrypt via ccmpDecrypt dispatch.
      size_t mpdu = encLen - 40;
      memcpy(wire, txBuf + 40, mpdu);
      wire[1] = 0x42u;
      memcpy(wire + 4, own, 6);
      memcpy(wire + 10, wepAp.bssid, 6);
      memcpy(wire + 16, wepAp.bssid, 6);
      WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
      TKIP_CHECK(ccmpDecrypt(&wepSta, wire, mpdu + 4, plain) == sizeof(payload));
      TKIP_CHECK(!memcmp(plain, payload, sizeof(payload)));
      // Tamper ciphertext -> ICV fails.
      wire[28] ^= 0x01;
      memset(plain, 0xdd, sizeof(payload));
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, mpdu + 4, plain) == 0 && plain[0] == 0xdd);
      wire[28] ^= 0x01;
      // Tamper ICV -> fails.
      wire[mpdu - 1] ^= 0x80;
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, mpdu + 4, plain) == 0);
      wire[mpdu - 1] ^= 0x80;
      // Tamper ExtIV bit & wrong KeyID -> fails.
      wire[27] |= 0x20;
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, mpdu + 4, plain) == 0);
      wire[27] &= (uint8_t)~0x20;
      wire[27] ^= 0x40;
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, mpdu + 4, plain) == 0);
      wire[27] ^= 0x40;
      // Truncated frames -> fail.
      for (size_t cut = 0; cut < 37; cut++)
        TKIP_CHECK(wepDecryptFrame(&wepSta, wire, cut, plain) == 0);
      // QoS + A-MSDU rejected; normal QoS + broadcast accepted.
      size_t qLen = wepEncryptFrame(&wepSta, wepAp.bssid, payload, sizeof(payload), 0, txBuf);
      size_t qMpdu = qLen - 40;
      memcpy(wire, txBuf + 40, qMpdu);
      wire[1] = 0x42u;
      memcpy(wire + 4, bcast, 6);
      memcpy(wire + 10, wepAp.bssid, 6);
      memcpy(wire + 16, wepAp.bssid, 6);
      WPA_PUT_LE32(wire + qMpdu, (uint32_t)crc32(0, wire, (uInt)qMpdu));
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, qMpdu + 4, plain) == sizeof(payload));
      wire[24] |= 0x80u;
      TKIP_CHECK(wepDecryptFrame(&wepSta, wire, qMpdu + 4, plain) == 0);
      // Secret wiping on disconnect.
      uint8_t z13[13] = {0};
      wpaState(&wepSta, WPA_DISCONNECTED);
      TKIP_CHECK(!memcmp(wepSta.wepKey, z13, 13) && !wepSta.wepKeyLen && !wepSta.wepIv && !wepSta.wepKeyIndex);
      stopWpa(&wepSta);
    }
    forced_memzero(wk, sizeof(wk));
  }

  secCfg = savedCfg;
#undef TKIP_CHECK
  puts("PASS: legacy WPA1-TKIP (Michael MIC vectors, Phase1/Phase2, RC4, replay/ICV/MIC/countermeasures) and opt-in WEP-40/104");
  return 0;
}

#endif // T2U_TKIP_SELFTEST && !T2U_TKIP_SELFTEST_H
