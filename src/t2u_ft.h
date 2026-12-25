// IEEE 802.11r Fast BSS Transition (FT) IE parsing, caching, frame builders,
// and offline Over-the-Air Auth/Reassoc verification backed by wpa_supplicant's
// CONFIG_IEEE80211R state machine (rsn_supp/wpa_ft.c and common/wpa_common.c).
#ifndef T2U_FT_H
#define T2U_FT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "crypto/aes_wrap.h"
#include "rsn_supp/wpa.h"
#include "utils/common.h"

enum {
  FT_MDIE_BODY_LEN = 3,
  FT_MDIE_TLV_LEN = 5,
  FT_MAX_IES_LEN = 512,
  FT_MIN_RESP_FCS = 34
};

struct FtMdie {
  bool present;
  uint8_t mdid[MOBILITY_DOMAIN_ID_LEN];
  uint8_t ftCapab;
};

struct FtParsedIes {
  struct FtMdie mdie;
  bool hasFtie;
  uint16_t micControl;
  uint8_t elemCount;
  bool rsnxeUsed;
  uint8_t mic[32];
  size_t micLen;
  uint8_t anonce[WPA_NONCE_LEN];
  uint8_t snonce[WPA_NONCE_LEN];
  uint8_t r0khId[FT_R0KH_ID_MAX_LEN];
  size_t r0khIdLen;
  uint8_t r1khId[FT_R1KH_ID_LEN];
  bool hasR1khId;
  uint8_t rsn[257];
  size_t rsnLen;
  uint8_t rsnxe[18];
  size_t rsnxeLen;
};

// Volatile session-scoped mobility domain key cache; always cleared with forced_memzero.
struct FtCache {
  bool valid;
  int akm;
  uint8_t ssid[32];
  size_t ssidLen;
  uint8_t ownAddr[6];
  uint8_t mdid[MOBILITY_DOMAIN_ID_LEN];
  uint8_t ftCapab;
  uint8_t r0khId[FT_R0KH_ID_MAX_LEN];
  size_t r0khIdLen;
  uint8_t r1khId[FT_R1KH_ID_LEN];
  bool hasR1khId;
  uint8_t pmkR0[48];
  size_t pmkR0Len;
  uint8_t pmkR0Name[WPA_PMK_NAME_LEN];
  uint8_t pmkR1[48];
  size_t pmkR1Len;
  uint8_t pmkR1Name[WPA_PMK_NAME_LEN];
  uint8_t snonce[WPA_NONCE_LEN];
  uint8_t anonce[WPA_NONCE_LEN];
  struct wpa_ptk ptk;
  bool ptkValid;
  uint8_t currentAp[6];
  uint8_t targetAp[6];
  uint8_t pendingIes[FT_MAX_IES_LEN];
  size_t pendingIesLen;
};

static inline void ftCacheClear(struct FtCache *c) {
  if (c) forced_memzero(c, sizeof(*c));
}

static inline bool ftAkmSupported(int akm) {
  return akm == WPA_KEY_MGMT_FT_PSK ||
         akm == WPA_KEY_MGMT_FT_IEEE8021X ||
         akm == WPA_KEY_MGMT_FT_SAE;
}

static inline uint8_t ftAkmSuiteType(int akm) {
  if (akm == WPA_KEY_MGMT_FT_IEEE8021X) return 3;
  if (akm == WPA_KEY_MGMT_FT_PSK) return 4;
  if (akm == WPA_KEY_MGMT_FT_SAE) return 9;
  return 0;
}

static inline const char *ftAkmName(int akm) {
  if (akm == WPA_KEY_MGMT_FT_PSK) return "FT-PSK";
  if (akm == WPA_KEY_MGMT_FT_IEEE8021X) return "FT-802.1X";
  if (akm == WPA_KEY_MGMT_FT_SAE) return "FT-SAE";
  return "none";
}

static inline int ftSelectAkm(int keyMgmtMask, bool hasPassphrase, bool hasEap,
                              bool wpa3Mode, bool openMode, bool oweMode,
                              bool hasMdie, bool apMfpc, bool apMfpr,
                              uint8_t tdBitmap) {
  if (openMode || oweMode || !hasMdie) return 0;
  if (hasEap) {
    if (!(keyMgmtMask & WPA_KEY_MGMT_FT_IEEE8021X)) return 0;
    if ((tdBitmap & TRANSITION_DISABLE_WPA3_ENTERPRISE) && !apMfpc && !apMfpr)
      return 0;
    return WPA_KEY_MGMT_FT_IEEE8021X;
  }
  if (wpa3Mode) {
    if ((keyMgmtMask & WPA_KEY_MGMT_FT_SAE) && (apMfpc || apMfpr))
      return WPA_KEY_MGMT_FT_SAE;
    return 0;
  }
  if (!(tdBitmap & TRANSITION_DISABLE_WPA3_PERSONAL) &&
      (keyMgmtMask & WPA_KEY_MGMT_FT_PSK))
    return WPA_KEY_MGMT_FT_PSK;
  if ((keyMgmtMask & WPA_KEY_MGMT_FT_SAE) && hasPassphrase && (apMfpc || apMfpr))
    return WPA_KEY_MGMT_FT_SAE;
  return 0;
}

static inline size_t ftAppendMdie(uint8_t *out, size_t cap,
                                  const uint8_t mdid[MOBILITY_DOMAIN_ID_LEN],
                                  uint8_t ftCapab) {
  if (!out || !mdid || cap < FT_MDIE_TLV_LEN) return 0;
  out[0] = WLAN_EID_MOBILITY_DOMAIN;
  out[1] = FT_MDIE_BODY_LEN;
  memcpy(out + 2, mdid, MOBILITY_DOMAIN_ID_LEN);
  out[4] = ftCapab;
  return FT_MDIE_TLV_LEN;
}

// Parse Mobility Domain IE (IE 54, strictly 3-byte body: MDID[2] + FT Cap/Policy[1]).
// Returns 1 if found and valid, 0 if absent, -1 if malformed or duplicated.
static inline int ftParseMdie(const uint8_t *ies, size_t iesLen, struct FtMdie *out) {
  if (out) memset(out, 0, sizeof(*out));
  if (!ies && iesLen) return -1;
  if (!ies || !iesLen) return 0;
  bool found = false;
  for (size_t p = 0; p < iesLen;) {
    if (iesLen - p < 2) return -1;
    uint8_t id = ies[p], n = ies[p + 1];
    if (n > iesLen - p - 2) return -1;
    if (id == WLAN_EID_MOBILITY_DOMAIN) {
      if (found || n != FT_MDIE_BODY_LEN) return -1;
      found = true;
      if (out) {
        out->present = true;
        memcpy(out->mdid, ies + p + 2, MOBILITY_DOMAIN_ID_LEN);
        out->ftCapab = ies[p + 4];
      }
    }
    p += (size_t)n + 2;
  }
  return found ? 1 : 0;
}

// Parse MDIE (IE 54), FTIE (IE 55), RSNE (IE 48), and RSNXE (IE 244) using
// wpa_ft_parse_ies with strict TLV/duplicate/length guards.
// Returns 1 if MDIE or FTIE is present and valid, 0 if neither is present, -1 on error.
static inline int ftParseFtie(const uint8_t *ies, size_t iesLen, int keyMgmt,
                              struct FtParsedIes *out) {
  if (!out) return -1;
  memset(out, 0, sizeof(*out));
  if (!ies && iesLen) return -1;
  if (!ies || !iesLen) return 0;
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
  if (!seenMdie && !seenFtie) return 0;
  struct wpa_ft_ies parse;
  if (wpa_ft_parse_ies(ies, iesLen, &parse, keyMgmt, false) < 0) return -1;
  int rc = 1;
  if (parse.mdie) {
    if (parse.mdie_len != FT_MDIE_BODY_LEN) { rc = -1; goto done; }
    out->mdie.present = true;
    memcpy(out->mdie.mdid, parse.mdie, MOBILITY_DOMAIN_ID_LEN);
    out->mdie.ftCapab = parse.mdie[2];
  }
  if (parse.ftie) {
    if (parse.ftie_len < 2 || !parse.fte_anonce || !parse.fte_snonce ||
        parse.fte_mic_len > sizeof(out->mic)) { rc = -1; goto done; }
    out->hasFtie = true;
    out->micControl = WPA_GET_LE16(parse.ftie);
    out->elemCount = (uint8_t)parse.fte_elem_count;
    out->rsnxeUsed = parse.fte_rsnxe_used;
    if (parse.fte_mic && parse.fte_mic_len) {
      memcpy(out->mic, parse.fte_mic, parse.fte_mic_len);
      out->micLen = parse.fte_mic_len;
    }
    memcpy(out->anonce, parse.fte_anonce, WPA_NONCE_LEN);
    memcpy(out->snonce, parse.fte_snonce, WPA_NONCE_LEN);
    if (parse.r0kh_id) {
      if (!parse.r0kh_id_len || parse.r0kh_id_len > FT_R0KH_ID_MAX_LEN) {
        rc = -1; goto done;
      }
      memcpy(out->r0khId, parse.r0kh_id, parse.r0kh_id_len);
      out->r0khIdLen = parse.r0kh_id_len;
    }
    if (parse.r1kh_id) {
      memcpy(out->r1khId, parse.r1kh_id, FT_R1KH_ID_LEN);
      out->hasR1khId = true;
    }
  }
  if (parse.rsn && parse.rsn >= ies + 2 && parse.rsn_len + 2 <= sizeof(out->rsn)) {
    memcpy(out->rsn, parse.rsn - 2, parse.rsn_len + 2);
    out->rsnLen = parse.rsn_len + 2;
  }
  if (parse.rsnxe && parse.rsnxe >= ies + 2 && parse.rsnxe_len + 2 <= sizeof(out->rsnxe)) {
    memcpy(out->rsnxe, parse.rsnxe - 2, parse.rsnxe_len + 2);
    out->rsnxeLen = parse.rsnxe_len + 2;
  }
done:
  wpa_ft_parse_ies_free(&parse);
  if (rc < 0) memset(out, 0, sizeof(*out));
  return rc;
}

// Build AssocReq RSN IE for FT AKMs (FT-802.1X=3, FT-PSK=4, FT-SAE=9).
static inline size_t ftBuildRsnIe(int akm, unsigned mfp, const uint8_t *pmkid,
                                  bool h2e, uint8_t out[64],
                                  uint8_t rsnxeOut[8], size_t *rsnxeLen) {
  if (rsnxeLen) *rsnxeLen = 0;
  uint8_t akmType = ftAkmSuiteType(akm);
  if (!out || !akmType) return 0;
  uint16_t caps = 0;
  if (mfp == 2) caps = WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR;
  else if (mfp == 1) caps = WPA_CAPABILITY_MFPC;
  size_t pos = 0;
  out[pos++] = WLAN_EID_RSN;
  out[pos++] = 0;
  WPA_PUT_LE16(out + pos, 1); pos += 2;
  static const uint8_t ccmp[4] = {0x00, 0x0f, 0xac, 0x04};
  static const uint8_t bip[4]  = {0x00, 0x0f, 0xac, 0x06};
  memcpy(out + pos, ccmp, 4); pos += 4;
  WPA_PUT_LE16(out + pos, 1); pos += 2;
  memcpy(out + pos, ccmp, 4); pos += 4;
  WPA_PUT_LE16(out + pos, 1); pos += 2;
  out[pos++] = 0x00; out[pos++] = 0x0f; out[pos++] = 0xac; out[pos++] = akmType;
  WPA_PUT_LE16(out + pos, caps); pos += 2;
  if (pmkid) {
    WPA_PUT_LE16(out + pos, 1); pos += 2;
    memcpy(out + pos, pmkid, PMKID_LEN); pos += PMKID_LEN;
  } else if (mfp) {
    WPA_PUT_LE16(out + pos, 0); pos += 2;
  }
  if (mfp) {
    memcpy(out + pos, bip, 4); pos += 4;
  }
  out[1] = (uint8_t)(pos - 2);
  if (rsnxeOut && rsnxeLen && akm == WPA_KEY_MGMT_FT_SAE && h2e) {
    rsnxeOut[0] = WLAN_EID_RSNX;
    rsnxeOut[1] = 1;
    rsnxeOut[2] = 0x20;
    *rsnxeLen = 3;
  }
  return pos;
}

// Derive and cache PMK-R0 (+ PMK-R1 when R1KH-ID is present) after initial MD association.
static inline int ftCacheDeriveInitial(struct FtCache *c, const uint8_t *xxkey,
                                       size_t xxkeyLen, const uint8_t *ssid,
                                       size_t ssidLen, const uint8_t own[6],
                                       const uint8_t currentAp[6], int akm,
                                       const uint8_t *assocRespIes,
                                       size_t assocRespIesLen) {
  if (!c || !xxkey || !xxkeyLen || !ssid || !ssidLen || ssidLen > 32 ||
      !own || !currentAp || !ftAkmSupported(akm) || !assocRespIes || !assocRespIesLen)
    return -1;
  struct FtParsedIes parsed;
  if (ftParseFtie(assocRespIes, assocRespIesLen, akm, &parsed) != 1 ||
      !parsed.mdie.present || !parsed.hasFtie || !parsed.r0khIdLen)
    return -1;
  ftCacheClear(c);
  c->akm = akm;
  memcpy(c->ssid, ssid, ssidLen);
  c->ssidLen = ssidLen;
  memcpy(c->ownAddr, own, 6);
  memcpy(c->currentAp, currentAp, 6);
  memcpy(c->mdid, parsed.mdie.mdid, MOBILITY_DOMAIN_ID_LEN);
  c->ftCapab = parsed.mdie.ftCapab;
  memcpy(c->r0khId, parsed.r0khId, parsed.r0khIdLen);
  c->r0khIdLen = parsed.r0khIdLen;
  c->pmkR0Len = wpa_key_mgmt_sha384(akm) ? 48 : 32;
  if (wpa_derive_pmk_r0(xxkey, xxkeyLen, ssid, ssidLen, c->mdid,
                        c->r0khId, c->r0khIdLen, own,
                        c->pmkR0, c->pmkR0Name, akm) < 0) {
    ftCacheClear(c);
    return -1;
  }
  if (parsed.hasR1khId) {
    memcpy(c->r1khId, parsed.r1khId, FT_R1KH_ID_LEN);
    c->hasR1khId = true;
    c->pmkR1Len = c->pmkR0Len;
    if (wpa_derive_pmk_r1(c->pmkR0, c->pmkR0Len, c->pmkR0Name,
                          c->r1khId, own, c->pmkR1, c->pmkR1Name) < 0) {
      ftCacheClear(c);
      return -1;
    }
  }
  c->valid = true;
  return 0;
}

static inline size_t ftBuildAuthReqMpdu(uint8_t *out, size_t cap,
                                        const uint8_t own[6],
                                        const uint8_t targetBssid[6],
                                        const uint8_t *ftIes, size_t ftIesLen) {
  if (!out || !own || !targetBssid || (!ftIes && ftIesLen) ||
      cap < 30 + ftIesLen)
    return 0;
  memset(out, 0, 30);
  out[0] = 0xb0;
  memcpy(out + 4, targetBssid, 6);
  memcpy(out + 10, own, 6);
  memcpy(out + 16, targetBssid, 6);
  WPA_PUT_LE16(out + 24, WLAN_AUTH_FT);
  WPA_PUT_LE16(out + 26, 1); // Transaction seq 1
  WPA_PUT_LE16(out + 28, WLAN_STATUS_SUCCESS);
  if (ftIesLen) memcpy(out + 30, ftIes, ftIesLen);
  return 30 + ftIesLen;
}

// Parse FT Authentication Response (alg=2, seq=2, status=0). Frame retains 4B FCS.
// Returns 1 on valid success, 0 if unrelated, -1 if rejected or malformed.
static inline int ftParseAuthRespMpdu(const uint8_t *frame, size_t lenWithFcs,
                                      const uint8_t own[6],
                                      const uint8_t targetBssid[6],
                                      uint16_t *outStatus,
                                      const uint8_t **outIes,
                                      size_t *outIesLen) {
  if (outStatus) *outStatus = 0;
  if (outIes) *outIes = NULL;
  if (outIesLen) *outIesLen = 0;
  if (!frame || !own || !targetBssid || lenWithFcs < 28) return 0;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, targetBssid, 6) ||
      memcmp(frame + 16, targetBssid, 6))
    return 0;
  if (frame[0] != 0xb0) return 0;
  if (lenWithFcs < FT_MIN_RESP_FCS || (frame[1] & 0x47) || (frame[22] & 15))
    return -1;
  uint16_t alg = WPA_GET_LE16(frame + 24);
  uint16_t seq = WPA_GET_LE16(frame + 26);
  uint16_t status = WPA_GET_LE16(frame + 28);
  if (outStatus) *outStatus = status;
  if (alg != WLAN_AUTH_FT || seq != 2 || status != WLAN_STATUS_SUCCESS)
    return -1;
  if (outIes) *outIes = frame + 30;
  if (outIesLen) *outIesLen = lenWithFcs - FT_MIN_RESP_FCS;
  return 1;
}

// Build Over-the-Air FT Reassociation Request (subtype 0x20) without FCS.
static inline size_t ftBuildReassocReqMpdu(uint8_t *out, size_t cap,
                                           const uint8_t own[6],
                                           const uint8_t targetBssid[6],
                                           const uint8_t currentAp[6],
                                           uint16_t capability,
                                           const uint8_t *ssid, size_t ssidLen,
                                           const uint8_t *rates, size_t rateCount,
                                           const uint8_t *ftIes, size_t ftIesLen,
                                           bool appendWmm) {
  if (!out || !own || !targetBssid || !currentAp || (!ssid && ssidLen) ||
      ssidLen > 32 || !rates || !rateCount || rateCount > 32 ||
      (!ftIes && ftIesLen) || cap < 64)
    return 0;
  size_t first = rateCount > 8 ? 8 : rateCount;
  size_t extra = rateCount > first ? (2 + rateCount - first) : 0;
  size_t wmmLen = appendWmm ? 9 : 0;
  size_t total = 34 + 2 + ssidLen + 2 + first + extra + ftIesLen + wmmLen;
  if (cap < total) return 0;
  memset(out, 0, 34);
  out[0] = 0x20; // WLAN_FC_STYPE_REASSOC_REQ
  memcpy(out + 4, targetBssid, 6);
  memcpy(out + 10, own, 6);
  memcpy(out + 16, targetBssid, 6);
  WPA_PUT_LE16(out + 24, capability & 0x431);
  WPA_PUT_LE16(out + 26, 10); // Listen interval
  memcpy(out + 28, currentAp, 6);
  size_t pos = 34;
  out[pos++] = WLAN_EID_SSID;
  out[pos++] = (uint8_t)ssidLen;
  if (ssidLen) { memcpy(out + pos, ssid, ssidLen); pos += ssidLen; }
  out[pos++] = WLAN_EID_SUPP_RATES;
  out[pos++] = (uint8_t)first;
  memcpy(out + pos, rates, first); pos += first;
  if (rateCount > first) {
    out[pos++] = WLAN_EID_EXT_SUPP_RATES;
    out[pos++] = (uint8_t)(rateCount - first);
    memcpy(out + pos, rates + first, rateCount - first);
    pos += rateCount - first;
  }
  if (ftIesLen) {
    memcpy(out + pos, ftIes, ftIesLen);
    pos += ftIesLen;
  }
  if (appendWmm) {
    static const uint8_t wmmInfo[9] = {221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0};
    memcpy(out + pos, wmmInfo, sizeof(wmmInfo));
    pos += sizeof(wmmInfo);
  }
  return pos;
}

// Parse FT Reassociation Response (subtype 0x30). Frame retains 4B FCS.
// Returns 1 on valid success, 0 if unrelated, -1 if rejected or malformed.
static inline int ftParseReassocRespMpdu(const uint8_t *frame, size_t lenWithFcs,
                                         const uint8_t own[6],
                                         const uint8_t targetBssid[6],
                                         uint16_t *outAid,
                                         const uint8_t **outIes,
                                         size_t *outIesLen) {
  if (outAid) *outAid = 0;
  if (outIes) *outIes = NULL;
  if (outIesLen) *outIesLen = 0;
  if (!frame || !own || !targetBssid || lenWithFcs < 28) return 0;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, targetBssid, 6) ||
      memcmp(frame + 16, targetBssid, 6))
    return 0;
  if (frame[0] != 0x30) return 0;
  if (lenWithFcs < FT_MIN_RESP_FCS || (frame[1] & 0x47) || (frame[22] & 15))
    return -1;
  uint16_t status = WPA_GET_LE16(frame + 26);
  if (status != WLAN_STATUS_SUCCESS) return -1;
  uint16_t aid = WPA_GET_LE16(frame + 28) & 0x3fff;
  if (aid < 1 || aid > 2007) return -1;
  if (outAid) *outAid = aid;
  if (outIes) *outIes = frame + 30;
  if (outIesLen) *outIesLen = lenWithFcs - FT_MIN_RESP_FCS;
  return 1;
}

#define FT_TEST_CHECK(cond)                                                     \
  do {                                                                          \
    if (!(cond)) {                                                              \
      fprintf(stderr, "ft selftest FAIL at line %d: %s\n", __LINE__, #cond);    \
      goto fail;                                                                \
    }                                                                           \
  } while (0)

struct FtTestCtx {
  uint8_t ftIes[FT_MAX_IES_LEN];
  size_t ftIesLen;
  uint8_t md[MOBILITY_DOMAIN_ID_LEN];
  uint8_t ptk[16];
  bool ptkSet;
  uint8_t gtk[16];
  bool gtkSet;
  uint8_t apRsn[64];
  size_t apRsnLen;
  uint8_t bssid[6];
};

static int ftTestUpdateIes(void *ctx, const uint8_t *md, const uint8_t *ies, size_t len) {
  struct FtTestCtx *t = ctx;
  if (!t || !md || !ies || len > sizeof(t->ftIes)) return -1;
  memcpy(t->md, md, MOBILITY_DOMAIN_ID_LEN);
  memcpy(t->ftIes, ies, len);
  t->ftIesLen = len;
  return 0;
}

static int ftTestMarkAuth(void *ctx, const uint8_t *targetAp) {
  struct FtTestCtx *t = ctx;
  if (!t || !targetAp) return -1;
  memcpy(t->bssid, targetAp, 6);
  return 0;
}

static int ftTestSetKey(void *ctx, int linkId, enum wpa_alg alg, const uint8_t *addr,
                        int idx, int setTx, const uint8_t *seq, size_t seqLen,
                        const uint8_t *key, size_t keyLen, enum key_flag flag) {
  struct FtTestCtx *t = ctx;
  (void)linkId; (void)addr; (void)idx; (void)setTx; (void)seq; (void)seqLen;
  if (!t || alg != WPA_ALG_CCMP || !key || keyLen != 16) return -1;
  if (flag & KEY_FLAG_PAIRWISE) { memcpy(t->ptk, key, 16); t->ptkSet = true; }
  else { memcpy(t->gtk, key, 16); t->gtkSet = true; }
  return 0;
}

static int ftTestGetBeaconIe(void *ctx) { (void)ctx; return 0; }
static void ftTestSetState(void *ctx, enum wpa_states s) { (void)ctx; (void)s; }
static enum wpa_states ftTestGetState(void *ctx) { (void)ctx; return WPA_ASSOCIATED; }
static void ftTestDeauth(void *ctx, u16 r) { (void)ctx; (void)r; }
static void ftTestReconnect(void *ctx) { (void)ctx; }
static void *ftTestNetCtx(void *ctx) { return ctx; }
static int ftTestGetBssid(void *ctx, uint8_t *bssid) {
  struct FtTestCtx *t = ctx;
  memcpy(bssid, t->bssid, 6);
  return 0;
}
static int ftTestEtherSend(void *ctx, const uint8_t *dest, uint16_t proto,
                           const uint8_t *buf, size_t len) {
  (void)ctx; (void)dest; (void)proto; (void)buf; (void)len;
  return 0;
}
static void ftTestCancelTimeout(void *ctx) { (void)ctx; }
static uint8_t *ftTestAllocEapol(void *ctx, uint8_t type, const void *data,
                                 uint16_t len, size_t *msgLen, void **dataPos) {
  (void)ctx;
  uint8_t *buf = os_zalloc(4 + len);
  if (!buf) return NULL;
  buf[0] = 2; buf[1] = type; WPA_PUT_BE16(buf + 2, len);
  if (data && len) memcpy(buf + 4, data, len);
  if (msgLen) *msgLen = 4 + len;
  if (dataPos) *dataPos = buf + 4;
  return buf;
}
static int ftTestMlmeProt(void *ctx, const uint8_t *addr, int pt, int kt) {
  (void)ctx; (void)addr; (void)pt; (void)kt;
  return 0;
}

static size_t ftTestBuildFtieIe(uint8_t *out, uint8_t elemCount,
                                const uint8_t *mic, const uint8_t anonce[32],
                                const uint8_t snonce[32],
                                const uint8_t *r1khId,
                                const uint8_t *r0khId, size_t r0khIdLen,
                                const uint8_t *gtkSub, size_t gtkSubLen) {
  uint8_t *p = out;
  *p++ = WLAN_EID_FAST_BSS_TRANSITION;
  uint8_t *lenPtr = p++;
  *p++ = 0;
  *p++ = elemCount;
  if (mic) memcpy(p, mic, 16);
  else memset(p, 0, 16);
  p += 16;
  memcpy(p, anonce, 32); p += 32;
  memcpy(p, snonce, 32); p += 32;
  if (r1khId) {
    *p++ = FTIE_SUBELEM_R1KH_ID;
    *p++ = FT_R1KH_ID_LEN;
    memcpy(p, r1khId, FT_R1KH_ID_LEN); p += FT_R1KH_ID_LEN;
  }
  if (r0khId && r0khIdLen) {
    *p++ = FTIE_SUBELEM_R0KH_ID;
    *p++ = (uint8_t)r0khIdLen;
    memcpy(p, r0khId, r0khIdLen); p += r0khIdLen;
  }
  if (gtkSub && gtkSubLen) {
    *p++ = FTIE_SUBELEM_GTK;
    *p++ = (uint8_t)gtkSubLen;
    memcpy(p, gtkSub, gtkSubLen); p += gtkSubLen;
  }
  *lenPtr = (uint8_t)(p - (lenPtr + 1));
  return (size_t)(p - out);
}

static int ftSelftest(void) {
  int rc = 1;
  struct FtCache cache;
  memset(&cache, 0, sizeof(cache));
  struct FtTestCtx tctx;
  memset(&tctx, 0, sizeof(tctx));
  struct wpa_sm *sm = NULL;

  const uint8_t own[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t ap1[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
  const uint8_t ap2[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
  const uint8_t r0khId[] = "r0kh.lab.example";
  const size_t r0khIdLen = sizeof(r0khId) - 1;
  const uint8_t r1kh1[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x01};
  const uint8_t r1kh2[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x02};
  const uint8_t mdid[2] = {0x46, 0x54};
  const uint8_t ssid[] = "FT-Campus";
  const size_t ssidLen = sizeof(ssid) - 1;
  const uint8_t pmk[32] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20
  };
  const uint8_t rates[8] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108};

  // 1. MDIE parsing & AKM selection checks.
  struct FtMdie mdie;
  uint8_t mdBuf[16];
  FT_TEST_CHECK(ftAppendMdie(mdBuf, sizeof(mdBuf), mdid, RSN_FT_CAPAB_FT_OVER_DS) == 5);
  FT_TEST_CHECK(ftParseMdie(mdBuf, 5, &mdie) == 1 && mdie.present &&
                !memcmp(mdie.mdid, mdid, 2) && mdie.ftCapab == RSN_FT_CAPAB_FT_OVER_DS);
  FT_TEST_CHECK(ftParseMdie(NULL, 0, &mdie) == 0 && !mdie.present);
  mdBuf[1] = 2; FT_TEST_CHECK(ftParseMdie(mdBuf, 4, &mdie) == -1);
  mdBuf[1] = 4; FT_TEST_CHECK(ftParseMdie(mdBuf, 6, &mdie) == -1);
  mdBuf[1] = 3; memcpy(mdBuf + 5, mdBuf, 5);
  FT_TEST_CHECK(ftParseMdie(mdBuf, 10, &mdie) == -1); // Duplicate MDIE
  FT_TEST_CHECK(ftParseMdie(mdBuf, 4, &mdie) == -1);  // Truncated

  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK, true, false,
                            false, false, false, true, false, false, 0) == WPA_KEY_MGMT_FT_PSK);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK, true, false,
                            false, false, false, false, false, false, 0) == 0);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_FT_SAE, true, false,
                            false, false, false, true, true, true,
                            TRANSITION_DISABLE_WPA3_PERSONAL) == WPA_KEY_MGMT_FT_SAE);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_SAE, true, false, true, false, false,
                            true, false, false, 0) == 0); // FT-SAE requires PMF
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_SAE, true, false, true, false, false,
                            true, true, true, 0) == WPA_KEY_MGMT_FT_SAE);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_IEEE8021X, false, true, false, false, false,
                            true, true, false, 0) == WPA_KEY_MGMT_FT_IEEE8021X);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_PSK, true, false, false, true, false,
                            true, false, false, 0) == 0);
  FT_TEST_CHECK(ftSelectAkm(WPA_KEY_MGMT_FT_PSK, true, false, false, false, true,
                            true, false, false, 0) == 0);

  // 2. Initial Mobility Domain Association IEs + PMK-R0 / PMK-R1 derivation.
  uint8_t zeroNonce[32] = {0};
  uint8_t assocRespIes[256];
  size_t arp = 0;
  uint8_t rsnIe[64];
  size_t rsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, NULL, false, rsnIe, NULL, NULL);
  FT_TEST_CHECK(rsnLen == 22 && rsnIe[19] == 4);
  memcpy(assocRespIes + arp, rsnIe, rsnLen); arp += rsnLen;
  arp += ftAppendMdie(assocRespIes + arp, sizeof(assocRespIes) - arp, mdid, 0);
  arp += ftTestBuildFtieIe(assocRespIes + arp, 0, NULL, zeroNonce, zeroNonce,
                           r1kh1, r0khId, r0khIdLen, NULL, 0);
  struct FtParsedIes parsed;
  FT_TEST_CHECK(ftParseFtie(assocRespIes, arp, WPA_KEY_MGMT_FT_PSK, &parsed) == 1 &&
                parsed.mdie.present && parsed.hasFtie &&
                parsed.r0khIdLen == r0khIdLen && !memcmp(parsed.r0khId, r0khId, r0khIdLen) &&
                parsed.hasR1khId && !memcmp(parsed.r1khId, r1kh1, 6));
  FT_TEST_CHECK(ftCacheDeriveInitial(&cache, pmk, sizeof(pmk), ssid, ssidLen,
                                     own, ap1, WPA_KEY_MGMT_FT_PSK,
                                     assocRespIes, arp) == 0 && cache.valid);
  uint8_t expR0[32], expR0Name[16], expR1[32], expR1Name[16];
  FT_TEST_CHECK(wpa_derive_pmk_r0(pmk, 32, ssid, ssidLen, mdid, r0khId, r0khIdLen,
                                  own, expR0, expR0Name, WPA_KEY_MGMT_FT_PSK) == 0);
  FT_TEST_CHECK(wpa_derive_pmk_r1(expR0, 32, expR0Name, r1kh1, own,
                                  expR1, expR1Name) == 0);
  FT_TEST_CHECK(!memcmp(cache.pmkR0, expR0, 32) && !memcmp(cache.pmkR0Name, expR0Name, 16) &&
                !memcmp(cache.pmkR1, expR1, 32) && !memcmp(cache.pmkR1Name, expR1Name, 16));
  // Duplicate FTIE rejected.
  uint8_t dupIes[400];
  memcpy(dupIes, assocRespIes, arp);
  size_t dupLen = arp + ftTestBuildFtieIe(dupIes + arp, 0, NULL, zeroNonce, zeroNonce,
                                          r1kh1, r0khId, r0khIdLen, NULL, 0);
  FT_TEST_CHECK(ftParseFtie(dupIes, dupLen, WPA_KEY_MGMT_FT_PSK, &parsed) == -1);
  // Truncated FTIE rejected.
  FT_TEST_CHECK(ftParseFtie(assocRespIes, rsnLen + 5 + 20, WPA_KEY_MGMT_FT_PSK, &parsed) == -1);

  // 3. Full Over-the-Air FT handshake driven through real wpa_sm + wpa_ft.c.
  struct wpa_sm_ctx *ctx = calloc(1, sizeof(*ctx));
  FT_TEST_CHECK(ctx != NULL);
  *ctx = (struct wpa_sm_ctx){
    .ctx = &tctx, .set_state = ftTestSetState, .get_state = ftTestGetState,
    .deauthenticate = ftTestDeauth, .reconnect = ftTestReconnect,
    .set_key = ftTestSetKey, .get_network_ctx = ftTestNetCtx,
    .get_bssid = ftTestGetBssid, .ether_send = ftTestEtherSend,
    .get_beacon_ie = ftTestGetBeaconIe, .cancel_auth_timeout = ftTestCancelTimeout,
    .alloc_eapol = ftTestAllocEapol, .mlme_setprotection = ftTestMlmeProt,
    .update_ft_ies = ftTestUpdateIes, .mark_authenticated = ftTestMarkAuth
  };
  memcpy(tctx.bssid, ap1, 6);
  sm = wpa_sm_init(ctx);
  FT_TEST_CHECK(sm != NULL);
  FT_TEST_CHECK(wpa_sm_set_param(sm, WPA_PARAM_PROTO, WPA_PROTO_RSN) == 0);
  FT_TEST_CHECK(wpa_sm_set_param(sm, WPA_PARAM_PAIRWISE, WPA_CIPHER_CCMP) == 0);
  FT_TEST_CHECK(wpa_sm_set_param(sm, WPA_PARAM_GROUP, WPA_CIPHER_CCMP) == 0);
  FT_TEST_CHECK(wpa_sm_set_param(sm, WPA_PARAM_KEY_MGMT, WPA_KEY_MGMT_FT_PSK) == 0);
  FT_TEST_CHECK(wpa_sm_set_param(sm, WPA_PARAM_RSN_ENABLED, 1) == 0);
  struct rsn_supp_config rcfg = {
    .network_ctx = &tctx, .ssid = ssid, .ssid_len = ssidLen,
    .allowed_pairwise_cipher = WPA_CIPHER_CCMP
  };
  wpa_sm_set_config(sm, &rcfg);
  wpa_sm_set_own_addr(sm, own);
  wpa_sm_set_pmk(sm, pmk, 32, NULL, NULL);
  uint8_t assocReqRsn[64];
  size_t assocReqRsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, NULL, false,
                                       assocReqRsn, NULL, NULL);
  FT_TEST_CHECK(wpa_sm_set_ap_rsn_ie(sm, rsnIe, rsnLen) == 0);
  FT_TEST_CHECK(wpa_sm_set_assoc_wpa_ie(sm, assocReqRsn, assocReqRsnLen) == 0);
  FT_TEST_CHECK(wpa_sm_set_ft_params(sm, assocRespIes, arp) == 0);
  wpa_sm_notify_assoc(sm, ap1);

  // Feed EAPOL-Key M1 on AP1 so wpa_derive_ptk_ft populates sm->pmk_r0 / pmk_r0_name.
  uint8_t m1[99] = {0};
  m1[0] = 2; m1[1] = 3; WPA_PUT_BE16(m1 + 2, 95);
  m1[4] = EAPOL_KEY_TYPE_RSN;
  WPA_PUT_BE16(m1 + 5, WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_ACK | WPA_KEY_INFO_TYPE_AES_128_CMAC);
  WPA_PUT_BE16(m1 + 7, 16);
  WPA_PUT_BE64(m1 + 9, 1);
  memset(m1 + 17, 0xaa, 32);
  (void)wpa_sm_rx_eapol(sm, ap1, m1, sizeof(m1), FRAME_NOT_ENCRYPTED);

  // Prepare FT Auth Request (alg=2, seq=1) to target AP2.
  uint8_t targetMdie[5];
  ftAppendMdie(targetMdie, sizeof(targetMdie), mdid, 0);
  FT_TEST_CHECK(wpa_ft_prepare_auth_request(sm, targetMdie) == 0);
  FT_TEST_CHECK(tctx.ftIesLen > 0);
  uint8_t authReq[1024];
  size_t authReqLen = ftBuildAuthReqMpdu(authReq, sizeof(authReq), own, ap2,
                                         tctx.ftIes, tctx.ftIesLen);
  FT_TEST_CHECK(authReqLen > 30 && authReq[0] == 0xb0 &&
                WPA_GET_LE16(authReq + 24) == WLAN_AUTH_FT &&
                WPA_GET_LE16(authReq + 26) == 1);
  struct FtParsedIes authReqParsed;
  FT_TEST_CHECK(ftParseFtie(authReq + 30, authReqLen - 30, WPA_KEY_MGMT_FT_PSK,
                            &authReqParsed) == 1 &&
                authReqParsed.mdie.present && authReqParsed.hasFtie &&
                authReqParsed.r0khIdLen == r0khIdLen &&
                !memcmp(authReqParsed.r0khId, r0khId, r0khIdLen));

  // Build AP2 FT Auth Response (alg=2, seq=2, status=0) with AP2 ANonce & R1KH-ID.
  uint8_t ap2Anonce[32];
  for (unsigned i = 0; i < 32; i++) ap2Anonce[i] = (uint8_t)(0x50 + i);
  uint8_t ap2RsnPmkR0[64];
  size_t ap2RsnPmkR0Len = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, expR0Name, false,
                                       ap2RsnPmkR0, NULL, NULL);
  uint8_t authRespIes[256];
  size_t ap2p = 0;
  memcpy(authRespIes + ap2p, ap2RsnPmkR0, ap2RsnPmkR0Len); ap2p += ap2RsnPmkR0Len;
  ap2p += ftAppendMdie(authRespIes + ap2p, sizeof(authRespIes) - ap2p, mdid, 0);
  ap2p += ftTestBuildFtieIe(authRespIes + ap2p, 0, NULL, ap2Anonce,
                            authReqParsed.snonce, r1kh2, r0khId, r0khIdLen,
                            NULL, 0);
  uint8_t authResp[512] = {0};
  authResp[0] = 0xb0;
  memcpy(authResp + 4, own, 6);
  memcpy(authResp + 10, ap2, 6);
  memcpy(authResp + 16, ap2, 6);
  WPA_PUT_LE16(authResp + 24, WLAN_AUTH_FT);
  WPA_PUT_LE16(authResp + 26, 2);
  WPA_PUT_LE16(authResp + 28, WLAN_STATUS_SUCCESS);
  memcpy(authResp + 30, authRespIes, ap2p);
  size_t authRespLen = 30 + ap2p;
  WPA_PUT_LE32(authResp + authRespLen, (uint32_t)crc32(0, authResp, (uInt)authRespLen));
  authRespLen += 4;

  uint16_t authStatus = 99;
  const uint8_t *parsedAuthIes = NULL;
  size_t parsedAuthIesLen = 0;
  FT_TEST_CHECK(ftParseAuthRespMpdu(authResp, authRespLen, own, ap2, &authStatus,
                                    &parsedAuthIes, &parsedAuthIesLen) == 1);
  // Negative Auth Resp checks: bad alg, bad seq, nonzero status, wrong subtype, short.
  authResp[24] = 0;
  FT_TEST_CHECK(ftParseAuthRespMpdu(authResp, authRespLen, own, ap2, &authStatus, NULL, NULL) == -1);
  authResp[24] = WLAN_AUTH_FT; authResp[26] = 1;
  FT_TEST_CHECK(ftParseAuthRespMpdu(authResp, authRespLen, own, ap2, &authStatus, NULL, NULL) == -1);
  authResp[26] = 2; authResp[28] = 1;
  FT_TEST_CHECK(ftParseAuthRespMpdu(authResp, authRespLen, own, ap2, &authStatus, NULL, NULL) == -1);
  authResp[28] = 0;
  FT_TEST_CHECK(ftParseAuthRespMpdu(authResp, 33, own, ap2, &authStatus, NULL, NULL) == -1);
  // Negative wpa_ft_process_response: tampered SNonce, R0KH-ID, MDID, and PMKR0Name rejected.
  uint8_t badAuthIes[256];
  memcpy(badAuthIes, parsedAuthIes, parsedAuthIesLen);
  size_t authFteOff = ap2RsnPmkR0Len + FT_MDIE_TLV_LEN;
  badAuthIes[authFteOff + 52] ^= 1; // SNonce byte (2 hdr + 2 mic_ctrl + 16 mic + 32 anonce)
  FT_TEST_CHECK(wpa_ft_process_response(sm, badAuthIes, parsedAuthIesLen, 0, ap2, NULL, 0) < 0);
  badAuthIes[authFteOff + 52] ^= 1;
  badAuthIes[parsedAuthIesLen - 1] ^= 1; // R0KH-ID byte
  FT_TEST_CHECK(wpa_ft_process_response(sm, badAuthIes, parsedAuthIesLen, 0, ap2, NULL, 0) < 0);
  badAuthIes[parsedAuthIesLen - 1] ^= 1;
  badAuthIes[ap2RsnPmkR0Len + 2] ^= 1; // MDID byte
  FT_TEST_CHECK(wpa_ft_process_response(sm, badAuthIes, parsedAuthIesLen, 0, ap2, NULL, 0) < 0);
  badAuthIes[ap2RsnPmkR0Len + 2] ^= 1;
  badAuthIes[22] ^= 1; // PMKR0Name byte inside RSN IE
  FT_TEST_CHECK(wpa_ft_process_response(sm, badAuthIes, parsedAuthIesLen, 0, ap2, NULL, 0) < 0);

  // Valid Auth Resp -> derives PMK-R1 + PTK, generates MIC-authenticated ReassocReq IEs.
  tctx.ptkSet = false;
  FT_TEST_CHECK(wpa_ft_process_response(sm, parsedAuthIes, parsedAuthIesLen, 0, ap2, NULL, 0) == 0);
  FT_TEST_CHECK(wpa_ft_is_completed(sm) == 1 && tctx.ptkSet);

  // Independently derive AP2 PMK-R1 and PTK to verify STA derived exact matching keys.
  uint8_t ap2PmkR1[32], ap2PmkR1Name[16], ap2PtkName[16];
  struct wpa_ptk ap2Ptk;
  FT_TEST_CHECK(wpa_derive_pmk_r1(expR0, 32, expR0Name, r1kh2, own,
                                  ap2PmkR1, ap2PmkR1Name) == 0);
  FT_TEST_CHECK(wpa_pmk_r1_to_ptk(ap2PmkR1, 32, authReqParsed.snonce, ap2Anonce,
                                  own, ap2, ap2PmkR1Name, &ap2Ptk, ap2PtkName,
                                  WPA_KEY_MGMT_FT_PSK, WPA_CIPHER_CCMP, 0) == 0);
  FT_TEST_CHECK(!memcmp(tctx.ptk, ap2Ptk.tk, 16));

  // Build Reassociation Request (0x20) with Current AP = ap1 + MIC-authenticated FT IEs.
  uint8_t reassocReq[1024];
  size_t reassocReqLen = ftBuildReassocReqMpdu(reassocReq, sizeof(reassocReq),
                                               own, ap2, ap1, 0x0411,
                                               ssid, ssidLen, rates, sizeof(rates),
                                               tctx.ftIes, tctx.ftIesLen, false);
  FT_TEST_CHECK(reassocReqLen > 34 && reassocReq[0] == 0x20 &&
                !memcmp(reassocReq + 28, ap1, 6));
  // Verify STA's ReassocReq FTIE MIC independently using AP2's KCK (seq=5).
  struct FtParsedIes reassocReqParsed;
  size_t reqIeOff = 34 + 2 + ssidLen + 2 + sizeof(rates);
  FT_TEST_CHECK(ftParseFtie(reassocReq + reqIeOff, reassocReqLen - reqIeOff,
                            WPA_KEY_MGMT_FT_PSK, &reassocReqParsed) == 1 &&
                reassocReqParsed.elemCount == 3 && reassocReqParsed.micLen == 16);
  const uint8_t *reqMdie = reassocReq + reqIeOff + reassocReqParsed.rsnLen;
  const uint8_t *reqFtie = reqMdie + FT_MDIE_TLV_LEN;
  uint8_t reqFtieLen = reqFtie[1] + 2;
  uint8_t expReqMic[16];
  FT_TEST_CHECK(wpa_ft_mic(WPA_KEY_MGMT_FT_PSK, ap2Ptk.kck, ap2Ptk.kck_len,
                           own, ap2, 5, reqMdie, FT_MDIE_TLV_LEN,
                           reqFtie, reqFtieLen,
                           reassocReq + reqIeOff, reassocReqParsed.rsnLen,
                           NULL, 0, NULL, 0, NULL, expReqMic) == 0);
  FT_TEST_CHECK(!memcmp(expReqMic, reassocReqParsed.mic, 16));

  // Build AP2 Reassociation Response (0x30, AID=42) with wrapped GTK subelement + MIC (seq=6).
  // IEEE 802.11r GTK subelement: Key Info[2] | Key Len[1] | RSC[8] | AES-KW(GTK[16]).
  uint8_t gtkPlain[16];
  for (unsigned i = 0; i < 16; i++) gtkPlain[i] = (uint8_t)(0x90 + i);
  uint8_t gtkSub[11 + 24];
  gtkSub[0] = 1; // Key Info LE16 = key_id 1
  gtkSub[1] = 0;
  gtkSub[2] = 16; // Key Len = 16 (CCMP)
  memset(gtkSub + 3, 0, 8); // RSC[8]
  FT_TEST_CHECK(aes_wrap(ap2Ptk.kek, ap2Ptk.kek_len, 2, gtkPlain, gtkSub + 11) == 0);

  uint8_t ap2RsnPmkR1[64];
  size_t ap2RsnPmkR1Len = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, ap2PmkR1Name, false,
                                       ap2RsnPmkR1, NULL, NULL);
  uint8_t reassocRespIes[320];
  size_t rrp = 0;
  memcpy(reassocRespIes + rrp, ap2RsnPmkR1, ap2RsnPmkR1Len); rrp += ap2RsnPmkR1Len;
  uint8_t *rrMdie = reassocRespIes + rrp;
  rrp += ftAppendMdie(reassocRespIes + rrp, sizeof(reassocRespIes) - rrp, mdid, 0);
  uint8_t *rrFtie = reassocRespIes + rrp;
  size_t rrFtieLen = ftTestBuildFtieIe(reassocRespIes + rrp, 3, NULL, ap2Anonce,
                                       authReqParsed.snonce, r1kh2, r0khId, r0khIdLen,
                                       gtkSub, sizeof(gtkSub));
  rrp += rrFtieLen;
  uint8_t rrMic[16];
  FT_TEST_CHECK(wpa_ft_mic(WPA_KEY_MGMT_FT_PSK, ap2Ptk.kck, ap2Ptk.kck_len,
                           own, ap2, 6, rrMdie, FT_MDIE_TLV_LEN,
                           rrFtie, rrFtieLen,
                           reassocRespIes, ap2RsnPmkR1Len,
                           NULL, 0, NULL, 0, NULL, rrMic) == 0);
  memcpy(rrFtie + 4, rrMic, 16);

  uint8_t reassocResp[512] = {0};
  reassocResp[0] = 0x30;
  memcpy(reassocResp + 4, own, 6);
  memcpy(reassocResp + 10, ap2, 6);
  memcpy(reassocResp + 16, ap2, 6);
  WPA_PUT_LE16(reassocResp + 26, WLAN_STATUS_SUCCESS);
  WPA_PUT_LE16(reassocResp + 28, 0xc02a); // AID 42
  memcpy(reassocResp + 30, reassocRespIes, rrp);
  size_t reassocRespLen = 30 + rrp;
  WPA_PUT_LE32(reassocResp + reassocRespLen,
               (uint32_t)crc32(0, reassocResp, (uInt)reassocRespLen));
  reassocRespLen += 4;

  uint16_t aid = 0;
  const uint8_t *parsedRrIes = NULL;
  size_t parsedRrIesLen = 0;
  FT_TEST_CHECK(ftParseReassocRespMpdu(reassocResp, reassocRespLen, own, ap2,
                                       &aid, &parsedRrIes, &parsedRrIesLen) == 1 && aid == 42);
  // Negative ReassocResp checks: wrong subtype (0x10), bad AID (0), status != 0.
  reassocResp[0] = 0x10;
  FT_TEST_CHECK(ftParseReassocRespMpdu(reassocResp, reassocRespLen, own, ap2, &aid, NULL, NULL) == 0);
  reassocResp[0] = 0x30; reassocResp[28] = 0; reassocResp[29] = 0;
  FT_TEST_CHECK(ftParseReassocRespMpdu(reassocResp, reassocRespLen, own, ap2, &aid, NULL, NULL) == -1);
  reassocResp[28] = 0x2a; reassocResp[29] = 0xc0; reassocResp[26] = 1;
  FT_TEST_CHECK(ftParseReassocRespMpdu(reassocResp, reassocRespLen, own, ap2, &aid, NULL, NULL) == -1);
  reassocResp[26] = 0;

  // Tampered FTIE MIC, ANonce, MDID, R0KH-ID, and R1KH-ID must all be rejected!
  uint8_t badRr[320];
  memcpy(badRr, parsedRrIes, parsedRrIesLen);
  size_t fteOff = ap2RsnPmkR1Len + FT_MDIE_TLV_LEN;
  badRr[fteOff + 4] ^= 0x80; // MIC byte
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, badRr, parsedRrIesLen, ap2) < 0);
  badRr[fteOff + 4] ^= 0x80;
  badRr[fteOff + 20] ^= 0x01; // ANonce byte
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, badRr, parsedRrIesLen, ap2) < 0);
  badRr[fteOff + 20] ^= 0x01;
  badRr[ap2RsnPmkR1Len + 2] ^= 0x01; // MDID byte
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, badRr, parsedRrIesLen, ap2) < 0);
  badRr[ap2RsnPmkR1Len + 2] ^= 0x01;
  badRr[fteOff + 86] ^= 0x01; // R1KH-ID byte
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, badRr, parsedRrIesLen, ap2) < 0);
  badRr[fteOff + 86] ^= 0x01;
  badRr[fteOff + 94] ^= 0x01; // R0KH-ID byte
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, badRr, parsedRrIesLen, ap2) < 0);

  // Valid ReassocResp passes MIC verification and unwraps GTK.
  tctx.gtkSet = false;
  FT_TEST_CHECK(wpa_ft_validate_reassoc_resp(sm, parsedRrIes, parsedRrIesLen, ap2) == 0);
  FT_TEST_CHECK(tctx.gtkSet && !memcmp(tctx.gtk, gtkPlain, 16));

  // Verify forced_memzero clears all cached FT keys.
  ftCacheClear(&cache);
  uint8_t zeroCheck[sizeof(cache)] = {0};
  FT_TEST_CHECK(!memcmp(&cache, zeroCheck, sizeof(cache)));

  // 4. Deterministic 5,000-iteration fuzz over FT parsers.
  uint32_t rng = 0x80211f7u;
  uint8_t fuzz[256];
  for (unsigned iter = 0; iter < 5000; iter++) {
    size_t len = (rng = rng * 1664525u + 1013904223u) % sizeof(fuzz);
    for (size_t i = 0; i < len; i++) {
      rng = rng * 1664525u + 1013904223u;
      fuzz[i] = (uint8_t)(rng >> 24);
    }
    (void)ftParseMdie(fuzz, len, &mdie);
    (void)ftParseFtie(fuzz, len, WPA_KEY_MGMT_FT_PSK, &parsed);
    (void)ftParseAuthRespMpdu(fuzz, len, own, ap2, &authStatus, &parsedAuthIes, &parsedAuthIesLen);
    (void)ftParseReassocRespMpdu(fuzz, len, own, ap2, &aid, &parsedRrIes, &parsedRrIesLen);
  }
  forced_memzero(&ap2Ptk, sizeof(ap2Ptk));
  forced_memzero(expR0, sizeof(expR0));
  forced_memzero(expR1, sizeof(expR1));
  forced_memzero(ap2PmkR1, sizeof(ap2PmkR1));
  forced_memzero(gtkPlain, sizeof(gtkPlain));
  forced_memzero(&tctx, sizeof(tctx));
  puts("PASS: 802.11r FT MDIE/FTIE parsing, PMK-R0/R1/PTK derivation, Over-the-Air Auth+Reassoc MIC, GTK unwrap and tamper rejection");
  rc = 0;
fail:
  ftCacheClear(&cache);
  if (sm) wpa_sm_deinit(sm);
  return rc;
}

#endif // T2U_FT_H
