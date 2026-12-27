// Wi-Fi Security subsystem: Open STA, PMF (802.11w BIP-CMAC-128 + CCMP mgmt + SA Query),
// WPA3-SAE (Group 19 H&P + H2E + anti-clogging + Transition Disable), PMKSA cache,
// OWE (RFC 8110 Group 19), and 802.1X Enterprise (PEAP/TTLS/TLS).
// Included by src/t2u.c after WpaSession, ccmpEncrypt/ccmpDecrypt, and management helpers.
#ifndef T2U_SECURITY_H
#define T2U_SECURITY_H

#include <openssl/provider.h>
#include "common/sae.h"
#include "crypto/crypto.h"
#include "crypto/sha256.h"
#include "eapol_supp/eapol_supp_sm.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap_methods.h"
#include "eap_peer/eap.h"

// Pre-authentication is not used; avoid linking l2_packet.
void rsn_preauth_deinit(struct wpa_sm *sm) { (void)sm; }
void rsn_preauth_candidate_process(struct wpa_sm *sm) { (void)sm; }

// Bounded in-memory PMKSA cache across station reconnects (never persisted).
#define PMKSA_CACHE_MAX 16
#define PMKSA_MAX_LIFETIME_SEC (7u * 86400u)
struct PmksaEntry {
  bool valid;
  uint8_t bssid[6], ssid[32], ssidLen;
  int akm;
  uint8_t pmk[32], pmkid[16];
  uint64_t expiresMs;
};
static struct PmksaEntry staPmksaCache[PMKSA_CACHE_MAX];

static void pmksaCacheClear(void) {
  forced_memzero(staPmksaCache, sizeof(staPmksaCache));
}

static bool pmksaKeyMatch(const struct PmksaEntry *e, const uint8_t bssid[6],
                          const uint8_t *ssid, uint8_t ssidLen, int akm) {
  return e->valid && e->akm == akm && e->ssidLen == ssidLen &&
         !memcmp(e->bssid, bssid, 6) && (!ssidLen || !memcmp(e->ssid, ssid, ssidLen));
}

static int pmksaCacheAdd(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                         int akm, const uint8_t pmk[32], const uint8_t pmkid[16],
                         uint32_t lifetimeSec, uint64_t nowMs) {
  if (!bssid || (bssid[0] & 1) || !memcmp(bssid, "\0\0\0\0\0\0", 6) ||
      (ssidLen && !ssid) || ssidLen > 32 || !akm || !pmk || !pmkid ||
      !lifetimeSec || nowMs == UINT64_MAX)
    return -1;
  uint64_t ttlSec = lifetimeSec > PMKSA_MAX_LIFETIME_SEC ? PMKSA_MAX_LIFETIME_SEC : lifetimeSec;
  uint64_t ttlMs = ttlSec * 1000u;
  uint64_t expiresMs = ttlMs >= (UINT64_MAX - 1u - nowMs) ? (UINT64_MAX - 1u) : nowMs + ttlMs;
  struct PmksaEntry *slot = NULL;
  for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++) {
    struct PmksaEntry *e = &staPmksaCache[i];
    if (e->valid && nowMs >= e->expiresMs) forced_memzero(e, sizeof(*e));
    if (pmksaKeyMatch(e, bssid, ssid, ssidLen, akm)) { slot = e; break; }
  }
  if (!slot) {
    for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++) {
      if (!staPmksaCache[i].valid) { slot = &staPmksaCache[i]; break; }
    }
  }
  if (!slot) {
    // ponytail: 16-entry earliest-expiry eviction; grow if roaming across large ESSes.
    slot = &staPmksaCache[0];
    for (unsigned i = 1; i < PMKSA_CACHE_MAX; i++)
      if (staPmksaCache[i].expiresMs < slot->expiresMs) slot = &staPmksaCache[i];
  }
  forced_memzero(slot, sizeof(*slot));
  slot->valid = true;
  memcpy(slot->bssid, bssid, 6);
  if (ssidLen) memcpy(slot->ssid, ssid, ssidLen);
  slot->ssidLen = ssidLen;
  slot->akm = akm;
  memcpy(slot->pmk, pmk, 32);
  memcpy(slot->pmkid, pmkid, 16);
  slot->expiresMs = expiresMs;
  return 0;
}

static bool pmksaCacheLookup(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                             int akm, uint8_t outPmk[32], uint8_t outPmkid[16], uint64_t nowMs) {
  if (!bssid || (ssidLen && !ssid) || ssidLen > 32 || !akm || nowMs == UINT64_MAX)
    return false;
  bool found = false;
  for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++) {
    struct PmksaEntry *e = &staPmksaCache[i];
    if (!e->valid) continue;
    if (nowMs >= e->expiresMs) { forced_memzero(e, sizeof(*e)); continue; }
    if (!found && pmksaKeyMatch(e, bssid, ssid, ssidLen, akm)) {
      if (outPmk) memcpy(outPmk, e->pmk, 32);
      if (outPmkid) memcpy(outPmkid, e->pmkid, 16);
      found = true;
    }
  }
  return found;
}

static void pmksaCacheRemove(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                             int akm, const uint8_t *pmkid) {
  if (!bssid) return;
  for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++) {
    struct PmksaEntry *e = &staPmksaCache[i];
    if (!e->valid || memcmp(e->bssid, bssid, 6)) continue;
    if (akm && (e->akm != akm || e->ssidLen != ssidLen ||
                (ssidLen && (!ssid || memcmp(e->ssid, ssid, ssidLen)))))
      continue;
    if (pmkid && memcmp(e->pmkid, pmkid, 16)) continue;
    forced_memzero(e, sizeof(*e));
  }
}

static int pmksaCacheStoreCb(struct WpaSession *w, const uint8_t *bssid,
                             const uint8_t *id, const uint8_t *pmk,
                             size_t length, uint32_t lifetime, int akmp) {
  if (!w || !w->ap || length != 32) return -1;
  return pmksaCacheAdd(bssid, w->ap->ssid, w->ap->ssidLength, akmp, pmk, id, lifetime, monotonicMs());
}

static void pmksaCacheRemoveCb(struct WpaSession *w, const uint8_t *bssid, const uint8_t *id) {
  (void)w;
  pmksaCacheRemove(bssid, NULL, 0, 0, id);
}

// Session-scoped WFA Transition Disable set (received in MIC-verified EAPOL-Key M3).
#define TD_MAX_ENTRIES 16
struct TransitionDisableEntry {
  bool valid;
  uint8_t ssid[32], ssidLen, bitmap;
};
static struct TransitionDisableEntry tdEntries[TD_MAX_ENTRIES];
static unsigned tdNextSlot;

static void tdClear(void) {
  forced_memzero(tdEntries, sizeof(tdEntries));
  tdNextSlot = 0;
}

static void tdRecord(const uint8_t *ssid, uint8_t ssidLen, uint8_t bitmap) {
  if (!ssid || !ssidLen || ssidLen > 32 || !bitmap) return;
  for (unsigned i = 0; i < TD_MAX_ENTRIES; i++) {
    if (tdEntries[i].valid && tdEntries[i].ssidLen == ssidLen &&
        !memcmp(tdEntries[i].ssid, ssid, ssidLen)) {
      tdEntries[i].bitmap |= bitmap;
      return;
    }
  }
  // ponytail: 16-SSID FIFO set for current session; no persistent storage.
  unsigned idx = TD_MAX_ENTRIES;
  for (unsigned i = 0; i < TD_MAX_ENTRIES; i++)
    if (!tdEntries[i].valid) { idx = i; break; }
  if (idx == TD_MAX_ENTRIES) idx = tdNextSlot++ % TD_MAX_ENTRIES;
  forced_memzero(&tdEntries[idx], sizeof(tdEntries[idx]));
  tdEntries[idx].valid = true;
  tdEntries[idx].ssidLen = ssidLen;
  memcpy(tdEntries[idx].ssid, ssid, ssidLen);
  tdEntries[idx].bitmap = bitmap;
}

static uint8_t tdLookup(const uint8_t *ssid, uint8_t ssidLen) {
  if (!ssid || !ssidLen || ssidLen > 32) return 0;
  for (unsigned i = 0; i < TD_MAX_ENTRIES; i++) {
    if (tdEntries[i].valid && tdEntries[i].ssidLen == ssidLen &&
        !memcmp(tdEntries[i].ssid, ssid, ssidLen))
      return tdEntries[i].bitmap;
  }
  return 0;
}

static void wpaTransitionDisable(void *ctx, uint8_t bitmap) {
  struct WpaSession *w = ctx;
  if (!w || !w->ap || !bitmap) return;
  tdRecord(w->ap->ssid, w->ap->ssidLength, bitmap);
  if (bitmap & TRANSITION_DISABLE_WPA3_PERSONAL)
    puts("INFO: WFA Transition Disable (WPA3-Personal) recorded; refusing WPA2-PSK downgrade this session");
  if (bitmap & TRANSITION_DISABLE_ENHANCED_OPEN)
    puts("INFO: WFA Transition Disable (Enhanced Open) recorded; refusing plaintext Open downgrade this session");
  if (bitmap & TRANSITION_DISABLE_WPA3_ENTERPRISE)
    puts("INFO: WFA Transition Disable (WPA3-Enterprise) recorded; requiring SHA256+PMF 802.1X this session");
}

// OWE (RFC 8110) ephemeral ECDH P-256 (group 19) state, zeroed after association.
static struct {
  struct crypto_ecdh *ecdh;
  uint8_t ownPub[32], pmk[32], pmkid[16];
  bool ready, hasPending, reusedCache;
} staOwe;

static void oweClearPending(void) {
  if (staOwe.ecdh) crypto_ecdh_deinit(staOwe.ecdh);
  forced_memzero(&staOwe, sizeof(staOwe));
}

static int owePrepareAssocReq(void) {
  oweClearPending();
  struct crypto_ecdh *ecdh = crypto_ecdh_init(OWE_DH_GROUP);
  if (!ecdh) return -1;
  struct wpabuf *pub = crypto_ecdh_get_pubkey(ecdh, 0);
  if (pub) pub = wpabuf_zeropad(pub, 32);
  if (!pub || wpabuf_len(pub) != 32) {
    wpabuf_free(pub);
    crypto_ecdh_deinit(ecdh);
    return -1;
  }
  memcpy(staOwe.ownPub, wpabuf_head(pub), 32);
  wpabuf_free(pub);
  staOwe.ecdh = ecdh;
  staOwe.ready = true;
  return 0;
}

static size_t oweBuildDhIe(const uint8_t pub[32], uint8_t *out, size_t cap) {
  // Ext IE 255, len 35 (1B ext + 2B LE group + 32B P-256 x-coord), ext 32, group 19.
  if (!pub || !out || cap < 37) return 0;
  out[0] = WLAN_EID_EXTENSION;
  out[1] = 35;
  out[2] = WLAN_EID_EXT_OWE_DH_PARAM;
  WPA_PUT_LE16(out + 3, OWE_DH_GROUP);
  memcpy(out + 5, pub, 32);
  return 37;
}

static size_t oweAppendAssocReqIe(uint8_t *out, size_t cap) {
  if (!staOwe.ready) return 0;
  return oweBuildDhIe(staOwe.ownPub, out, cap);
}

// RFC 8110 §4.4: PMKID = Truncate-128(SHA-256(C || A)),
// PRK = HMAC-SHA256(C || A || le16(19), z), PMK = HKDF-Expand(PRK, "OWE Key Generation", 32).
static int oweDeriveKeys(struct crypto_ecdh *ecdh, const uint8_t ownPub[32],
                         const uint8_t peerPub[32], bool isApRole,
                         uint8_t outPmk[32], uint8_t outPmkid[16]) {
  if (!ecdh || !ownPub || !peerPub || !outPmk || !outPmkid) return -1;
  if (!memcmp(ownPub, peerPub, 32)) return -1; // Reject reflected public key.
  struct wpabuf *secret = crypto_ecdh_set_peerkey(ecdh, 0, peerPub, 32);
  if (!secret || wpabuf_len(secret) > 32) {
    if (secret) wpabuf_clear_free(secret);
    return -1;
  }
  uint8_t z[32];
  memset(z, 0, sizeof(z));
  memcpy(z + (32 - wpabuf_len(secret)), wpabuf_head(secret), wpabuf_len(secret));
  wpabuf_clear_free(secret);
  const uint8_t *c = isApRole ? peerPub : ownPub;
  const uint8_t *a = isApRole ? ownPub : peerPub;
  uint8_t pmkidHash[32], hkey[66], prk[32];
  const uint8_t *addr[2] = {c, a};
  size_t lens[2] = {32, 32};
  static const char info[] = "OWE Key Generation";
  int res = -1;
  if (!sha256_vector(2, addr, lens, pmkidHash)) {
    memcpy(hkey, c, 32);
    memcpy(hkey + 32, a, 32);
    WPA_PUT_LE16(hkey + 64, OWE_DH_GROUP);
    if (!hmac_sha256(hkey, sizeof(hkey), z, sizeof(z), prk) &&
        !hmac_sha256_kdf(prk, sizeof(prk), NULL, (const uint8_t *)info, sizeof(info) - 1, outPmk, 32)) {
      memcpy(outPmkid, pmkidHash, 16);
      res = 0;
    }
  }
  forced_memzero(z, sizeof(z));
  forced_memzero(pmkidHash, sizeof(pmkidHash));
  forced_memzero(hkey, sizeof(hkey));
  forced_memzero(prk, sizeof(prk));
  return res;
}

static int oweProcessAssocResp(const struct Beacon *ap, const uint8_t *frame, size_t length) {
  if (!ap || !frame || length < 34 || !staOwe.ready || !staOwe.ecdh) {
    oweClearPending();
    return -1;
  }
  size_t end = length - 4;
  const uint8_t *rsnIe = NULL, *dhParam = NULL;
  size_t rsnLen = 0, dhLen = 0;
  for (size_t p = 30; p < end;) {
    if (end - p < 2 || frame[p + 1] > end - p - 2) { oweClearPending(); return -1; }
    uint8_t id = frame[p], n = frame[p + 1];
    if (id == WLAN_EID_RSN) {
      if (rsnIe) { oweClearPending(); return -1; }
      rsnIe = frame + p; rsnLen = (size_t)n + 2;
    } else if (id == WLAN_EID_EXTENSION && n >= 1 && frame[p + 2] == WLAN_EID_EXT_OWE_DH_PARAM) {
      if (dhParam) { oweClearPending(); return -1; }
      dhParam = frame + p + 3; dhLen = (size_t)n - 1;
    }
    p += (size_t)n + 2;
  }
  if (!rsnIe) {
    oweClearPending();
    return -1;
  }
  {
    struct wpa_ie_data sec;
    if (wpa_parse_wpa_ie_rsn(rsnIe, rsnLen, &sec) ||
        !(sec.key_mgmt & WPA_KEY_MGMT_OWE) ||
        !(sec.capabilities & WPA_CAPABILITY_MFPC) ||
        !(sec.group_cipher & WPA_CIPHER_CCMP) ||
        !(sec.pairwise_cipher & WPA_CIPHER_CCMP) ||
        (sec.mgmt_group_cipher && !(sec.mgmt_group_cipher & WPA_CIPHER_AES_128_CMAC))) {
      oweClearPending();
      return -1;
    }
    // RFC 8110 §4.5: if AP accepted our cached PMKID, reuse the cached PMK.
    if (ap->hasCachedPmkid && sec.num_pmkid == 1 && sec.pmkid &&
        !memcmp(sec.pmkid, ap->cachedPmkid, 16)) {
      uint8_t cachedPmk[32], cachedPmkid[16];
      if (pmksaCacheLookup(ap->bssid, ap->ssid, ap->ssidLength, WPA_KEY_MGMT_OWE,
                           cachedPmk, cachedPmkid, monotonicMs()) &&
          !memcmp(cachedPmkid, ap->cachedPmkid, 16)) {
        crypto_ecdh_deinit(staOwe.ecdh);
        staOwe.ecdh = NULL;
        staOwe.ready = false;
        memcpy(staOwe.pmk, cachedPmk, 32);
        memcpy(staOwe.pmkid, cachedPmkid, 16);
        forced_memzero(cachedPmk, sizeof(cachedPmk));
        staOwe.hasPending = true;
        staOwe.reusedCache = true;
        return 0;
      }
      forced_memzero(cachedPmk, sizeof(cachedPmk));
    }
  }
  if (!dhParam || dhLen != 34 || WPA_GET_LE16(dhParam) != OWE_DH_GROUP) {
    oweClearPending();
    return -1;
  }
  uint8_t pmk[32], pmkid[16];
  int r = oweDeriveKeys(staOwe.ecdh, staOwe.ownPub, dhParam + 2, false, pmk, pmkid);
  crypto_ecdh_deinit(staOwe.ecdh);
  staOwe.ecdh = NULL;
  staOwe.ready = false;
  if (r) { oweClearPending(); return -1; }
  memcpy(staOwe.pmk, pmk, 32);
  memcpy(staOwe.pmkid, pmkid, 16);
  forced_memzero(pmk, sizeof(pmk));
  staOwe.hasPending = true;
  staOwe.reusedCache = false;
  return 0;
}

static bool oweConsumePending(uint8_t outPmk[32], uint8_t outPmkid[16], bool *outReusedCache) {
  if (!staOwe.hasPending || !outPmk || !outPmkid) { oweClearPending(); return false; }
  memcpy(outPmk, staOwe.pmk, 32);
  memcpy(outPmkid, staOwe.pmkid, 16);
  if (outReusedCache) *outReusedCache = staOwe.reusedCache;
  oweClearPending();
  return true;
}

// Decide AKM and PMF level (0=off, 1=optional/capable, 2=required) for an AP.
// Returns true if the AP is compatible with current secCfg.
static bool selectApSecurity(const struct Beacon *ap, int *outAkm, unsigned *outMfp, bool *outH2e) {
  if (outAkm) *outAkm = 0;
  if (outMfp) *outMfp = 0;
  if (outH2e) *outH2e = false;
  if (!ap || !(ap->capability & 1) || (ap->bssid[0] & 1) ||
      !memcmp(ap->bssid, "\0\0\0\0\0\0", 6) || !ap->rateCount ||
      ap->rateCount > sizeof(ap->rates) || ap->ssidLength > sizeof(ap->ssid))
    return false;
  uint8_t td = tdLookup(ap->ssid, ap->ssidLength);
  if (secCfg.openMode) {
    if (td & TRANSITION_DISABLE_ENHANCED_OPEN) return false;
    if (ap->privacy || ap->rsnLength) return false;
    return true;
  }
  if (secCfg.wpa1Mode) {
    if ((td & TRANSITION_DISABLE_WPA3_PERSONAL) || secCfg.pmfMode == PMF_REQUIRED) return false;
    if (!tkipSelectWpa1(ap, NULL, NULL)) return false;
    if (outAkm) *outAkm = WPA_KEY_MGMT_PSK;
    return true;
  }
  if (secCfg.wepMode) {
    if (secCfg.pmfMode == PMF_REQUIRED) return false;
    return wepSelectAp(ap);
  }
  if (!ap->privacy || !ap->rsnLength || ap->rsnLength > sizeof(ap->rsn)) return false;
  struct wpa_ie_data sec;
  if (wpa_parse_wpa_ie_rsn(ap->rsn, ap->rsnLength, &sec)) return false;
  if (!(sec.group_cipher & WPA_CIPHER_CCMP) || !(sec.pairwise_cipher & WPA_CIPHER_CCMP))
    return false;
  bool apMfpr = (sec.capabilities & WPA_CAPABILITY_MFPR) != 0;
  bool apMfpc = (sec.capabilities & WPA_CAPABILITY_MFPC) != 0;
  if (apMfpr && secCfg.pmfMode == PMF_OFF) return false;
  if (secCfg.pmfMode == PMF_REQUIRED && !apMfpc && !apMfpr) return false;
  int akm = 0;
  bool h2e = (ap->rsnxeLength >= 3) && ((ap->rsnxe[2] & 0x20) != 0);
  if (secCfg.eapMode != EAP_MODE_NONE) {
    bool tdEnt = (td & TRANSITION_DISABLE_WPA3_ENTERPRISE) != 0;
    if ((sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SHA256) &&
        (tdEnt || apMfpr || secCfg.pmfMode == PMF_REQUIRED))
      akm = WPA_KEY_MGMT_IEEE8021X_SHA256;
    else if (!tdEnt && (sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X))
      akm = WPA_KEY_MGMT_IEEE8021X;
    else if (sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SHA256)
      akm = WPA_KEY_MGMT_IEEE8021X_SHA256;
    else
      return false;
  } else if (secCfg.oweMode) {
    if (!(sec.key_mgmt & WPA_KEY_MGMT_OWE)) return false;
    akm = WPA_KEY_MGMT_OWE;
  } else if (secCfg.wpa3Mode) {
    if (!(sec.key_mgmt & WPA_KEY_MGMT_SAE)) return false;
    akm = WPA_KEY_MGMT_SAE;
  } else {
    bool tdWpa3 = (td & TRANSITION_DISABLE_WPA3_PERSONAL) != 0;
    // Auto: refuse WPA2-PSK downgrade once Transition Disable (WPA3-Personal) is recorded.
    if (!tdWpa3 && (sec.key_mgmt & WPA_KEY_MGMT_PSK)) {
      akm = (apMfpr && (sec.key_mgmt & WPA_KEY_MGMT_PSK_SHA256))
        ? WPA_KEY_MGMT_PSK_SHA256 : WPA_KEY_MGMT_PSK;
    } else if (!tdWpa3 && (sec.key_mgmt & WPA_KEY_MGMT_PSK_SHA256)) {
      akm = WPA_KEY_MGMT_PSK_SHA256;
    } else if ((sec.key_mgmt & WPA_KEY_MGMT_SAE) && secCfg.hasPassphrase) {
      akm = WPA_KEY_MGMT_SAE;
    } else if (!tdWpa3 && !secCfg.hasPassphrase && (sec.key_mgmt & WPA_KEY_MGMT_OWE)) {
      // Automatic upgrade on OWE (00:0f:ac:18) beacons only when no passphrase was supplied.
      akm = WPA_KEY_MGMT_OWE;
    } else {
      return false;
    }
  }
  unsigned mfp = 0;
  if (akm == WPA_KEY_MGMT_SAE || akm == WPA_KEY_MGMT_OWE) {
    if (secCfg.pmfMode == PMF_OFF || (!apMfpc && !apMfpr)) return false;
    mfp = 2; // WPA3-SAE and OWE (RFC 8110) mandate PMF.
  } else if (secCfg.eapMode != EAP_MODE_NONE && (td & TRANSITION_DISABLE_WPA3_ENTERPRISE)) {
    if (secCfg.pmfMode == PMF_OFF || (!apMfpc && !apMfpr)) return false;
    mfp = 2;
  } else if (secCfg.pmfMode == PMF_REQUIRED || apMfpr) {
    mfp = 2;
  } else if (secCfg.pmfMode == PMF_OPTIONAL && apMfpc) {
    mfp = 1;
  }
  // If PMF is negotiated, verify group management cipher supports BIP-CMAC-128.
  if (mfp && sec.mgmt_group_cipher && !(sec.mgmt_group_cipher & WPA_CIPHER_AES_128_CMAC))
    return false;
  if (outAkm) *outAkm = akm;
  if (outMfp) *outMfp = mfp;
  if (outH2e) *outH2e = (akm == WPA_KEY_MGMT_SAE) && h2e;
  return true;
}

// Build AssocReq RSN IE (+ optional RSNXE for SAE H2E) matching wpa_supplicant.
static size_t buildAssocRsnIe(const struct Beacon *ap, uint8_t out[64],
                              uint8_t rsnxeOut[8], size_t *rsnxeLen) {
  if (rsnxeLen) *rsnxeLen = 0;
  if (ap->open || (!ap->rsnLength && secCfg.openMode)) return 0;
  int akm = ap->selectedKeyMgmt;
  unsigned mfp = ap->selectedMfp;
  bool h2e = ap->saeH2e;
  if (!akm) {
    if (!selectApSecurity(ap, &akm, &mfp, &h2e)) return 0;
  }
  uint8_t akmType = 2; // WPA2-PSK default
  if (akm == WPA_KEY_MGMT_PSK_SHA256) akmType = 6;
  else if (akm == WPA_KEY_MGMT_SAE) akmType = 8;
  else if (akm == WPA_KEY_MGMT_OWE) akmType = 18;
  else if (akm == WPA_KEY_MGMT_IEEE8021X) akmType = 1;
  else if (akm == WPA_KEY_MGMT_IEEE8021X_SHA256) akmType = 5;
  uint16_t caps = 0;
  if (mfp == 2) caps = WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR;
  else if (mfp == 1) caps = WPA_CAPABILITY_MFPC;
  size_t pos = 0;
  out[pos++] = 48; // WLAN_EID_RSN
  out[pos++] = 0;  // filled below
  WPA_PUT_LE16(out + pos, 1); pos += 2; // RSN version 1
  static const uint8_t ccmp[4] = {0x00,0x0f,0xac,0x04};
  static const uint8_t bip[4]  = {0x00,0x0f,0xac,0x06};
  memcpy(out + pos, ccmp, 4); pos += 4; // Group cipher: CCMP
  WPA_PUT_LE16(out + pos, 1); pos += 2;
  memcpy(out + pos, ccmp, 4); pos += 4; // Pairwise cipher: CCMP
  WPA_PUT_LE16(out + pos, 1); pos += 2;
  out[pos++] = 0x00; out[pos++] = 0x0f; out[pos++] = 0xac; out[pos++] = akmType;
  WPA_PUT_LE16(out + pos, caps); pos += 2;
  if (ap->hasCachedPmkid) {
    WPA_PUT_LE16(out + pos, 1); pos += 2; // PMKID count = 1
    memcpy(out + pos, ap->cachedPmkid, 16); pos += 16;
  } else if (mfp) {
    WPA_PUT_LE16(out + pos, 0); pos += 2; // PMKID count = 0
  }
  if (mfp) {
    memcpy(out + pos, bip, 4); pos += 4;  // Group management cipher: BIP-CMAC-128
  }
  out[1] = (uint8_t)(pos - 2);
  if (rsnxeOut && rsnxeLen && akm == WPA_KEY_MGMT_SAE && h2e) {
    rsnxeOut[0] = 244; // WLAN_EID_RSNX
    rsnxeOut[1] = 1;
    rsnxeOut[2] = 0x20; // SAE H2E supported (bit 5)
    *rsnxeLen = 3;
  }
  return pos;
}

// IEEE 802.11w BIP-CMAC-128 MMIE verification on broadcast/multicast robust mgmt frames.
// Input retains the 4-byte FCS. Advances w->igtkIpn[slot] only on valid MIC.
static bool bipVerify(struct WpaSession *w, const uint8_t *frame, size_t length) {
  // 24B mgmt hdr + >=2B body + 18B MMIE + 4B FCS = >=48B.
  if (!w || !w->pmfActive || !frame || length < 48) return false;
  size_t noFcs = length - 4;
  const uint8_t *mmie = frame + noFcs - 18;
  if (mmie[0] != 76 || mmie[1] != 16) return false; // WLAN_EID_MMIE
  uint16_t keyId = WPA_GET_LE16(mmie + 2);
  if (keyId != 4 && keyId != 5) return false;
  unsigned slot = (unsigned)(keyId - 4);
  if (!w->igtkSet[slot]) return false;
  uint64_t ipn = 0;
  for (unsigned i = 0; i < 6; i++) ipn |= (uint64_t)mmie[4 + i] << (8 * i);
  if (ipn <= w->igtkIpn[slot]) return false;
  uint8_t aad[20];
  aad[0] = frame[0];
  aad[1] = frame[1] & 0xc7; // Mask Retry (3), PwrMgt (4), MoreData (5).
  memcpy(aad + 2, frame + 4, 18); // A1, A2, A3
  const uint8_t zeroMic[8] = {0};
  const uint8_t *addr[3] = {aad, frame + 24, zeroMic};
  size_t len[3] = {sizeof(aad), (size_t)(mmie + 10 - (frame + 24)), sizeof(zeroMic)};
  uint8_t mac[16];
  if (omac1_aes_128_vector(w->igtk[slot], 3, addr, len, mac)) {
    forced_memzero(mac, sizeof(mac));
    return false;
  }
  uint8_t diff = 0;
  for (unsigned i = 0; i < 8; i++) diff |= mac[i] ^ mmie[10 + i];
  forced_memzero(mac, sizeof(mac));
  if (diff) return false;
  w->igtkIpn[slot] = ipn;
  return true;
}

// IEEE 802.11w BIP-CMAC-128 MMIE generator (used by selftest & AP PMF).
static size_t bipProtect(const uint8_t igtk[16], uint16_t keyId, uint64_t ipn,
                         uint8_t *frame, size_t lenNoFcs, size_t capacity) {
  if (!igtk || (keyId != 4 && keyId != 5) || lenNoFcs < 26 || lenNoFcs + 18 > capacity) return 0;
  uint8_t *mmie = frame + lenNoFcs;
  mmie[0] = 76; mmie[1] = 16;
  WPA_PUT_LE16(mmie + 2, keyId);
  for (unsigned i = 0; i < 6; i++) mmie[4 + i] = (uint8_t)(ipn >> (8 * i));
  memset(mmie + 10, 0, 8);
  uint8_t aad[20];
  aad[0] = frame[0];
  aad[1] = frame[1] & 0xc7;
  memcpy(aad + 2, frame + 4, 18);
  const uint8_t *addr[2] = {aad, frame + 24};
  size_t len[2] = {sizeof(aad), (lenNoFcs - 24) + 18};
  uint8_t mac[16];
  if (omac1_aes_128_vector(igtk, 2, addr, len, mac)) {
    forced_memzero(mac, sizeof(mac));
    return 0;
  }
  memcpy(mmie + 10, mac, 8);
  forced_memzero(mac, sizeof(mac));
  return lenNoFcs + 18;
}

// IEEE 802.11w CCMP AAD (22 bytes) + Nonce (13 bytes, flags=0x10 for management).
static bool ccmpMgmtHeader(const uint8_t *frame, size_t length, uint64_t pn,
                           uint8_t aad[22], uint8_t nonce[13]) {
  if (!frame || length < 24 || (frame[0] & 0x0c) != 0) return false;
  aad[0] = frame[0];
  aad[1] = (frame[1] & 0xc7) | 0x40;
  memcpy(aad + 2, frame + 4, 18);
  aad[20] = frame[22] & 0x0f;
  aad[21] = 0;
  nonce[0] = 0x10; // Management bit set (IEEE 802.11-2020 12.5.3.3.4).
  memcpy(nonce + 1, frame + 10, 6); // A2 (TA)
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8 * i));
  return true;
}

// Encrypt a unicast robust management frame (no FCS) into a TX buffer (with 40B descriptor).
static size_t ccmpMgmtEncrypt(struct WpaSession *w, const uint8_t *mgmtNoFcs,
                              size_t mgmtLen, uint8_t buffer[4096], unsigned queue) {
  if (!w || !w->pmfActive || !w->keySet[4] || !mgmtNoFcs || mgmtLen < 26 || mgmtLen > 3900 ||
      w->mgmtTxPn >= UINT64_C(0xffffffffffff)) return 0;
  uint64_t pn = ++w->mgmtTxPn;
  memset(buffer, 0, 80);
  uint8_t *frame = buffer + 40;
  memcpy(frame, mgmtNoFcs, 24);
  frame[1] = (frame[1] & 0xc7) | 0x40; // Set Protected bit.
  uint8_t *iv = frame + 24;
  iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[2] = 0; iv[3] = 0x20;
  for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
  uint8_t aad[22], nonce[13];
  size_t bodyLen = mgmtLen - 24;
  if (!ccmpMgmtHeader(frame, 24, pn, aad, nonce) ||
      ccm(true, w->keys[4], nonce, aad, sizeof(aad), mgmtNoFcs + 24, bodyLen,
          iv + 8, iv + 8 + bodyLen))
    return 0;
  txDescriptor(buffer, 24 + 16 + bodyLen, w->ap->channel, queue);
  return 40 + 24 + 16 + bodyLen;
}

// Decrypt a unicast robust management frame (input retains 4B FCS).
// Writes plaintext 24B header (Protected cleared) + plaintext body + 4B dummy FCS into out.
// Returns total length including 4B FCS (for uniform downstream parsers), or 0 on error.
static size_t ccmpMgmtDecrypt(struct WpaSession *w, const uint8_t *frame,
                              size_t length, uint8_t out[4096]) {
  if (!w || !w->pmfActive || !w->keySet[4] || !frame || length < 46 || length > 4096 ||
      (frame[0] & 0x0c) != 0 || !(frame[1] & 0x40) ||
      memcmp(frame + 4, w->own, 6) || memcmp(frame + 10, w->ap->bssid, 6) ||
      memcmp(frame + 16, w->ap->bssid, 6))
    return 0;
  const uint8_t *iv = frame + 24;
  if (iv[2] || iv[3] != 0x20) return 0; // Pairwise key_id 0 + ExtIV only.
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  if (pn <= w->mgmtRxPn) return 0;
  size_t bodyLen = length - 24 - 20; // 8B IV + 8B MIC + 4B FCS
  if (!bodyLen || 24 + bodyLen + 4 > 4096) return 0;
  uint8_t aad[22], nonce[13], tag[8];
  if (!ccmpMgmtHeader(frame, length, pn, aad, nonce)) return 0;
  memcpy(tag, frame + length - 12, 8);
  memcpy(out, frame, 24);
  out[1] &= (uint8_t)~0x40;
  if (ccm(false, w->keys[4], nonce, aad, sizeof(aad), iv + 8, bodyLen, out + 24, tag))
    return 0;
  w->mgmtRxPn = pn;
  uint32_t fcs = (uint32_t)crc32(0, out, (uInt)(24 + bodyLen));
  WPA_PUT_LE32(out + 24 + bodyLen, fcs);
  return 24 + bodyLen + 4;
}

// Check if an Action category is a Robust Action frame under IEEE 802.11w.
static bool isRobustActionCategory(uint8_t cat) {
  // Public (4), HT (7), Unprotected WNM (11), Self-Protected (15), Vendor Unprotected (127) are not robust.
  return cat == 0 || cat == 1 || cat == 2 || cat == 3 || cat == 5 || cat == 6 ||
         cat == 8 || cat == 9 || cat == 10 || cat == 12 || cat == 13 || cat == 14 ||
         cat == 16 || cat == 17 || cat == 18 || cat == 19 || cat == 20 || cat == 21 ||
         cat == 126;
}

// Queue an encrypted SA Query Response (Category 8, Action 1) matching peer's 2-byte Transaction ID.
static bool queueSaQueryResponse(struct WpaSession *w, const uint8_t *plainMgmt, size_t lenWithFcs) {
  if (!w || !w->pmfActive || !w->keySet[4] || lenWithFcs < 32 ||
      plainMgmt[0] != 0xd0 || plainMgmt[24] != 8 || plainMgmt[25] != 0)
    return false;
  uint8_t raw[28] = {0};
  raw[0] = 0xd0;
  memcpy(raw + 4, w->ap->bssid, 6);
  memcpy(raw + 10, w->own, 6);
  memcpy(raw + 16, w->ap->bssid, 6);
  raw[24] = 8; // WLAN_ACTION_SA_QUERY
  raw[25] = 1; // WLAN_SA_QUERY_RESPONSE
  raw[26] = plainMgmt[26];
  raw[27] = plainMgmt[27];
  uint8_t enc[4096];
  size_t n = ccmpMgmtEncrypt(w, raw, sizeof(raw), enc, 18);
  if (!n || n > sizeof(w->saQueryReply)) return false;
  memcpy(w->saQueryReply, enc, n);
  w->saQueryReplyLen = n;
  return true;
}

// Build an 802.11 SAE Authentication frame (alg=3, seq=1|2, status, payload).
static size_t saeAuthFrame(uint8_t buffer[1024], const struct Beacon *ap, const uint8_t own[6],
                           uint16_t seq, uint16_t status, const uint8_t *payload, size_t payloadLen) {
  if (payloadLen > 800) return 0;
  memset(buffer, 0, 1024);
  uint8_t *f = buffer + 40;
  f[0] = 0xb0;
  memcpy(f + 4, ap->bssid, 6);
  memcpy(f + 10, own, 6);
  memcpy(f + 16, ap->bssid, 6);
  WPA_PUT_LE16(f + 24, 3); // WLAN_AUTH_SAE
  WPA_PUT_LE16(f + 26, seq);
  WPA_PUT_LE16(f + 28, status);
  if (payloadLen) memcpy(f + 30, payload, payloadLen);
  txDescriptor(buffer, 30 + payloadLen, ap->channel, 18);
  return 40 + 30 + payloadLen;
}

// Extract SAE anti-clogging token from peer Auth(seq=1, status=76) body (bytes after status).
// Per IEEE 802.11-2020 12.4.4.2 (and hostapd comeback_token.c), both H&P and H2E start
// with the 2-byte LE Finite Cyclic Group, followed by raw token (H&P) or Ext IE 255/93 (H2E).
static struct wpabuf *saeExtractToken(const uint8_t *body, size_t bodyLen, bool h2e) {
  if (!body || bodyLen < 2 || WPA_GET_LE16(body) != 19) return NULL;
  const uint8_t *p = body + 2;
  size_t rem = bodyLen - 2;
  if (!rem) return NULL;
  if (h2e) {
    for (size_t off = 0; off + 2 <= rem;) {
      uint8_t id = p[off], n = p[off + 1];
      if (n > rem - off - 2) break;
      if (id == 255 && n >= 2 && p[off + 2] == 93)
        return wpabuf_alloc_copy(p + off + 3, n - 1);
      off += 2 + n;
    }
    return NULL;
  }
  return wpabuf_alloc_copy(p, rem);
}

// Run full WPA3-SAE Commit + Confirm exchange on USB before Association.
// Supports Group 19 (NIST P-256), Hunting-and-Pecking and H2E, and anti-clogging tokens.
static int saeAuthenticate(libusb_device_handle *usb, const struct Beacon *ap,
                           const uint8_t own[6], const char *passphrase,
                           uint8_t pmk[32], uint8_t pmkid[16], int *outSaePwe) {
  if (!ap || !own || !passphrase || !*passphrase || !pmk || !pmkid)
    return LIBUSB_ERROR_INVALID_PARAM;
  bool h2e = ap->saeH2e;
  if (outSaePwe) *outSaePwe = h2e ? 1 : 0;
  struct sae_data sae;
  memset(&sae, 0, sizeof(sae));
  sae.akmp = WPA_KEY_MGMT_SAE;
  int groups[2] = {19, 0};
  struct sae_pt *pt = NULL;
  struct wpabuf *token = NULL;
  int result = LIBUSB_ERROR_OTHER;
  if (sae_set_group(&sae, 19)) { result = LIBUSB_ERROR_NOT_SUPPORTED; goto done; }
  if (h2e) {
    pt = sae_derive_pt(groups, ap->ssid, ap->ssidLength,
                       (const uint8_t *)passphrase, strlen(passphrase), NULL, 0);
    if (!pt || sae_prepare_commit_pt(&sae, pt, own, ap->bssid, NULL, NULL)) {
      result = LIBUSB_ERROR_OTHER; goto done;
    }
  } else {
    if (sae_prepare_commit(own, ap->bssid, (const uint8_t *)passphrase, strlen(passphrase), &sae)) {
      result = LIBUSB_ERROR_OTHER; goto done;
    }
  }
  uint8_t tx[1024], rxBuf[32768];
  bool committed = false, confirmed = false;
  for (unsigned attempt = 0; attempt < 4 && !committed && !interrupted; attempt++) {
    struct wpabuf *commit = wpabuf_alloc(512);
    if (!commit) { result = LIBUSB_ERROR_NO_MEM; goto done; }
    if (sae_write_commit(&sae, commit, token, NULL, 0)) {
      wpabuf_free(commit); result = LIBUSB_ERROR_OTHER; goto done;
    }
    size_t txLen = saeAuthFrame(tx, ap, own, 1, h2e ? 126 : 0, wpabuf_head(commit), wpabuf_len(commit));
    wpabuf_free(commit);
    if (!txLen) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
    result = transmitFrame(usb, 0x09, tx, txLen);
    if (result < 0) goto done;
    uint64_t start = monotonicMs(), now = start;
    bool retryWithToken = false;
    while (!interrupted && now != UINT64_MAX && now - start < 2000) {
      int received = 0;
      int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, 100);
      if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) { result = r; goto done; }
      for (size_t off = 0; off + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + off, (size_t)received - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h || rx.length < 34 || rx.frame[0] != 0xb0 ||
            (rx.frame[1] & 0x47) != 0 || (rx.frame[22] & 15) != 0 ||
            memcmp(rx.frame + 4, own, 6) || memcmp(rx.frame + 10, ap->bssid, 6) ||
            memcmp(rx.frame + 16, ap->bssid, 6)) continue;
        if (WPA_GET_LE16(rx.frame + 24) != 3) continue;
        uint16_t seq = WPA_GET_LE16(rx.frame + 26), status = WPA_GET_LE16(rx.frame + 28);
        size_t bodyLen = rx.length - 34; // minus 30B hdr and 4B FCS
        const uint8_t *body = rx.frame + 30;
        if (seq == 1 && status == 76) { // ANTI_CLOGGING_TOKEN_REQ
          struct wpabuf *cand = saeExtractToken(body, bodyLen, h2e);
          if (!cand) continue; // Ignore malformed/spoofed token request.
          wpabuf_free(token);
          token = cand;
          retryWithToken = true;
          break;
        }
        if (seq == 1 && status == (h2e ? 126u : 0u)) {
          const uint8_t *unusedTok = NULL; size_t unusedTokLen = 0;
          uint16_t parseRes = sae_parse_commit(&sae, body, bodyLen, &unusedTok, &unusedTokLen,
                                               groups, h2e ? 1 : 0, NULL);
          if (parseRes != 0 || sae_process_commit(&sae)) {
            fprintf(stderr, "WPA3-SAE ignoring invalid peer commit: status=%u\n", parseRes);
            continue;
          }
          committed = true;
          break;
        }
        if (seq == 1 && status != 0) {
          fprintf(stderr, "WPA3-SAE commit rejected by AP: status=%u\n", status);
          result = LIBUSB_ERROR_ACCESS; goto done;
        }
      }
      if (committed || retryWithToken) break;
      now = monotonicMs();
    }
  }
  if (!committed) { result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT; goto done; }
  for (unsigned attempt = 0; attempt < 3 && !confirmed && !interrupted; attempt++) {
    struct wpabuf *confirm = wpabuf_alloc(128);
    if (!confirm) { result = LIBUSB_ERROR_NO_MEM; goto done; }
    if (sae_write_confirm(&sae, confirm)) {
      wpabuf_free(confirm); result = LIBUSB_ERROR_OTHER; goto done;
    }
    size_t txLen = saeAuthFrame(tx, ap, own, 2, 0, wpabuf_head(confirm), wpabuf_len(confirm));
    wpabuf_free(confirm);
    if (!txLen) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
    result = transmitFrame(usb, 0x09, tx, txLen);
    if (result < 0) goto done;
    uint64_t start = monotonicMs(), now = start;
    while (!interrupted && now != UINT64_MAX && now - start < 2000) {
      int received = 0;
      int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, 100);
      if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) { result = r; goto done; }
      for (size_t off = 0; off + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + off, (size_t)received - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h || rx.length < 34 || rx.frame[0] != 0xb0 ||
            (rx.frame[1] & 0x47) != 0 || (rx.frame[22] & 15) != 0 ||
            memcmp(rx.frame + 4, own, 6) || memcmp(rx.frame + 10, ap->bssid, 6) ||
            memcmp(rx.frame + 16, ap->bssid, 6)) continue;
        if (WPA_GET_LE16(rx.frame + 24) != 3) continue;
        uint16_t seq = WPA_GET_LE16(rx.frame + 26), status = WPA_GET_LE16(rx.frame + 28);
        size_t bodyLen = rx.length - 34;
        const uint8_t *body = rx.frame + 30;
        if (seq == 2) {
          if (status != 0 || sae_check_confirm(&sae, body, bodyLen, NULL)) {
            fprintf(stderr, "WPA3-SAE confirm rejected: status=%u\n", status);
            result = LIBUSB_ERROR_ACCESS; goto done;
          }
          confirmed = true;
          break;
        }
      }
      if (confirmed) break;
      now = monotonicMs();
    }
  }
  if (!confirmed) { result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT; goto done; }
  memcpy(pmk, sae.pmk, 32);
  memcpy(pmkid, sae.pmkid, 16);
  printf("PASS: WPA3-SAE authentication succeeded (%s, group 19)\n", h2e ? "H2E" : "H&P");
  result = 0;
done:
  wpabuf_free(token);
  sae_clear_data(&sae);
  if (pt) sae_deinit_pt(pt);
  return result;
}

// 802.1X EAPOL supplicant integration (PEAP-MSCHAPv2, EAP-TTLS, EAP-TLS).
static bool eapMethodsRegistered;
static OSSL_PROVIDER *osslDefaultProvider, *osslLegacyProvider;

static void ensureEapProvidersRegistered(void) {
  if (!osslDefaultProvider) osslDefaultProvider = OSSL_PROVIDER_load(NULL, "default");
  if (!osslLegacyProvider) osslLegacyProvider = OSSL_PROVIDER_load(NULL, "legacy");
  if (!eapMethodsRegistered) {
    (void)eap_peer_tls_register();
    (void)eap_peer_peap_register();
    (void)eap_peer_ttls_register();
    (void)eap_peer_fast_register();
    (void)eap_peer_teap_register();
    (void)eap_peer_mschapv2_register();
    (void)eap_peer_gtc_register();
    (void)eap_peer_md5_register();
    (void)eap_peer_pwd_register();
    eapMethodsRegistered = true;
  }
}

static int eapolSendCb(void *ctx, int type, const uint8_t *buf, size_t len) {
  struct WpaSession *w = ctx;
  if (!w || len > 2044) return -1;
  uint8_t packet[2048];
  packet[0] = 2; // EAPOL version 2
  packet[1] = (uint8_t)type;
  WPA_PUT_BE16(packet + 2, (uint16_t)len);
  if (len) memcpy(packet + 4, buf, len);
  // If an unsent 4-byte EAPOL-Start is sitting in w->pending, supersede it with EAP-Response.
  if (w->pendingLength == 76 && w->pending[40 + 24 + 8 + 1] == 1 && type == 0) {
    forced_memzero(w->pending, sizeof(w->pending));
    w->pendingLength = 0;
  }
  int r = wpaQueue(w, w->ap->bssid, 0x888e, packet, len + 4);
  forced_memzero(packet, len + 4);
  return r;
}

static void eapolDoneCb(void *ctx) {
  struct WpaSession *w = ctx;
  if (!w || !w->eapol || !w->sm) return;
  uint8_t msk[32];
  if (eapol_sm_get_key(w->eapol, msk, sizeof(msk)) == 0) {
    wpa_sm_set_pmk(w->sm, msk, sizeof(msk), NULL, w->ap->bssid);
    if (sidecarKeylogFd >= 0) (void)sidecarKeylogWritePmk(msk);
    puts("PASS: 802.1X EAP authentication succeeded; PMK installed for 4-way handshake");
  }
  forced_memzero(msk, sizeof(msk));
}

static void eapolPortCb(void *ctx, int authorized) {
  struct WpaSession *w = ctx;
  if (!w) return;
  if (!authorized && w->eapol && eapol_sm_failed(w->eapol)) {
    w->failure = LIBUSB_ERROR_ACCESS;
    wpaState(w, WPA_DISCONNECTED);
  }
}

// Create or open a regular EAP-FAST PAC file with mode 0600, refusing symlinks,
// non-regular files (FIFOs/devices/dirs), "-", and "blob://" without truncating.
static int validateAndPreparePacFile(const char *path) {
  if (!path || !path[0] || !strcmp(path, "-") || !strncmp(path, "blob://", 7)) {
    errno = EINVAL;
    return -1;
  }
  int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st)) {
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return -1;
  }
  if (!S_ISREG(st.st_mode)) {
    close(fd);
    errno = EINVAL;
    return -1;
  }
  if (fchmod(fd, 0600)) {
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return -1;
  }
  close(fd);
  return 0;
}

static int startEapolSupplicant(struct WpaSession *w) {
  if (!w || !w->sm || secCfg.eapMode == EAP_MODE_NONE) return 0;
  ensureEapProvidersRegistered();
  struct eapol_ctx *ectx = calloc(1, sizeof(*ectx));
  if (!ectx) return -1;
  ectx->ctx = w;
  ectx->eapol_send_ctx = w;
  ectx->eapol_send = eapolSendCb;
  ectx->eapol_done_cb = eapolDoneCb;
  ectx->port_cb = eapolPortCb;
  ectx->openssl_ciphers = "DEFAULT:!EXP:!LOW";
  w->eapol = eapol_sm_init(ectx);
  if (!w->eapol) { free(ectx); return -1; }
  memset(&w->eapPeerCfg, 0, sizeof(w->eapPeerCfg));
  memset(w->eapMethods, 0, sizeof(w->eapMethods));
  w->eapMethods[0].vendor = EAP_VENDOR_IETF;
  if (secCfg.eapMode == EAP_MODE_PEAP) w->eapMethods[0].method = EAP_TYPE_PEAP;
  else if (secCfg.eapMode == EAP_MODE_TTLS) w->eapMethods[0].method = EAP_TYPE_TTLS;
  else if (secCfg.eapMode == EAP_MODE_PWD) w->eapMethods[0].method = EAP_TYPE_PWD;
  else if (secCfg.eapMode == EAP_MODE_FAST) w->eapMethods[0].method = EAP_TYPE_FAST;
  else if (secCfg.eapMode == EAP_MODE_TEAP) w->eapMethods[0].method = EAP_TYPE_TEAP;
  else w->eapMethods[0].method = EAP_TYPE_TLS;
  w->eapMethods[1].vendor = EAP_VENDOR_IETF;
  w->eapMethods[1].method = EAP_TYPE_NONE;
  w->eapPeerCfg.eap_methods = w->eapMethods;
  w->eapPeerCfg.identity = (uint8_t *)secCfg.eapIdentity;
  w->eapPeerCfg.identity_len = strlen(secCfg.eapIdentity);
  if (secCfg.eapAnonIdentity[0]) {
    w->eapPeerCfg.anonymous_identity = (uint8_t *)secCfg.eapAnonIdentity;
    w->eapPeerCfg.anonymous_identity_len = strlen(secCfg.eapAnonIdentity);
  }
  if (secCfg.eapMode == EAP_MODE_PWD) {
    w->eapPeerCfg.password = (uint8_t *)secCfg.eapPassword;
    w->eapPeerCfg.password_len = strlen(secCfg.eapPassword);
  } else if (secCfg.eapMode != EAP_MODE_TLS) {
    w->eapPeerCfg.password = (uint8_t *)secCfg.eapPassword;
    w->eapPeerCfg.password_len = strlen(secCfg.eapPassword);
    w->eapPeerCfg.phase2 = (char *)(secCfg.eapPhase2[0] ? secCfg.eapPhase2 : "auth=MSCHAPV2");
    if (secCfg.eapMode == EAP_MODE_FAST) {
      if (validateAndPreparePacFile(secCfg.eapPacFile) != 0) {
        fprintf(stderr, "EAP-FAST requires a regular --pac-file PATH: %s\n", strerror(errno));
        eapol_sm_deinit(w->eapol);
        w->eapol = NULL;
        return -1;
      }
      w->eapPeerCfg.pac_file = secCfg.eapPacFile;
      w->eapPeerCfg.phase1 = "fast_provisioning=2 tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1";
    } else {
      w->eapPeerCfg.phase1 = "tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1";
    }
  } else {
    w->eapPeerCfg.cert.client_cert = secCfg.eapClientCert[0] ? secCfg.eapClientCert : NULL;
    w->eapPeerCfg.cert.private_key = secCfg.eapPrivateKey[0] ? secCfg.eapPrivateKey : NULL;
    w->eapPeerCfg.cert.private_key_passwd = secCfg.eapPassword[0] ? secCfg.eapPassword : NULL;
    w->eapPeerCfg.phase1 = "tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1";
  }
  static char derivedEapDomain[256];
  derivedEapDomain[0] = '\0';
  if (!secCfg.eapNoCaVerify && secCfg.eapMode != EAP_MODE_PWD) {
    w->eapPeerCfg.cert.ca_cert = secCfg.eapCaCert[0] ? secCfg.eapCaCert : "/etc/ssl/cert.pem";
    if (secCfg.eapDomainSuffix[0]) {
      w->eapPeerCfg.cert.domain_suffix_match = secCfg.eapDomainSuffix;
    } else if (!secCfg.eapCaCert[0]) {
      const char *at = strrchr(secCfg.eapIdentity, '@');
      if (at && at[1] && strlen(at + 1) < sizeof(derivedEapDomain) && anqpValidRealmArg(at + 1)) {
        snprintf(derivedEapDomain, sizeof(derivedEapDomain), "%s", at + 1);
        w->eapPeerCfg.cert.domain_suffix_match = derivedEapDomain;
      } else {
        fputs("warning: 802.1X using system CA bundle without --eap-domain-match or @domain identity\n", stderr);
      }
    }
  }
  w->eapPeerCfg.fragment_size = 1398;
  static const struct eapol_config ecfg = {
    .accept_802_1x_keys = 0, .required_keys = 0, .fast_reauth = 1, .workaround = 1
  };
  eapol_sm_notify_config(w->eapol, &w->eapPeerCfg, &ecfg);
  eapol_sm_notify_portControl(w->eapol, Auto);
  eapol_sm_notify_portEnabled(w->eapol, true);
  eapol_sm_notify_portValid(w->eapol, false);
  wpa_sm_set_eapol(w->sm, w->eapol);
  return 0;
}

static void stopEapolSupplicant(struct WpaSession *w) {
  if (!w || !w->eapol) return;
  if (w->sm) wpa_sm_set_eapol(w->sm, NULL);
  eapol_sm_deinit(w->eapol);
  w->eapol = NULL;
}

static int securitySelftest(void) {
  const uint8_t own[6] = {2,0,0,0,0,2}, bssid[6] = {2,0,0,0,0,1};
  const uint8_t broadcast[6] = {255,255,255,255,255,255};
  // 1. Open network plaintext data encrypt/decrypt + ADDBA acceptance + no plaintext in WPA mode.
  struct Beacon openAp = {.bssid={2,0,0,0,0,1}, .ssid="OpenNet", .ssidLength=7, .channel=6,
    .rates={0x82,0x84,0x8b,0x96,12,24,48,108}, .rateCount=8, .capability=1, .privacy=false, .open=true};
  struct SecurityConfig savedCfg = secCfg;
  secCfg = (struct SecurityConfig){.openMode=true};
  if (!supportedTarget(&openAp)) { secCfg = savedCfg; return 1; }
  uint8_t assocBuf[512];
  size_t assocLen = managementFrame(assocBuf, &openAp, own, 0);
  if (!assocLen) { secCfg = savedCfg; return 1; }
  // Verify AssocReq for Open network has NO RSN IE (ID 48).
  for (size_t p = 40 + 28; p + 2 <= assocLen; p += assocBuf[p + 1] + 2)
    if (assocBuf[p] == 48) { secCfg = savedCfg; return 1; }
  struct WpaSession openW = {0};
  if (startWpa(&openW, &openAp, own, NULL, 1000) || !openW.open || openW.state != WPA_COMPLETED || openW.sm) {
    secCfg = savedCfg; return 1;
  }
  const uint8_t payload[] = {0xaa,0xaa,3,0,0,0,8,0,0x45,0,0,20,1,2,3,4};
  uint8_t txBuf[4096], plain[4096];
  size_t txLen = ccmpEncrypt(&openW, bssid, payload, sizeof(payload), -1, txBuf);
  if (txLen != 40 + 24 + sizeof(payload) || txBuf[41] != 0x01) {
    stopWpa(&openW); secCfg = savedCfg; return 1;
  }
  // Flip to FromDS (AP->STA) with FCS and decrypt in Open mode.
  uint8_t rxOpen[128];
  memcpy(rxOpen, txBuf + 40, 24 + sizeof(payload));
  rxOpen[1] = 0x02; memcpy(rxOpen + 4, own, 6); memcpy(rxOpen + 10, bssid, 6);
  WPA_PUT_LE32(rxOpen + 24 + sizeof(payload), (uint32_t)crc32(0, rxOpen, (uInt)(24 + sizeof(payload))));
  size_t decLen = ccmpDecrypt(&openW, rxOpen, 24 + sizeof(payload) + 4, plain);
  if (decLen != sizeof(payload) || memcmp(plain, payload, sizeof(payload))) {
    stopWpa(&openW); secCfg = savedCfg; return 1;
  }
  // Verify WPA session rejects that exact plaintext frame.
  struct WpaSession closedW = {.ap=&openAp, .state=WPA_COMPLETED, .open=false};
  memcpy(closedW.own, own, 6);
  if (ccmpDecrypt(&closedW, rxOpen, 24 + sizeof(payload) + 4, plain)) {
    stopWpa(&openW); secCfg = savedCfg; return 1;
  }
  stopWpa(&openW);
  secCfg = savedCfg;

  // 2. PMF (802.11w): BIP-CMAC-128 MMIE + unicast CCMP mgmt + SA Query Response + replay guards.
  struct Beacon pmfAp = {.bssid={2,0,0,0,0,1}, .ssid="PmfNet", .ssidLength=6, .channel=36,
    .rates={0x8c,18,0x98,36,0xb0,72,96,108}, .rateCount=8, .capability=0x11, .privacy=true};
  // RSN IE with MFPC + MFPR + BIP-CMAC-128.
  const uint8_t pmfRsn[] = {48,26, 1,0, 0,15,172,4, 1,0, 0,15,172,4, 1,0, 0,15,172,2, 0xc0,0, 0,0, 0,15,172,6};
  memcpy(pmfAp.rsn, pmfRsn, sizeof(pmfRsn)); pmfAp.rsnLength = sizeof(pmfRsn);
  if (!selectApSecurity(&pmfAp, &pmfAp.selectedKeyMgmt, &pmfAp.selectedMfp, &pmfAp.saeH2e) ||
      pmfAp.selectedMfp != 2) return 1;
  struct WpaSession pmfW = {.ap=&pmfAp, .state=WPA_COMPLETED, .pmfActive=true, .lastLinkMs=monotonicMs()};
  memcpy(pmfW.own, own, 6);
  memset(pmfW.keys[4], 0x5a, 16); pmfW.keySet[4] = true;
  memset(pmfW.igtk[0], 0xa5, 16); pmfW.igtkSet[0] = true; pmfW.igtkIpn[0] = 0;
  // Broadcast Deauth protected with BIP-CMAC-128.
  uint8_t bcastDeauth[80] = {0};
  bcastDeauth[0] = 0xc0;
  memcpy(bcastDeauth + 4, broadcast, 6); memcpy(bcastDeauth + 10, bssid, 6); memcpy(bcastDeauth + 16, bssid, 6);
  WPA_PUT_LE16(bcastDeauth + 24, 3);
  size_t bipLen = bipProtect(pmfW.igtk[0], 4, 1, bcastDeauth, 26, sizeof(bcastDeauth) - 4);
  if (bipLen != 44) return 1;
  WPA_PUT_LE32(bcastDeauth + bipLen, (uint32_t)crc32(0, bcastDeauth, (uInt)bipLen));
  bcastDeauth[bipLen - 1] ^= 1; // Corrupt MIC
  if (bipVerify(&pmfW, bcastDeauth, bipLen + 4)) return 1;
  bcastDeauth[bipLen - 1] ^= 1;
  if (!bipVerify(&pmfW, bcastDeauth, bipLen + 4) || pmfW.igtkIpn[0] != 1) return 1;
  if (bipVerify(&pmfW, bcastDeauth, bipLen + 4)) return 1; // Replay IPN=1 rejected.
  // Unicast CCMP SA Query Request -> Decrypt -> Encrypted SA Query Response round-trip.
  uint8_t saReq[28] = {0};
  saReq[0] = 0xd0; memcpy(saReq + 4, own, 6); memcpy(saReq + 10, bssid, 6); memcpy(saReq + 16, bssid, 6);
  saReq[24] = 8; saReq[25] = 0; saReq[26] = 0xbe; saReq[27] = 0xef;
  // Encrypt as AP (own<->bssid roles).
  struct WpaSession apSide = {.ap=&pmfAp, .state=WPA_COMPLETED, .pmfActive=true};
  memcpy(apSide.own, bssid, 6); memcpy(apSide.keys[4], pmfW.keys[4], 16); apSide.keySet[4] = true;
  uint8_t encReq[4096], decReq[4096];
  size_t encLen = ccmpMgmtEncrypt(&apSide, saReq, sizeof(saReq), encReq, 18);
  if (!encLen) return 1;
  uint8_t encWire[128];
  size_t mpduLen = encLen - 40;
  memcpy(encWire, encReq + 40, mpduLen);
  WPA_PUT_LE32(encWire + mpduLen, (uint32_t)crc32(0, encWire, (uInt)mpduLen));
  size_t decReqLen = ccmpMgmtDecrypt(&pmfW, encWire, mpduLen + 4, decReq);
  if (decReqLen != sizeof(saReq) + 4 || decReq[24] != 8 || decReq[25] != 0 ||
      decReq[26] != 0xbe || decReq[27] != 0xef) return 1;
  if (ccmpMgmtDecrypt(&pmfW, encWire, mpduLen + 4, decReq)) return 1; // Replay rejected.
  if (!queueSaQueryResponse(&pmfW, decReq, decReqLen) || !pmfW.saQueryReplyLen) return 1;
  // Verify plaintext unicast Deauth is IGNORED when pmfActive && keySet[4].
  uint8_t ucastDeauth[30] = {0xc0};
  memcpy(ucastDeauth + 4, own, 6); memcpy(ucastDeauth + 10, bssid, 6); memcpy(ucastDeauth + 16, bssid, 6);
  WPA_PUT_LE16(ucastDeauth + 24, 3);
  (void)receiveWpa(&pmfW, ucastDeauth, sizeof(ucastDeauth), plain);
  if (pmfW.state != WPA_COMPLETED) return 1; // Must NOT disconnect on spoofed plaintext deauth!

  // 3. WPA3-SAE full peer-to-peer Commit/Confirm in BOTH H&P and H2E modes (Group 19).
  for (unsigned h2e = 0; h2e < 2; h2e++) {
    struct sae_data sta, ap;
    memset(&sta, 0, sizeof(sta)); memset(&ap, 0, sizeof(ap));
    sta.akmp = ap.akmp = WPA_KEY_MGMT_SAE;
    int groups[2] = {19, 0};
    struct sae_pt *pt = NULL;
    if (sae_set_group(&sta, 19) || sae_set_group(&ap, 19)) return 1;
    const char *pw = "correct-horse-battery-staple";
    if (h2e) {
      pt = sae_derive_pt(groups, (const uint8_t *)"WPA3Test", 8,
                         (const uint8_t *)pw, strlen(pw), NULL, 0);
      if (!pt || sae_prepare_commit_pt(&sta, pt, own, bssid, NULL, NULL) ||
          sae_prepare_commit_pt(&ap, pt, bssid, own, NULL, NULL)) {
        if (pt) sae_deinit_pt(pt);
        sae_clear_data(&sta); sae_clear_data(&ap);
        return 1;
      }
    } else {
      if (sae_prepare_commit(own, bssid, (const uint8_t *)pw, strlen(pw), &sta) ||
          sae_prepare_commit(bssid, own, (const uint8_t *)pw, strlen(pw), &ap)) {
        sae_clear_data(&sta); sae_clear_data(&ap);
        return 1;
      }
    }
    struct wpabuf *cSta = wpabuf_alloc(512), *cAp = wpabuf_alloc(512);
    struct wpabuf *fSta = wpabuf_alloc(128), *fAp = wpabuf_alloc(128);
    const uint8_t *tok = NULL; size_t tokLen = 0;
    bool ok = cSta && cAp && fSta && fAp &&
      !sae_write_commit(&sta, cSta, NULL, NULL, 0) &&
      !sae_write_commit(&ap, cAp, NULL, NULL, 0) &&
      !sae_parse_commit(&ap, wpabuf_head(cSta), wpabuf_len(cSta), &tok, &tokLen, groups, (int)h2e, NULL) &&
      !sae_process_commit(&ap) &&
      !sae_parse_commit(&sta, wpabuf_head(cAp), wpabuf_len(cAp), &tok, &tokLen, groups, (int)h2e, NULL) &&
      !sae_process_commit(&sta) &&
      !sae_write_confirm(&sta, fSta) && !sae_write_confirm(&ap, fAp) &&
      !sae_check_confirm(&ap, wpabuf_head(fSta), wpabuf_len(fSta), NULL) &&
      !sae_check_confirm(&sta, wpabuf_head(fAp), wpabuf_len(fAp), NULL) &&
      !memcmp(sta.pmk, ap.pmk, 32) && !memcmp(sta.pmkid, ap.pmkid, 16);
    wpabuf_free(cSta); wpabuf_free(cAp); wpabuf_free(fSta); wpabuf_free(fAp);
    sae_clear_data(&sta); sae_clear_data(&ap);
    if (pt) sae_deinit_pt(pt);
    if (!ok) return 1;
  }
  // Anti-clogging token extraction (2B LE group 19 + H&P raw or H2E Ext IE 255/93).
  const uint8_t hpTok[6] = {19, 0, 0xde, 0xad, 0xbe, 0xef};
  const uint8_t h2eTok[9] = {19, 0, 255, 5, 93, 0xca, 0xfe, 0xba, 0xbe};
  const uint8_t badGrpTok[6] = {20, 0, 0xde, 0xad, 0xbe, 0xef};
  struct wpabuf *t1 = saeExtractToken(hpTok, sizeof(hpTok), false);
  struct wpabuf *t2 = saeExtractToken(h2eTok, sizeof(h2eTok), true);
  struct wpabuf *t3 = saeExtractToken(badGrpTok, sizeof(badGrpTok), false);
  struct wpabuf *t4 = saeExtractToken(hpTok, 2, false);
  bool tokOk = t1 && wpabuf_len(t1) == 4 && !memcmp(wpabuf_head(t1), hpTok + 2, 4) &&
               t2 && wpabuf_len(t2) == 4 && !memcmp(wpabuf_head(t2), h2eTok + 5, 4) &&
               !t3 && !t4;
  wpabuf_free(t1); wpabuf_free(t2); wpabuf_free(t3); wpabuf_free(t4);
  if (!tokOk) return 1;

  // 4. 802.1X EAPOL Supplicant init + EAP-Request/Identity -> EAP-Response/Identity.
  pmksaCacheClear();
  tdClear();
  oweClearPending();
  if (eloop_init()) return 1;
  struct Beacon eapAp = {.bssid={2,0,0,0,0,1}, .ssid="CorpWiFi", .ssidLength=8, .channel=36,
    .rates={0x8c,18,0x98,36,0xb0,72,96,108}, .rateCount=8, .capability=0x11, .privacy=true};
  const uint8_t eapRsn[] = {48,20, 1,0, 0,15,172,4, 1,0, 0,15,172,4, 1,0, 0,15,172,1, 0,0};
  memcpy(eapAp.rsn, eapRsn, sizeof(eapRsn)); eapAp.rsnLength = sizeof(eapRsn);
  secCfg = (struct SecurityConfig){.eapMode=EAP_MODE_PEAP, .eapNoCaVerify=true};
  snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "alice@corp.test");
  snprintf(secCfg.eapPassword, sizeof(secCfg.eapPassword), "secret123");
  struct WpaSession eapW = {0};
  bool eapOk = false;
  if (supportedTarget(&eapAp) && !startWpa(&eapW, &eapAp, own, NULL, 1000) && eapW.eapol) {
    // Feed EAPOL-Packet containing EAP-Request/Identity (code=1, id=7, len=5, type=1).
    const uint8_t eapReqId[] = {2, 0, 0, 5, 1, 7, 0, 5, 1};
    eapol_sm_rx_eapol(eapW.eapol, bssid, eapReqId, sizeof(eapReqId), FRAME_NOT_ENCRYPTED);
    eapol_sm_step(eapW.eapol);
    // Expect queued EAP-Response/Identity (code=2, id=7, type=1, "alice@corp.test").
    if (eapW.pendingLength >= 76 + 5 + 15) {
      const uint8_t *ep = eapW.pending + 40 + 24 + 8;
      if (ep[1] == 0 && ep[4] == 2 && ep[5] == 7 && ep[8] == 1 &&
          !memcmp(ep + 9, "alice@corp.test", 15))
        eapOk = true;
    }
    stopWpa(&eapW);
  }
  if (!eapOk) { eloop_destroy(); secCfg = savedCfg; return 1; }

  // 4a. Verify 802.1X server cert domain_suffix_match & TLS >= 1.2 enforcement.
  {
    secCfg = (struct SecurityConfig){.eapMode = EAP_MODE_PEAP};
    snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "alice@corp.test");
    snprintf(secCfg.eapPassword, sizeof(secCfg.eapPassword), "secret123");
    struct WpaSession dW = {0};
    bool domOk = !startWpa(&dW, &eapAp, own, NULL, 1000) && dW.eapol &&
      dW.eapPeerCfg.cert.ca_cert && !strcmp(dW.eapPeerCfg.cert.ca_cert, "/etc/ssl/cert.pem") &&
      dW.eapPeerCfg.cert.domain_suffix_match &&
      !strcmp(dW.eapPeerCfg.cert.domain_suffix_match, "corp.test") &&
      dW.eapPeerCfg.phase1 &&
      strstr(dW.eapPeerCfg.phase1, "tls_disable_tlsv1_0=1") &&
      strstr(dW.eapPeerCfg.phase1, "tls_disable_tlsv1_1=1");
    stopWpa(&dW);
    snprintf(secCfg.eapDomainSuffix, sizeof(secCfg.eapDomainSuffix), "radius.override.example");
    memset(&dW, 0, sizeof(dW));
    domOk = domOk && !startWpa(&dW, &eapAp, own, NULL, 1000) && dW.eapol &&
      dW.eapPeerCfg.cert.domain_suffix_match &&
      !strcmp(dW.eapPeerCfg.cert.domain_suffix_match, "radius.override.example");
    stopWpa(&dW);
    if (!domOk) {
      fputs("securitySelftest: 802.1X domain_suffix_match/TLS1.2 check failed\n", stderr);
      eloop_destroy(); secCfg = savedCfg; return 1;
    }
  }

  // 4b. Expanded 802.1X methods: EAP-FAST (with PAC file) and EAP-TEAP init via eapol_sm.
  for (unsigned m = 0; m < 2; m++) {
    enum EapMode mode = m == 0 ? EAP_MODE_FAST : EAP_MODE_TEAP;
    uint8_t eapType = m == 0 ? EAP_TYPE_FAST : EAP_TYPE_TEAP;
    char pacPath[] = "/tmp/t2u-selftest-pac-XXXXXX";
    int pacFd = -1;
    if (mode == EAP_MODE_FAST) {
      pacFd = mkstemp(pacPath);
      if (pacFd < 0) { eloop_destroy(); secCfg = savedCfg; return 1; }
      close(pacFd);
    }
    secCfg = (struct SecurityConfig){.eapMode = mode, .eapNoCaVerify = true};
    snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "bob@corp.test");
    snprintf(secCfg.eapPassword, sizeof(secCfg.eapPassword), "secret456");
    snprintf(secCfg.eapPhase2, sizeof(secCfg.eapPhase2), "auth=MSCHAPV2");
    if (mode == EAP_MODE_FAST) snprintf(secCfg.eapPacFile, sizeof(secCfg.eapPacFile), "%s", pacPath);
    struct WpaSession xW = {0};
    bool ok = false;
    if (supportedTarget(&eapAp) && !startWpa(&xW, &eapAp, own, NULL, 1000) && xW.eapol &&
        (mode != EAP_MODE_FAST ||
         (xW.eapPeerCfg.phase1 && strstr(xW.eapPeerCfg.phase1, "fast_provisioning=2") &&
          strstr(xW.eapPeerCfg.phase1, "tls_disable_tlsv1_0=1") &&
          strstr(xW.eapPeerCfg.phase1, "tls_disable_tlsv1_1=1"))) &&
        eap_peer_get_eap_method(EAP_VENDOR_IETF, eapType) != NULL) {
      const uint8_t reqId[] = {2, 0, 0, 5, 1, 7, 0, 5, 1};
      eapol_sm_rx_eapol(xW.eapol, bssid, reqId, sizeof(reqId), FRAME_NOT_ENCRYPTED);
      eapol_sm_step(xW.eapol);
      if (xW.pendingLength >= 76 + 5 + 13) {
        const uint8_t *ep = xW.pending + 40 + 24 + 8;
        if (ep[1] == 0 && ep[4] == 2 && ep[5] == 7 && ep[8] == 1 &&
            !memcmp(ep + 9, "bob@corp.test", 13)) {
          // Clear queued Response/Identity, then feed EAP-Request Start (version 1, flag 0x20).
          forced_memzero(xW.pending, sizeof(xW.pending));
          xW.pendingLength = 0;
          const uint8_t reqStart[] = {2, 0, 0, 6, 1, 8, 0, 6, eapType, 0x21};
          eapol_sm_rx_eapol(xW.eapol, bssid, reqStart, sizeof(reqStart), FRAME_NOT_ENCRYPTED);
          eapol_sm_step(xW.eapol);
          if (xW.pendingLength > 76 + 6) {
            const uint8_t *sp = xW.pending + 40 + 24 + 8;
            if (sp[1] == 0 && sp[4] == 2 && sp[5] == 8 && sp[8] == eapType)
              ok = true;
          }
        }
      }
      stopWpa(&xW);
    }
    if (pacFd >= 0) unlink(pacPath);
    if (!ok) {
      fprintf(stderr, "securitySelftest: %s init/start failed\n",
              mode == EAP_MODE_FAST ? "EAP-FAST" : "EAP-TEAP");
      eloop_destroy();
      secCfg = savedCfg;
      return 1;
    }
  }
  {
    char dirTmpl[] = "/tmp/t2u-pac-test-XXXXXX";
    if (!mkdtemp(dirTmpl)) { eloop_destroy(); secCfg = savedCfg; return 1; }
    char regPath[PATH_MAX], linkPath[PATH_MAX], dangPath[PATH_MAX], fifoPath[PATH_MAX];
    snprintf(regPath, sizeof(regPath), "%s/pac", dirTmpl);
    snprintf(linkPath, sizeof(linkPath), "%s/link", dirTmpl);
    snprintf(dangPath, sizeof(dangPath), "%s/dang", dirTmpl);
    snprintf(fifoPath, sizeof(fifoPath), "%s/fifo", dirTmpl);
    bool pacOk = false;
    if (validateAndPreparePacFile("") != 0 &&
        validateAndPreparePacFile("-") != 0 &&
        validateAndPreparePacFile("blob://x") != 0 &&
        validateAndPreparePacFile(dirTmpl) != 0 &&
        validateAndPreparePacFile(regPath) == 0) {
      struct stat st;
      if (chmod(regPath, 0644) == 0 &&
          symlink(regPath, linkPath) == 0 &&
          symlink("/tmp/t2u-nonexistent-pac-target", dangPath) == 0 &&
          mkfifo(fifoPath, 0600) == 0 &&
          validateAndPreparePacFile(linkPath) != 0 && errno == ELOOP &&
          validateAndPreparePacFile(dangPath) != 0 && errno == ELOOP &&
          validateAndPreparePacFile(fifoPath) != 0 &&
          validateAndPreparePacFile(regPath) == 0 &&
          stat(regPath, &st) == 0 && (st.st_mode & 0777) == 0600) {
        pacOk = true;
      }
    }
    unlink(fifoPath); unlink(dangPath); unlink(linkPath); unlink(regPath); rmdir(dirTmpl);
    if (!pacOk) {
      fputs("securitySelftest: PAC file validation failed\n", stderr);
      eloop_destroy(); secCfg = savedCfg; return 1;
    }
  }

  // 5. PMKSA cache: hit/miss/expiry/eviction-at-16/zeroization + RSN IE PMKID list + 802.1X skip.
  pmksaCacheClear();
  uint8_t pmkA[32], idA[16], outPmk[32], outId[16];
  memset(pmkA, 0x33, sizeof(pmkA)); memset(idA, 0x44, sizeof(idA));
  if (pmksaCacheAdd(bssid, (const uint8_t *)"CacheNet", 8, WPA_KEY_MGMT_SAE, pmkA, idA, 10, 1000)) {
    eloop_destroy(); secCfg = savedCfg; return 1;
  }
  // Hit before expiry, miss on wrong AKM/SSID, expiry at t=11000 zeros entry.
  bool pmksaOk = pmksaCacheLookup(bssid, (const uint8_t *)"CacheNet", 8, WPA_KEY_MGMT_SAE, outPmk, outId, 10999) &&
    !memcmp(outPmk, pmkA, 32) && !memcmp(outId, idA, 16) &&
    !pmksaCacheLookup(bssid, (const uint8_t *)"CacheNet", 8, WPA_KEY_MGMT_PSK, outPmk, outId, 10999) &&
    !pmksaCacheLookup(bssid, (const uint8_t *)"OtherNet", 8, WPA_KEY_MGMT_SAE, outPmk, outId, 10999) &&
    !pmksaCacheLookup(bssid, (const uint8_t *)"CacheNet", 8, WPA_KEY_MGMT_SAE, outPmk, outId, 11000);
  // Zeroization verified on expiry.
  uint8_t zero32[32] = {0};
  for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++)
    if (memcmp(staPmksaCache[i].pmk, zero32, 32)) pmksaOk = false;
  // Bounded capacity eviction at 16 entries: oldest-expiring entry (bssid byte 5 = 1) evicted.
  for (unsigned i = 1; i <= PMKSA_CACHE_MAX + 1; i++) {
    uint8_t mac[6] = {2, 0, 0, 0, 0, (uint8_t)i};
    uint8_t p[32], id[16];
    memset(p, (int)i, 32); memset(id, (int)i, 16);
    if (pmksaCacheAdd(mac, (const uint8_t *)"CapNet", 6, WPA_KEY_MGMT_SAE, p, id, 60 + i, 1000))
      pmksaOk = false;
  }
  const uint8_t evictedMac[6] = {2, 0, 0, 0, 0, 1};
  const uint8_t keptMac[6] = {2, 0, 0, 0, 0, PMKSA_CACHE_MAX + 1};
  if (pmksaCacheLookup(evictedMac, (const uint8_t *)"CapNet", 6, WPA_KEY_MGMT_SAE, outPmk, outId, 1000) ||
      !pmksaCacheLookup(keptMac, (const uint8_t *)"CapNet", 6, WPA_KEY_MGMT_SAE, outPmk, outId, 1000))
    pmksaOk = false;
  pmksaCacheClear();
  for (unsigned i = 0; i < PMKSA_CACHE_MAX; i++)
    if (staPmksaCache[i].valid || memcmp(staPmksaCache[i].pmk, zero32, 32)) pmksaOk = false;
  // Wire check: startWpa -> wpa_sm_pmksa_cache_add -> wpaAddPmkid stores into staPmksaCache,
  // and buildAssocRsnIe emits PMKID count=1 (with and without PMF), and 802.1X skips EAPOL.
  struct Beacon pskCacheAp = eapAp;
  pskCacheAp.hasCachedPmkid = true; memcpy(pskCacheAp.cachedPmkid, idA, 16);
  pskCacheAp.selectedKeyMgmt = WPA_KEY_MGMT_IEEE8021X; pskCacheAp.selectedMfp = 0;
  uint8_t rsnOut[64], rsnxeOut[8]; size_t rsnxeOutLen = 0;
  size_t rsnOutLen = buildAssocRsnIe(&pskCacheAp, rsnOut, rsnxeOut, &rsnxeOutLen);
  if (rsnOutLen != 40 || WPA_GET_LE16(rsnOut + 22) != 1 || memcmp(rsnOut + 24, idA, 16))
    pmksaOk = false;
  if (!startWpa(&eapW, &pskCacheAp, own, pmkA, 1000)) {
    // Must skip startEapolSupplicant when cached PMKSA PMK is supplied.
    if (eapW.eapol != NULL ||
        !pmksaCacheLookup(pskCacheAp.bssid, pskCacheAp.ssid, pskCacheAp.ssidLength,
                          WPA_KEY_MGMT_IEEE8021X, outPmk, outId, 2000) ||
        memcmp(outPmk, pmkA, 32) || memcmp(outId, idA, 16))
      pmksaOk = false;
    stopWpa(&eapW);
  } else {
    pmksaOk = false;
  }
  // PMF + PMKID: group management cipher follows 16-byte PMKID.
  struct Beacon saeCacheAp = pmfAp;
  saeCacheAp.selectedKeyMgmt = WPA_KEY_MGMT_SAE; saeCacheAp.selectedMfp = 2; saeCacheAp.saeH2e = true;
  saeCacheAp.hasCachedPmkid = true; memcpy(saeCacheAp.cachedPmkid, idA, 16);
  rsnOutLen = buildAssocRsnIe(&saeCacheAp, rsnOut, rsnxeOut, &rsnxeOutLen);
  const uint8_t bipSel[4] = {0x00,0x0f,0xac,0x06};
  if (rsnOutLen != 44 || WPA_GET_LE16(rsnOut + 22) != 1 || memcmp(rsnOut + 24, idA, 16) ||
      memcmp(rsnOut + 40, bipSel, 4) || rsnxeOutLen != 3 || rsnxeOut[0] != 244 || rsnxeOut[2] != 0x20)
    pmksaOk = false;
  pmksaCacheClear();
  if (!pmksaOk) { eloop_destroy(); secCfg = savedCfg; return 1; }

  // 6. WFA Transition Disable enforcement: refuse silent downgrade to WPA2-PSK, Open, or WPA2-Ent.
  tdClear();
  struct Beacon transAp = {.bssid={2,0,0,0,0,7}, .ssid="StrictNet", .ssidLength=9, .channel=36,
    .rates={0x8c,18,0x98,36,0xb0,72,96,108}, .rateCount=8, .capability=0x11, .privacy=true};
  // Transition-mode RSN IE: AKMs = PSK (2) and SAE (8), MFPC=1.
  const uint8_t transRsn[] = {48,26, 1,0, 0,15,172,4, 1,0, 0,15,172,4, 2,0, 0,15,172,2, 0,15,172,8, 0x80,0, 0,0};
  memcpy(transAp.rsn, transRsn, sizeof(transRsn)); transAp.rsnLength = sizeof(transRsn);
  secCfg = (struct SecurityConfig){.hasPassphrase=true};
  int tdAkm = 0; unsigned tdMfp = 0; bool tdH2e = false;
  bool tdOk = selectApSecurity(&transAp, &tdAkm, &tdMfp, &tdH2e) && tdAkm == WPA_KEY_MGMT_PSK;
  // Simulate M3 Transition Disable callback via wpa_sm_ctx.
  struct WpaSession tdW = {.ap=&transAp};
  wpaTransitionDisable(&tdW, TRANSITION_DISABLE_WPA3_PERSONAL);
  // Same transition AP must now upgrade to SAE (never WPA2-PSK).
  if (!selectApSecurity(&transAp, &tdAkm, &tdMfp, &tdH2e) || tdAkm != WPA_KEY_MGMT_SAE || tdMfp != 2)
    tdOk = false;
  // A WPA2-PSK-only AP with the same SSID must be refused entirely.
  struct Beacon pskOnlyAp = pmfAp;
  memcpy(pskOnlyAp.ssid, "StrictNet", 9); pskOnlyAp.ssidLength = 9;
  if (selectApSecurity(&pskOnlyAp, &tdAkm, &tdMfp, &tdH2e)) tdOk = false;
  // Enhanced Open TD refuses plaintext Open mode on that SSID.
  struct Beacon openTdAp = openAp;
  memcpy(openTdAp.ssid, "CafeNet", 7); openTdAp.ssidLength = 7;
  struct WpaSession openTdW = {.ap=&openTdAp};
  secCfg = (struct SecurityConfig){.openMode=true};
  if (!selectApSecurity(&openTdAp, &tdAkm, &tdMfp, &tdH2e)) tdOk = false;
  wpaTransitionDisable(&openTdW, TRANSITION_DISABLE_ENHANCED_OPEN);
  if (selectApSecurity(&openTdAp, &tdAkm, &tdMfp, &tdH2e)) tdOk = false;
  // WPA3-Enterprise TD refuses WPA2-Enterprise (AKM 1 without SHA256+PMF).
  struct Beacon entTdAp = eapAp;
  struct WpaSession entTdW = {.ap=&entTdAp};
  secCfg = (struct SecurityConfig){.eapMode=EAP_MODE_PEAP};
  if (!selectApSecurity(&entTdAp, &tdAkm, &tdMfp, &tdH2e)) tdOk = false;
  wpaTransitionDisable(&entTdW, TRANSITION_DISABLE_WPA3_ENTERPRISE);
  if (selectApSecurity(&entTdAp, &tdAkm, &tdMfp, &tdH2e)) tdOk = false;
  tdClear();
  if (!tdOk) { eloop_destroy(); secCfg = savedCfg; return 1; }

  // 7. OWE (RFC 8110): beacon auto-upgrade, AssocReq/AssocResp DH round-trip, PMKSA reuse,
  // negative validation, and wpa_sm WPA_KEY_MGMT_OWE + PTK/MIC derivation check.
  struct Beacon oweAp = {.bssid={2,0,0,0,0,9}, .ssid="OweGuest", .ssidLength=8, .channel=36,
    .rates={0x8c,18,0x98,36,0xb0,72,96,108}, .rateCount=8, .capability=0x11, .privacy=true};
  // RSN IE: CCMP group/pairwise, AKM = OWE (00:0f:ac:18), MFPC|MFPR, PMKID=0, BIP-CMAC-128.
  const uint8_t oweRsn[] = {48,26, 1,0, 0,15,172,4, 1,0, 0,15,172,4, 1,0, 0,15,172,18, 0xc0,0, 0,0, 0,15,172,6};
  memcpy(oweAp.rsn, oweRsn, sizeof(oweRsn)); oweAp.rsnLength = sizeof(oweRsn);
  secCfg = (struct SecurityConfig){0}; // Auto mode must upgrade on OWE beacon when no passphrase is given.
  int oweAkm = 0; unsigned oweMfp = 0; bool oweH2e = false;
  bool oweOk = selectApSecurity(&oweAp, &oweAkm, &oweMfp, &oweH2e) &&
               oweAkm == WPA_KEY_MGMT_OWE && oweMfp == 2 && !oweH2e;
  // Auto mode with a supplied passphrase must NOT downgrade to unauthenticated OWE.
  secCfg.hasPassphrase = true;
  if (selectApSecurity(&oweAp, &oweAkm, &oweMfp, &oweH2e)) oweOk = false;
  // --owe rejects PSK AP and PMF_OFF.
  secCfg = (struct SecurityConfig){.oweMode=true};
  if (selectApSecurity(&pmfAp, &oweAkm, &oweMfp, &oweH2e)) oweOk = false;
  secCfg.pmfMode = PMF_OFF;
  if (selectApSecurity(&oweAp, &oweAkm, &oweMfp, &oweH2e)) oweOk = false;
  secCfg = (struct SecurityConfig){.oweMode=true};
  oweAp.selectedKeyMgmt = WPA_KEY_MGMT_OWE; oweAp.selectedMfp = 2;
  // Prepare STA keypair and verify AssocReq carries OWE RSN IE + Ext IE 255/35/32/19/0.
  size_t oweAssocLen = owePrepareAssocReq() ? 0 : managementFrame(assocBuf, &oweAp, own, 0);
  if (!oweAssocLen) oweOk = false;
  bool foundOweDh = false;
  for (size_t p = 40 + 28; p + 2 <= oweAssocLen;) {
    uint8_t id = assocBuf[p], n = assocBuf[p + 1];
    if (n > oweAssocLen - p - 2) break;
    if (id == WLAN_EID_EXTENSION && n == 35 && assocBuf[p + 2] == WLAN_EID_EXT_OWE_DH_PARAM &&
        WPA_GET_LE16(assocBuf + p + 3) == 19 && !memcmp(assocBuf + p + 5, staOwe.ownPub, 32)) {
      foundOweDh = true; break;
    }
    p += (size_t)n + 2;
  }
  if (!foundOweDh) oweOk = false;
  // Build AP keypair and derive AP-side PMK/PMKID in opposite role.
  struct crypto_ecdh *apEcdh = crypto_ecdh_init(OWE_DH_GROUP);
  struct wpabuf *apPubBuf = apEcdh ? crypto_ecdh_get_pubkey(apEcdh, 0) : NULL;
  if (apPubBuf) apPubBuf = wpabuf_zeropad(apPubBuf, 32);
  uint8_t apPub[32] = {0}, apPmk[32] = {0}, apPmkid[16] = {0};
  uint8_t staPmk[32] = {0}, staPmkid[16] = {0};
  bool reusedOwe = true;
  if (!apEcdh || !apPubBuf || wpabuf_len(apPubBuf) != 32) oweOk = false;
  else {
    memcpy(apPub, wpabuf_head(apPubBuf), 32);
    // Construct AssocResp without RSN IE: must be rejected (RFC 8110 §4.2).
    uint8_t noRsnResp[96] = {0x10};
    size_t nrp = 30 + oweBuildDhIe(apPub, noRsnResp + 30, sizeof(noRsnResp) - 34);
    if (!owePrepareAssocReq() && oweProcessAssocResp(&oweAp, noRsnResp, nrp + 4) == 0) oweOk = false;
    if (owePrepareAssocReq()) oweOk = false;
    // Construct AssocResp (24B hdr + 6B fixed + OWE RSN IE + OWE DH IE + 4B FCS).
    uint8_t resp[160] = {0x10};
    size_t rp = 30;
    memcpy(resp + rp, oweRsn, sizeof(oweRsn)); rp += sizeof(oweRsn);
    rp += oweBuildDhIe(apPub, resp + rp, sizeof(resp) - rp - 4);
    size_t respLen = rp + 4;
    if (oweDeriveKeys(apEcdh, apPub, staOwe.ownPub, true, apPmk, apPmkid)) oweOk = false;
    if (oweProcessAssocResp(&oweAp, resp, respLen) ||
        !oweConsumePending(staPmk, staPmkid, &reusedOwe) || reusedOwe ||
        memcmp(staPmk, apPmk, 32) || memcmp(staPmkid, apPmkid, 16))
      oweOk = false;
    // Feed derived PMK/PMKID into wpa_sm with WPA_KEY_MGMT_OWE + PMF required.
    struct WpaSession oweW = {0};
    hasPendingSaePmkid = true; memcpy(pendingSaePmkid, staPmkid, 16);
    if (!startWpa(&oweW, &oweAp, own, staPmk, 2000)) {
      if (!oweW.pmfActive || !pmksaCacheLookup(oweAp.bssid, oweAp.ssid, oweAp.ssidLength,
                                               WPA_KEY_MGMT_OWE, outPmk, outId, 3000) ||
          memcmp(outPmk, staPmk, 32) || memcmp(outId, staPmkid, 16))
        oweOk = false;
      stopWpa(&oweW);
    } else {
      oweOk = false;
    }
    forced_memzero(pendingSaePmkid, sizeof(pendingSaePmkid));
    hasPendingSaePmkid = false;
    // Verify wpa_pmk_to_ptk + wpa_eapol_key_mic work with CONFIG_OWE.
    struct wpa_ptk ptk;
    uint8_t n1[32] = {1}, n2[32] = {2}, mic[16];
    if (wpa_pmk_to_ptk(staPmk, 32, "Pairwise key expansion", own, oweAp.bssid,
                       n1, n2, &ptk, WPA_KEY_MGMT_OWE, WPA_CIPHER_CCMP, NULL, 0, 0) ||
        ptk.hash_alg != RSN_HASH_SHA256 ||
        wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_OWE, ptk.hash_alg,
                          WPA_KEY_INFO_TYPE_AKM_DEFINED, resp, 30, mic))
      oweOk = false;
    // RFC 8110 §4.5 PMKSA fast-reconnect via matching PMKID in AssocResp RSN IE (no DH IE).
    uint8_t cacheResp[128] = {0x10};
    size_t cp = 30;
    uint8_t cacheRsn[44];
    oweAp.hasCachedPmkid = true; memcpy(oweAp.cachedPmkid, staPmkid, 16);
    size_t cRsnLen = buildAssocRsnIe(&oweAp, cacheRsn, NULL, NULL);
    memcpy(cacheResp + cp, cacheRsn, cRsnLen); cp += cRsnLen;
    if (owePrepareAssocReq() || oweProcessAssocResp(&oweAp, cacheResp, cp + 4) ||
        !oweConsumePending(outPmk, outId, &reusedOwe) || !reusedOwe ||
        memcmp(outPmk, staPmk, 32) || memcmp(outId, staPmkid, 16))
      oweOk = false;
    oweAp.hasCachedPmkid = false;
    // Negative tests: missing DH, wrong group (20), bad length (33), reflected pubkey,
    // off-curve P-256 point (x=1), >=p (0xff*32), duplicate DH IE, and downgraded non-OWE RSN IE.
    uint8_t badResp[160] = {0x10};
    size_t bp = 30;
    memcpy(badResp + bp, oweRsn, sizeof(oweRsn)); bp += sizeof(oweRsn);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 4)) oweOk = false;
    uint8_t grp20[37]; oweBuildDhIe(apPub, grp20, sizeof(grp20)); WPA_PUT_LE16(grp20 + 3, 20);
    memcpy(badResp + bp, grp20, 37);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 37 + 4)) oweOk = false;
    uint8_t badLen[38] = {WLAN_EID_EXTENSION, 36, WLAN_EID_EXT_OWE_DH_PARAM, 19, 0};
    memcpy(badResp + bp, badLen, 38);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 38 + 4)) oweOk = false;
    if (!owePrepareAssocReq()) {
      uint8_t refl[37]; oweBuildDhIe(staOwe.ownPub, refl, sizeof(refl));
      memcpy(badResp + bp, refl, 37);
      if (!oweProcessAssocResp(&oweAp, badResp, bp + 37 + 4)) oweOk = false;
    }
    uint8_t offCurvePub[32] = {0}, badPointIe[37]; offCurvePub[31] = 1;
    oweBuildDhIe(offCurvePub, badPointIe, sizeof(badPointIe));
    memcpy(badResp + bp, badPointIe, 37);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 37 + 4)) oweOk = false;
    memset(offCurvePub, 0xff, 32);
    oweBuildDhIe(offCurvePub, badPointIe, sizeof(badPointIe));
    memcpy(badResp + bp, badPointIe, 37);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 37 + 4)) oweOk = false;
    uint8_t goodIe[37]; oweBuildDhIe(apPub, goodIe, sizeof(goodIe));
    memcpy(badResp + bp, goodIe, 37); memcpy(badResp + bp + 37, goodIe, 37);
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 74 + 4)) oweOk = false;
    bp = 30;
    memcpy(badResp + bp, eapRsn, sizeof(eapRsn)); bp += sizeof(eapRsn);
    memcpy(badResp + bp, goodIe, 37); bp += 37;
    if (!owePrepareAssocReq() && !oweProcessAssocResp(&oweAp, badResp, bp + 4)) oweOk = false;
  }
  wpabuf_free(apPubBuf);
  if (apEcdh) crypto_ecdh_deinit(apEcdh);
  forced_memzero(apPmk, sizeof(apPmk));
  forced_memzero(staPmk, sizeof(staPmk));
  pmksaCacheClear();
  tdClear();
  oweClearPending();
  eloop_destroy();
  secCfg = savedCfg;
  if (!oweOk) return 1;
  puts("PASS: Open STA, PMF, WPA3-SAE (H&P/H2E + TD), PMKSA cache, OWE (RFC 8110) and 802.1X EAPOL (PEAP/TTLS/TLS/FAST/TEAP)");
  return 0;
}

#endif // T2U_SECURITY_H
