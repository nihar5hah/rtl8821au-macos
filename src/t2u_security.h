// Wi-Fi Security subsystem: Open STA, PMF (802.11w BIP-CMAC-128 + CCMP mgmt + SA Query),
// WPA3-SAE (Group 19 H&P + H2E + anti-clogging), and 802.1X Enterprise (PEAP/TTLS/TLS).
// Included by src/t2u.c after WpaSession, ccmpEncrypt/ccmpDecrypt, and management helpers.
#ifndef T2U_SECURITY_H
#define T2U_SECURITY_H

#include <openssl/provider.h>
#include "common/sae.h"
#include "eapol_supp/eapol_supp_sm.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap_methods.h"
#include "eap_peer/eap.h"

// Pre-authentication is not used; avoid linking l2_packet.
void rsn_preauth_deinit(struct wpa_sm *sm) { (void)sm; }
void rsn_preauth_candidate_process(struct wpa_sm *sm) { (void)sm; }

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
  if (secCfg.openMode) {
    if (ap->privacy || ap->rsnLength) return false;
    return true;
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
    if ((sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SHA256) &&
        (apMfpr || secCfg.pmfMode == PMF_REQUIRED))
      akm = WPA_KEY_MGMT_IEEE8021X_SHA256;
    else if (sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X)
      akm = WPA_KEY_MGMT_IEEE8021X;
    else if (sec.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SHA256)
      akm = WPA_KEY_MGMT_IEEE8021X_SHA256;
    else
      return false;
  } else if (secCfg.wpa3Mode) {
    if (!(sec.key_mgmt & WPA_KEY_MGMT_SAE)) return false;
    akm = WPA_KEY_MGMT_SAE;
  } else {
    // Auto: prefer WPA2-PSK if offered alongside SAE unless AP is WPA3-SAE-only.
    if (sec.key_mgmt & WPA_KEY_MGMT_PSK) {
      akm = (apMfpr && (sec.key_mgmt & WPA_KEY_MGMT_PSK_SHA256))
        ? WPA_KEY_MGMT_PSK_SHA256 : WPA_KEY_MGMT_PSK;
    } else if (sec.key_mgmt & WPA_KEY_MGMT_PSK_SHA256) {
      akm = WPA_KEY_MGMT_PSK_SHA256;
    } else if ((sec.key_mgmt & WPA_KEY_MGMT_SAE) && secCfg.hasPassphrase) {
      akm = WPA_KEY_MGMT_SAE;
    } else {
      return false;
    }
  }
  unsigned mfp = 0;
  if (akm == WPA_KEY_MGMT_SAE) {
    if (secCfg.pmfMode == PMF_OFF || (!apMfpc && !apMfpr)) return false;
    mfp = 2; // WPA3-SAE mandates PMF.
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
  if (mfp) {
    WPA_PUT_LE16(out + pos, 0); pos += 2; // PMKID count = 0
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
  if (omac1_aes_128_vector(w->igtk[slot], 3, addr, len, mac)) return false;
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
  if (omac1_aes_128_vector(igtk, 2, addr, len, mac)) return 0;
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
// Handles both Hunting-and-Pecking (raw bytes) and H2E (Ext IE 255/93).
static struct wpabuf *saeExtractToken(const uint8_t *body, size_t bodyLen, bool h2e) {
  if (!body || !bodyLen) return NULL;
  if (h2e) {
    // Expect Extension Element ID 255, len >= 2, ext ID 93 (WLAN_EID_EXT_ANTI_CLOGGING_TOKEN).
    for (size_t p = 0; p + 2 <= bodyLen;) {
      uint8_t id = body[p], n = body[p + 1];
      if (n > bodyLen - p - 2) break;
      if (id == 255 && n >= 2 && body[p + 2] == 93)
        return wpabuf_alloc_copy(body + p + 3, n - 1);
      p += 2 + n;
    }
    return NULL;
  }
  return wpabuf_alloc_copy(body, bodyLen);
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
            memcmp(rx.frame + 4, own, 6) || memcmp(rx.frame + 10, ap->bssid, 6) ||
            memcmp(rx.frame + 16, ap->bssid, 6)) continue;
        if (WPA_GET_LE16(rx.frame + 24) != 3) continue;
        uint16_t seq = WPA_GET_LE16(rx.frame + 26), status = WPA_GET_LE16(rx.frame + 28);
        size_t bodyLen = rx.length - 34; // minus 30B hdr and 4B FCS
        const uint8_t *body = rx.frame + 30;
        if (seq == 1 && status == 76) { // ANTI_CLOGGING_TOKEN_REQ
          wpabuf_free(token);
          token = saeExtractToken(body, bodyLen, h2e);
          if (!token) { result = LIBUSB_ERROR_ACCESS; goto done; }
          retryWithToken = true;
          break;
        }
        if (seq == 1 && status == (h2e ? 126u : 0u)) {
          const uint8_t *unusedTok = NULL; size_t unusedTokLen = 0;
          uint16_t parseRes = sae_parse_commit(&sae, body, bodyLen, &unusedTok, &unusedTokLen,
                                               groups, h2e ? 1 : 0, NULL);
          if (parseRes != 0 || sae_process_commit(&sae)) {
            fprintf(stderr, "WPA3-SAE peer commit rejected: status=%u\n", parseRes);
            result = LIBUSB_ERROR_ACCESS; goto done;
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
    (void)eap_peer_mschapv2_register();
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
  if (secCfg.eapMode != EAP_MODE_TLS) {
    w->eapPeerCfg.password = (uint8_t *)secCfg.eapPassword;
    w->eapPeerCfg.password_len = strlen(secCfg.eapPassword);
    w->eapPeerCfg.phase2 = (char *)(secCfg.eapPhase2[0] ? secCfg.eapPhase2 :
      (secCfg.eapMode == EAP_MODE_PEAP ? "auth=MSCHAPV2" : "auth=MSCHAPV2"));
  } else {
    w->eapPeerCfg.cert.client_cert = secCfg.eapClientCert[0] ? secCfg.eapClientCert : NULL;
    w->eapPeerCfg.cert.private_key = secCfg.eapPrivateKey[0] ? secCfg.eapPrivateKey : NULL;
    w->eapPeerCfg.cert.private_key_passwd = secCfg.eapPassword[0] ? secCfg.eapPassword : NULL;
  }
  if (!secCfg.eapNoCaVerify) {
    w->eapPeerCfg.cert.ca_cert = secCfg.eapCaCert[0] ? secCfg.eapCaCert : "/etc/ssl/cert.pem";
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
  // Anti-clogging token extraction (H&P raw + H2E Ext IE 255/93).
  const uint8_t hpTok[4] = {0xde,0xad,0xbe,0xef};
  const uint8_t h2eTok[7] = {255, 5, 93, 0xca, 0xfe, 0xba, 0xbe};
  struct wpabuf *t1 = saeExtractToken(hpTok, sizeof(hpTok), false);
  struct wpabuf *t2 = saeExtractToken(h2eTok, sizeof(h2eTok), true);
  bool tokOk = t1 && wpabuf_len(t1) == 4 && !memcmp(wpabuf_head(t1), hpTok, 4) &&
               t2 && wpabuf_len(t2) == 4 && !memcmp(wpabuf_head(t2), h2eTok + 3, 4);
  wpabuf_free(t1); wpabuf_free(t2);
  if (!tokOk) return 1;

  // 4. 802.1X EAPOL Supplicant init + EAP-Request/Identity -> EAP-Response/Identity.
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
  eloop_destroy();
  secCfg = savedCfg;
  if (!eapOk) return 1;
  puts("PASS: Open STA, PMF (BIP-CMAC-128 + CCMP mgmt + SA Query), WPA3-SAE (H&P + H2E) and 802.1X EAPOL");
  return 0;
}

#endif // T2U_SECURITY_H
