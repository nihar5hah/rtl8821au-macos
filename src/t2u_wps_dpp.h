// Wi-Fi Protected Setup (WPS PBC / authorized 8-digit PIN: Enrollee + AP Registrar)
// and Wi-Fi Easy Connect (DPP: QR URI, Public Action framing, GAS Config Req/Resp).
// Strictly legitimate onboarding only (no Pixie Dust, brute-force, or offensive tooling).
#if !defined(T2U_WPS_DPP_RADIO) && !defined(T2U_WPS_DPP_H)
#define T2U_WPS_DPP_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "utils/common.h"
#include "utils/wpabuf.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "eap_common/eap_defs.h"
#include "eap_common/eap_wsc_common.h"
#include "wps/wps.h"
#include "wps/wps_i.h"
#include "wps/wps_defs.h"
#include "common/dpp.h"

// ---------------- CLI configuration & validation ----------------

struct WpsDppConfig {
  bool wpsPbc;
  bool wpsPinSet;
  int wpsPinFd;
  char wpsPin[9];
  bool dppUriSet;
  char dppUri[512];
};

static struct WpsDppConfig wpsDppCfg;

static void wpsDppWipeConfig(struct WpsDppConfig *cfg) {
  if (!cfg) return;
  forced_memzero(cfg, sizeof(*cfg));
}

static void wpsDppWipeGlobal(void) {
  wpsDppWipeConfig(&wpsDppCfg);
}

struct WpsDppOnboardResult {
  bool isDpp;
  bool hasPassphrase;
  bool hasBssid;
  unsigned channel;
  uint8_t bssid[ETH_ALEN];
  char ssid[SSID_MAX_LEN + 1];
  size_t ssidLen;
  uint8_t pmk[32];
  char passphrase[64];
};

static unsigned dppChannelToFreq(unsigned ch) {
  if (ch >= 1 && ch <= 13) return 2407u + 5u * ch;
  if (ch >= 36 && ch <= 165) return 5000u + 5u * ch;
  return 0;
}

static unsigned dppFreqToChannel(unsigned freq) {
  if (freq >= 2412 && freq <= 2472 && ((freq - 2407) % 5) == 0)
    return (freq - 2407) / 5;
  if (freq >= 5180 && freq <= 5825 && ((freq - 5000) % 5) == 0)
    return (freq - 5000) / 5;
  return 0;
}

static int wpsBuildAssocWscReqIe(uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen) return -1;
  struct wpabuf *ie = wps_build_assoc_req_ie(WPS_REQ_ENROLLEE_INFO);
  if (!ie) return -1;
  size_t n = wpabuf_len(ie);
  if (n == 0 || n > outCap) {
    wpabuf_free(ie);
    return -1;
  }
  memcpy(out, wpabuf_head(ie), n);
  *outLen = n;
  wpabuf_free(ie);
  return 0;
}

// ---------------- WPS PIN checksum & Vendor IE ----------------

static unsigned int wpsPinChecksum(unsigned int pin7) {
  return wps_pin_checksum(pin7);
}

// Validates an authorized 8-digit ASCII WPS PIN using the WSC checksum.
// Rejects "00000000" (reserved for push-button mode; use --wps-pbc instead).
static bool wpsPinValid(const char *pin) {
  if (!pin) return false;
  if (strlen(pin) != 8) return false;
  bool allZero = true;
  for (size_t i = 0; i < 8; i++) {
    if (pin[i] < '0' || pin[i] > '9') return false;
    if (pin[i] != '0') allZero = false;
  }
  if (allZero) return false;
  unsigned int val = (unsigned int)strtoul(pin, NULL, 10);
  return wps_pin_valid(val) != 0;
}

struct WpsBeaconInfo {
  bool present;
  bool hasVersion, hasState, hasLocked, hasSelectedRegistrar;
  bool hasDevPwId, hasConfigMethods, hasSelRegConfigMethods;
  bool hasUuidE, hasRfBands, hasDevName;
  bool apSetupLocked, selectedRegistrar;
  bool pbcActive, pinActive;
  uint8_t version, wpsState, rfBands, uuidE[WPS_UUID_LEN];
  uint16_t devPasswordId, configMethods, selRegConfigMethods;
  char deviceName[WPS_DEV_TYPE_BUFSIZE + 16];
  uint8_t raw[512];
  size_t rawLen;
};

// Parse WPS Vendor IE(s) (EID 221, OUI 00:50:f2:04) from an 802.11 IE stream.
// Returns 0 on success (check out->present), -1 on malformed/truncated IE data.
static int wpsParseBeaconIe(const uint8_t *ies, size_t iesLen, struct WpsBeaconInfo *out) {
  if (!out) return -1;
  memset(out, 0, sizeof(*out));
  if (!ies && iesLen) return -1;
  size_t off = 0;
  while (off < iesLen) {
    if (iesLen - off < 2) return -1;
    uint8_t eid = ies[off];
    uint8_t elen = ies[off + 1];
    off += 2;
    if (elen > iesLen - off) return -1;
    if (eid == WLAN_EID_VENDOR_SPECIFIC && elen >= 4 &&
        ies[off] == 0x00 && ies[off + 1] == 0x50 &&
        ies[off + 2] == 0xf2 && ies[off + 3] == 0x04) {
      size_t chunk = (size_t)(elen - 4);
      if (chunk > sizeof(out->raw) - out->rawLen) return -1;
      if (chunk) memcpy(out->raw + out->rawLen, ies + off + 4, chunk);
      out->rawLen += chunk;
      out->present = true;
    }
    off += elen;
  }
  if (!out->present) return 0;
  if (out->rawLen == 0) return -1;

  struct wpabuf buf;
  wpabuf_set(&buf, out->raw, out->rawLen);
  struct wps_parse_attr attr;
  if (wps_parse_msg(&buf, &attr) < 0) {
    memset(out, 0, sizeof(*out));
    return -1;
  }
  if (attr.version) { out->hasVersion = true; out->version = *attr.version; }
  if (attr.wps_state) { out->hasState = true; out->wpsState = *attr.wps_state; }
  if (attr.ap_setup_locked) {
    out->hasLocked = true;
    out->apSetupLocked = *attr.ap_setup_locked != 0;
  }
  if (attr.selected_registrar) {
    out->hasSelectedRegistrar = true;
    out->selectedRegistrar = *attr.selected_registrar != 0;
  }
  if (attr.dev_password_id) {
    out->hasDevPwId = true;
    out->devPasswordId = WPA_GET_BE16(attr.dev_password_id);
  }
  if (attr.config_methods) {
    out->hasConfigMethods = true;
    out->configMethods = WPA_GET_BE16(attr.config_methods);
  }
  if (attr.sel_reg_config_methods) {
    out->hasSelRegConfigMethods = true;
    out->selRegConfigMethods = WPA_GET_BE16(attr.sel_reg_config_methods);
  }
  if (attr.uuid_e) {
    out->hasUuidE = true;
    memcpy(out->uuidE, attr.uuid_e, WPS_UUID_LEN);
  }
  if (attr.rf_bands) {
    out->hasRfBands = true;
    out->rfBands = *attr.rf_bands;
  }
  if (attr.dev_name && attr.dev_name_len > 0) {
    size_t n = attr.dev_name_len;
    if (n >= sizeof(out->deviceName)) n = sizeof(out->deviceName) - 1;
    memcpy(out->deviceName, attr.dev_name, n);
    out->deviceName[n] = '\0';
    out->hasDevName = true;
  }
  if (out->selectedRegistrar && out->hasDevPwId) {
    if (out->devPasswordId == DEV_PW_PUSHBUTTON) {
      out->pbcActive = true;
    } else if (out->devPasswordId == DEV_PW_DEFAULT ||
               out->devPasswordId == DEV_PW_USER_SPECIFIED ||
               out->devPasswordId == DEV_PW_REGISTRAR_SPECIFIED) {
      out->pinActive = true;
    }
  }
  return 0;
}

// Build a WPS 2.0 AP Beacon/ProbeResp Vendor IE (EID 221, OUI 00:50:f2:04).
static int wpsBuildApIe(uint8_t wpsState, bool selectedRegistrar, uint16_t devPwId,
                        uint16_t selRegConfigMethods, const uint8_t uuid[WPS_UUID_LEN],
                        uint8_t rfBands, const char *devName,
                        uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen || !uuid) return -1;
  if (wpsState != WPS_STATE_NOT_CONFIGURED && wpsState != WPS_STATE_CONFIGURED) return -1;
  struct wpabuf *tlvs = wpabuf_alloc(256);
  if (!tlvs) return -1;

  int err = 0;
  err |= wps_build_version(tlvs);
  wpabuf_put_be16(tlvs, ATTR_WPS_STATE);
  wpabuf_put_be16(tlvs, 1);
  wpabuf_put_u8(tlvs, wpsState);

  if (selectedRegistrar) {
    wpabuf_put_be16(tlvs, ATTR_SELECTED_REGISTRAR);
    wpabuf_put_be16(tlvs, 1);
    wpabuf_put_u8(tlvs, 1);

    err |= wps_build_dev_password_id(tlvs, devPwId);

    wpabuf_put_be16(tlvs, ATTR_SELECTED_REGISTRAR_CONFIG_METHODS);
    wpabuf_put_be16(tlvs, 2);
    wpabuf_put_be16(tlvs, selRegConfigMethods);
  }
  err |= wps_build_uuid_e(tlvs, uuid);
  if (rfBands) err |= wps_build_rf_bands_attr(tlvs, rfBands);
  if (devName && devName[0]) {
    size_t nameLen = strlen(devName);
    if (nameLen > WPS_DEV_NAME_MAX_LEN) nameLen = WPS_DEV_NAME_MAX_LEN;
    wpabuf_put_be16(tlvs, ATTR_DEV_NAME);
    wpabuf_put_be16(tlvs, (u16)nameLen);
    wpabuf_put_data(tlvs, devName, nameLen);
  }
  uint16_t cfgMethods = selectedRegistrar ? selRegConfigMethods :
                        (WPS_CONFIG_PUSHBUTTON | WPS_CONFIG_LABEL | WPS_CONFIG_DISPLAY);
  err |= wps_build_config_methods(tlvs, cfgMethods);
  err |= wps_build_wfa_ext(tlvs, 0, NULL, 0, 0);

  if (err) {
    wpabuf_free(tlvs);
    return -1;
  }
  struct wpabuf *ie = wps_ie_encapsulate(tlvs);
  if (!ie) return -1;
  size_t total = wpabuf_len(ie);
  if (total > outCap) {
    wpabuf_free(ie);
    return -1;
  }
  memcpy(out, wpabuf_head(ie), total);
  *outLen = total;
  wpabuf_free(ie);
  return 0;
}

// ---------------- EAP-WSC framing over EAPOL-Packet (0x888e) ----------------

enum {
  WSC_EAPOL_VERSION = 2,
  WSC_EAPOL_TYPE_EAP = 0,
  WSC_EAP_CODE_REQUEST = 1,
  WSC_EAP_CODE_RESPONSE = 2,
  WSC_EAP_TYPE_IDENTITY = 1,
  WSC_EAP_TYPE_EXPANDED = 254,
  WSC_EAPOL_HDR_LEN = 4,
  WSC_EAP_HDR_LEN = 4,
  WSC_EXPANDED_HDR_LEN = 10, // type(1) + vendorId(3) + vendorType(4) + opCode(1) + flags(1)
  WSC_MAX_REASM = 2048
};

struct EapWscFrame {
  bool isIdentity;
  uint8_t eapCode, eapId, opCode, flags;
  bool hasTotalLen;
  uint16_t totalLen;
  const uint8_t *payload;
  size_t payloadLen;
};

static int wpsWrapEapolWscIdentity(uint8_t eapCode, uint8_t eapId,
                                   const char *identity, size_t identityLen,
                                   uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen) return -1;
  if (eapCode != WSC_EAP_CODE_REQUEST && eapCode != WSC_EAP_CODE_RESPONSE) return -1;
  if (identityLen > 0 && !identity) return -1;
  size_t eapLen = WSC_EAP_HDR_LEN + 1 + identityLen;
  size_t total = WSC_EAPOL_HDR_LEN + eapLen;
  if (eapLen > 0xffffu || total > outCap) return -1;
  out[0] = WSC_EAPOL_VERSION;
  out[1] = WSC_EAPOL_TYPE_EAP;
  WPA_PUT_BE16(out + 2, (u16)eapLen);
  out[4] = eapCode;
  out[5] = eapId;
  WPA_PUT_BE16(out + 6, (u16)eapLen);
  out[8] = WSC_EAP_TYPE_IDENTITY;
  if (identityLen) memcpy(out + 9, identity, identityLen);
  *outLen = total;
  return 0;
}

static int wpsWrapEapolWsc(uint8_t eapCode, uint8_t eapId, uint8_t opCode,
                           uint8_t flags, uint16_t totalLen,
                           const uint8_t *payload, size_t payloadLen,
                           uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen) return -1;
  if (eapCode != WSC_EAP_CODE_REQUEST && eapCode != WSC_EAP_CODE_RESPONSE) return -1;
  if (opCode < WSC_Start || opCode > WSC_FRAG_ACK) return -1;
  if (payloadLen > 0 && !payload) return -1;
  size_t lfBytes = (flags & WSC_FLAGS_LF) ? 2 : 0;
  size_t eapLen = WSC_EAP_HDR_LEN + WSC_EXPANDED_HDR_LEN + lfBytes + payloadLen;
  size_t frameLen = WSC_EAPOL_HDR_LEN + eapLen;
  if (eapLen > 0xffffu || frameLen > outCap) return -1;

  size_t pos = 0;
  out[pos++] = WSC_EAPOL_VERSION;
  out[pos++] = WSC_EAPOL_TYPE_EAP;
  WPA_PUT_BE16(out + pos, (u16)eapLen); pos += 2;
  out[pos++] = eapCode;
  out[pos++] = eapId;
  WPA_PUT_BE16(out + pos, (u16)eapLen); pos += 2;
  out[pos++] = WSC_EAP_TYPE_EXPANDED;
  out[pos++] = (uint8_t)(EAP_VENDOR_WFA >> 16);
  out[pos++] = (uint8_t)(EAP_VENDOR_WFA >> 8);
  out[pos++] = (uint8_t)EAP_VENDOR_WFA;
  WPA_PUT_BE32(out + pos, EAP_VENDOR_TYPE_WSC); pos += 4;
  out[pos++] = opCode;
  out[pos++] = flags;
  if (lfBytes) { WPA_PUT_BE16(out + pos, totalLen); pos += 2; }
  if (payloadLen) { memcpy(out + pos, payload, payloadLen); pos += payloadLen; }
  *outLen = pos;
  return 0;
}

static int wpsUnwrapEapolWsc(const uint8_t *frame, size_t frameLen, struct EapWscFrame *out) {
  if (!frame || !out || frameLen < WSC_EAPOL_HDR_LEN + WSC_EAP_HDR_LEN + 1) return -1;
  memset(out, 0, sizeof(*out));
  if (frame[0] < 1 || frame[0] > 3 || frame[1] != WSC_EAPOL_TYPE_EAP) return -1;
  uint16_t eapolLen = WPA_GET_BE16(frame + 2);
  if (eapolLen < WSC_EAP_HDR_LEN + 1 || (size_t)eapolLen > frameLen - WSC_EAPOL_HDR_LEN) return -1;
  const uint8_t *eap = frame + WSC_EAPOL_HDR_LEN;
  uint8_t code = eap[0];
  uint8_t id = eap[1];
  uint16_t eapLen = WPA_GET_BE16(eap + 2);
  if (eapLen < WSC_EAP_HDR_LEN + 1 || eapLen > eapolLen) return -1;
  if (code != WSC_EAP_CODE_REQUEST && code != WSC_EAP_CODE_RESPONSE) return -1;
  out->eapCode = code;
  out->eapId = id;
  uint8_t type = eap[4];
  if (type == WSC_EAP_TYPE_IDENTITY) {
    out->isIdentity = true;
    out->payload = eap + 5;
    out->payloadLen = (size_t)(eapLen - 5);
    return 0;
  }
  if (type != WSC_EAP_TYPE_EXPANDED) return -1;
  if (eapLen < WSC_EAP_HDR_LEN + WSC_EXPANDED_HDR_LEN) return -1;
  uint32_t vendorId = ((uint32_t)eap[5] << 16) | ((uint32_t)eap[6] << 8) | eap[7];
  uint32_t vendorType = WPA_GET_BE32(eap + 8);
  if (vendorId != EAP_VENDOR_WFA || vendorType != EAP_VENDOR_TYPE_WSC) return -1;
  uint8_t opCode = eap[12];
  uint8_t flags = eap[13];
  if (opCode < WSC_Start || opCode > WSC_FRAG_ACK) return -1;
  size_t off = 14;
  if (flags & WSC_FLAGS_LF) {
    if (eapLen < off + 2) return -1;
    out->hasTotalLen = true;
    out->totalLen = WPA_GET_BE16(eap + off);
    off += 2;
  }
  out->opCode = opCode;
  out->flags = flags;
  out->payload = eap + off;
  out->payloadLen = (size_t)(eapLen - off);
  if (out->hasTotalLen && !(flags & WSC_FLAGS_MF) && out->totalLen != out->payloadLen) return -1;
  return 0;
}

// ---------------- WPS Enrollee + AP Registrar state machine ----------------

struct WpsPeer {
  struct wps_context ctx;
  struct wps_registrar *reg;
  struct wps_data *wps;
  bool isRegistrar, pbc, started, done, failed, regSuccess, hasCred, needFragAck;
  bool hasLastReqId;
  uint8_t eapId, lastReqId;
  uint8_t reasmOpCode;
  uint8_t peerMac[ETH_ALEN];
  char pin[9];
  uint8_t networkKeyBuf[64];
  size_t networkKeyLen;
  struct wps_credential cred;
  uint8_t ssid[SSID_MAX_LEN];
  size_t ssidLen;
  uint8_t key[65];
  size_t keyLen;
  uint8_t reasm[WSC_MAX_REASM];
  size_t reasmLen;
  uint16_t reasmExpected;
  uint8_t lastIe[256];
  size_t lastIeLen;
  char devName[33];
  char manufacturer[65];
  char modelName[33];
  char modelNumber[33];
  char serialNumber[33];
};

static int wpsPeerCredCb(void *cbCtx, const struct wps_credential *cred) {
  struct WpsPeer *p = (struct WpsPeer *)cbCtx;
  if (!p || !cred) return -1;
  if (cred->ssid_len == 0 || cred->ssid_len > SSID_MAX_LEN) return -1;
  if (cred->key_len > sizeof(cred->key)) return -1;
  forced_memzero(&p->cred, sizeof(p->cred));
  memcpy(&p->cred, cred, sizeof(*cred));
  p->cred.cred_attr = NULL;
  p->cred.cred_attr_len = 0;
  forced_memzero(p->ssid, sizeof(p->ssid));
  memcpy(p->ssid, cred->ssid, cred->ssid_len);
  p->ssidLen = cred->ssid_len;
  forced_memzero(p->key, sizeof(p->key));
  memcpy(p->key, cred->key, cred->key_len);
  p->keyLen = cred->key_len;
  p->hasCred = true;
  return 0;
}

static int wpsPeerSetIeCb(void *cbCtx, struct wpabuf *beaconIe, struct wpabuf *probeRespIe) {
  struct WpsPeer *p = (struct WpsPeer *)cbCtx;
  if (p && beaconIe && wpabuf_len(beaconIe) <= sizeof(p->lastIe)) {
    memcpy(p->lastIe, wpabuf_head(beaconIe), wpabuf_len(beaconIe));
    p->lastIeLen = wpabuf_len(beaconIe);
  }
  wpabuf_free(beaconIe);
  wpabuf_free(probeRespIe);
  return 0;
}

static int wpsPeerRfBandCb(void *cbCtx) {
  (void)cbCtx;
  return WPS_RF_24GHZ | WPS_RF_50GHZ;
}

static void wpsPeerRegSuccessCb(void *cbCtx, const u8 *macAddr, const u8 *uuidE,
                                const u8 *devPw, size_t devPwLen) {
  (void)macAddr; (void)uuidE; (void)devPw; (void)devPwLen;
  struct WpsPeer *p = (struct WpsPeer *)cbCtx;
  if (p) p->regSuccess = true;
}

static void wpsPeerFillDevice(struct WpsPeer *p, const uint8_t ownMac[ETH_ALEN],
                              const char *devName) {
  memcpy(p->ctx.dev.mac_addr, ownMac, ETH_ALEN);
  snprintf(p->devName, sizeof(p->devName), "%s", devName);
  snprintf(p->manufacturer, sizeof(p->manufacturer), "RTL8821AU-macOS");
  snprintf(p->modelName, sizeof(p->modelName), "t2u");
  snprintf(p->modelNumber, sizeof(p->modelNumber), "1.0");
  snprintf(p->serialNumber, sizeof(p->serialNumber), "0001");
  p->ctx.dev.device_name = p->devName;
  p->ctx.dev.manufacturer = p->manufacturer;
  p->ctx.dev.model_name = p->modelName;
  p->ctx.dev.model_number = p->modelNumber;
  p->ctx.dev.serial_number = p->serialNumber;
  // Category 1 (Computer), OUI 00:50:f2:04, Sub-category 1 (PC)
  WPA_PUT_BE16(p->ctx.dev.pri_dev_type, 1);
  WPA_PUT_BE32(p->ctx.dev.pri_dev_type + 2, WPS_DEV_OUI_WFA);
  WPA_PUT_BE16(p->ctx.dev.pri_dev_type + 6, 1);
  p->ctx.dev.os_version = 0x80000000u;
  p->ctx.dev.rf_bands = WPS_RF_24GHZ | WPS_RF_50GHZ;
  p->ctx.dev.config_methods = WPS_CONFIG_PUSHBUTTON | WPS_CONFIG_LABEL | WPS_CONFIG_DISPLAY;
}

// Wipe all WPS DH private keys, AuthKey, KeyWrapKey, EMSK, nonces, PINs, and credentials.
static void wpsWipeSecrets(struct WpsPeer *p) {
  if (!p) return;
  if (p->wps) {
    struct wps_data *d = p->wps;
    if (d->dh_privkey) {
      wpabuf_clear_free(d->dh_privkey);
      d->dh_privkey = NULL;
    }
    forced_memzero(d->authkey, sizeof(d->authkey));
    forced_memzero(d->keywrapkey, sizeof(d->keywrapkey));
    forced_memzero(d->emsk, sizeof(d->emsk));
    forced_memzero(d->psk1, sizeof(d->psk1));
    forced_memzero(d->psk2, sizeof(d->psk2));
    forced_memzero(d->snonce, sizeof(d->snonce));
    forced_memzero(d->nonce_e, sizeof(d->nonce_e));
    forced_memzero(d->nonce_r, sizeof(d->nonce_r));
    forced_memzero(d->peer_hash1, sizeof(d->peer_hash1));
    forced_memzero(d->peer_hash2, sizeof(d->peer_hash2));
    if (d->dev_password) forced_memzero(d->dev_password, d->dev_password_len);
    if (d->alt_dev_password) forced_memzero(d->alt_dev_password, d->alt_dev_password_len);
    if (d->new_psk) forced_memzero(d->new_psk, d->new_psk_len);
    forced_memzero(&d->cred, sizeof(d->cred));
  }
  forced_memzero(p->ctx.psk, sizeof(p->ctx.psk));
  forced_memzero(p->networkKeyBuf, sizeof(p->networkKeyBuf));
  p->networkKeyLen = 0;
  forced_memzero(p->pin, sizeof(p->pin));
  forced_memzero(&p->cred, sizeof(p->cred));
  forced_memzero(p->ssid, sizeof(p->ssid));
  p->ssidLen = 0;
  forced_memzero(p->key, sizeof(p->key));
  p->keyLen = 0;
  forced_memzero(p->reasm, sizeof(p->reasm));
  p->reasmLen = 0;
  p->reasmExpected = 0;
  p->reasmOpCode = 0;
  p->needFragAck = false;
}

static void wpsPeerDeinit(struct WpsPeer *p) {
  if (!p) return;
  wpsWipeSecrets(p);
  if (p->wps) {
    wps_deinit(p->wps);
    p->wps = NULL;
  }
  if (p->reg) {
    wps_registrar_deinit(p->reg);
    p->reg = NULL;
    p->ctx.registrar = NULL;
  }
  p->ctx.dev.device_name = NULL;
  p->ctx.dev.manufacturer = NULL;
  p->ctx.dev.model_name = NULL;
  p->ctx.dev.model_number = NULL;
  p->ctx.dev.serial_number = NULL;
  p->ctx.network_key = NULL;
  forced_memzero(p, sizeof(*p));
}

static bool wpsValidUnicastMac(const uint8_t mac[ETH_ALEN]) {
  static const uint8_t zero[ETH_ALEN] = {0};
  return mac && !(mac[0] & 1) && memcmp(mac, zero, ETH_ALEN) != 0;
}

static int wpsEnrolleeInit(struct WpsPeer *p, const uint8_t ownMac[ETH_ALEN],
                           bool pbc, const char *pin) {
  if (!p || !wpsValidUnicastMac(ownMac)) return -1;
  if (!pbc && !wpsPinValid(pin)) return -1;
  memset(p, 0, sizeof(*p));
  p->isRegistrar = false;
  p->pbc = pbc;
  p->ctx.ap = 0;
  p->ctx.wps_state = WPS_STATE_NOT_CONFIGURED;
  if (os_get_random(p->ctx.uuid, sizeof(p->ctx.uuid))) return -1;
  wpsPeerFillDevice(p, ownMac, "t2u-enrollee");
  p->ctx.config_methods = pbc ? WPS_CONFIG_PUSHBUTTON : (WPS_CONFIG_DISPLAY | WPS_CONFIG_LABEL);
  p->ctx.auth_types = WPS_AUTH_WPAPSK | WPS_AUTH_WPA2PSK;
  p->ctx.encr_types = WPS_ENCR_TKIP | WPS_ENCR_AES;
  p->ctx.encr_types_rsn = WPS_ENCR_AES;
  p->ctx.encr_types_wpa = WPS_ENCR_TKIP | WPS_ENCR_AES;
  p->ctx.cred_cb = wpsPeerCredCb;
  p->ctx.rf_band_cb = wpsPeerRfBandCb;
  p->ctx.cb_ctx = p;
  if (!pbc) memcpy(p->pin, pin, 9);

  struct wps_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.wps = &p->ctx;
  cfg.registrar = 0;
  cfg.pbc = pbc ? 1 : 0;
  cfg.pin = pbc ? NULL : (const u8 *)p->pin;
  cfg.pin_len = pbc ? 0 : 8;
  cfg.dev_pw_id = pbc ? DEV_PW_PUSHBUTTON : DEV_PW_DEFAULT;
  p->wps = wps_init(&cfg);
  if (!p->wps) {
    wpsPeerDeinit(p);
    return -1;
  }
  return 0;
}

static int wpsRegistrarInit(struct WpsPeer *p, const uint8_t ownMac[ETH_ALEN],
                            const char *ssid, const uint8_t *networkKey, size_t networkKeyLen,
                            bool pbc, const char *pin) {
  if (!p || !wpsValidUnicastMac(ownMac) || !ssid || !networkKey) return -1;
  size_t ssidLen = strlen(ssid);
  if (ssidLen == 0 || ssidLen > SSID_MAX_LEN) return -1;
  if (networkKeyLen < 8 || networkKeyLen > sizeof(p->networkKeyBuf)) return -1;
  if (!pbc && !wpsPinValid(pin)) return -1;

  memset(p, 0, sizeof(*p));
  p->isRegistrar = true;
  p->pbc = pbc;
  p->ctx.ap = 1;
  p->ctx.wps_state = WPS_STATE_CONFIGURED;
  if (os_get_random(p->ctx.uuid, sizeof(p->ctx.uuid))) return -1;
  memcpy(p->ctx.ssid, ssid, ssidLen);
  p->ctx.ssid_len = ssidLen;
  memcpy(p->networkKeyBuf, networkKey, networkKeyLen);
  p->networkKeyLen = networkKeyLen;
  p->ctx.network_key = p->networkKeyBuf;
  p->ctx.network_key_len = networkKeyLen;
  p->ctx.use_passphrase = (networkKeyLen >= 8 && networkKeyLen <= 63);
  p->ctx.ap_auth_type = WPS_AUTH_WPA2PSK;
  p->ctx.ap_encr_type = WPS_ENCR_AES;
  p->ctx.auth_types = WPS_AUTH_WPA2PSK;
  p->ctx.encr_types = WPS_ENCR_AES;
  p->ctx.encr_types_rsn = WPS_ENCR_AES;
  p->ctx.encr_types_wpa = WPS_ENCR_TKIP | WPS_ENCR_AES;
  p->ctx.config_methods = pbc ? WPS_CONFIG_PUSHBUTTON : (WPS_CONFIG_DISPLAY | WPS_CONFIG_LABEL);
  p->ctx.rf_band_cb = wpsPeerRfBandCb;
  p->ctx.cb_ctx = p;
  wpsPeerFillDevice(p, ownMac, "t2u-registrar");
  if (!pbc) memcpy(p->pin, pin, 9);

  struct wps_registrar_config rcfg;
  memset(&rcfg, 0, sizeof(rcfg));
  rcfg.cb_ctx = p;
  rcfg.set_ie_cb = wpsPeerSetIeCb;
  rcfg.reg_success_cb = wpsPeerRegSuccessCb;
  p->reg = wps_registrar_init(&p->ctx, &rcfg);
  if (!p->reg) {
    wpsPeerDeinit(p);
    return -1;
  }
  p->ctx.registrar = p->reg;

  int regRes = pbc ? wps_registrar_button_pushed(p->reg, NULL)
                   : wps_registrar_add_pin(p->reg, NULL, NULL, (const u8 *)p->pin, 8, 120);
  if (regRes < 0) {
    wpsPeerDeinit(p);
    return -1;
  }

  struct wps_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.wps = &p->ctx;
  cfg.registrar = 1;
  cfg.pbc = pbc ? 1 : 0;
  p->wps = wps_init(&cfg);
  if (!p->wps) {
    wpsPeerDeinit(p);
    return -1;
  }
  return 0;
}

// Build next outbound EAP-WSC EAPOL-Packet for the given peer.
// Returns 1 if a frame was produced, 0 if waiting/done, -1 on error.
static int wpsNextFrame(struct WpsPeer *p, uint8_t *out, size_t outCap, size_t *outLen) {
  if (!p || !p->wps || !out || !outLen || p->failed || p->done) return -1;
  if (p->isRegistrar && !p->started) {
    p->started = true;
    return wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, ++p->eapId, WSC_Start, 0, 0,
                           NULL, 0, out, outCap, outLen) == 0 ? 1 : -1;
  }
  if (p->needFragAck) {
    p->needFragAck = false;
    uint8_t code = p->isRegistrar ? WSC_EAP_CODE_REQUEST : WSC_EAP_CODE_RESPONSE;
    uint8_t id = p->isRegistrar ? ++p->eapId : p->eapId;
    return wpsWrapEapolWsc(code, id, WSC_FRAG_ACK, 0, 0,
                           NULL, 0, out, outCap, outLen) == 0 ? 1 : -1;
  }
  enum wsc_op_code op = WSC_MSG;
  struct wpabuf *msg = wps_get_msg(p->wps, &op);
  if (!msg) {
    p->failed = true;
    return -1;
  }
  uint8_t code = p->isRegistrar ? WSC_EAP_CODE_REQUEST : WSC_EAP_CODE_RESPONSE;
  uint8_t id = p->isRegistrar ? ++p->eapId : p->eapId;
  int rc = wpsWrapEapolWsc(code, id, (uint8_t)op, 0, 0,
                           wpabuf_head_u8(msg), wpabuf_len(msg), out, outCap, outLen);
  wpabuf_clear_free(msg);
  if (rc != 0) return -1;
  if (op == WSC_Done && !p->isRegistrar) p->done = true;
  if (op == WSC_NACK) p->failed = true;
  return 1;
}

// Feed an incoming EAP-WSC EAPOL-Packet into the peer state machine.
// Returns 0 on success (WPS_CONTINUE / WPS_DONE), -1 on failure.
static int wpsProcessFrame(struct WpsPeer *p, const uint8_t *eapol, size_t eapolLen) {
  if (!p || !p->wps || !eapol || p->failed) return -1;
  struct EapWscFrame wf;
  if (wpsUnwrapEapolWsc(eapol, eapolLen, &wf) != 0) {
    p->failed = true;
    return -1;
  }
  if (!p->isRegistrar) {
    if (wf.eapCode != WSC_EAP_CODE_REQUEST) { p->failed = true; return -1; }
    if (!wf.isIdentity && p->hasLastReqId && wf.eapId == p->lastReqId) return 0;
    p->eapId = wf.eapId;
  } else {
    if (wf.eapCode != WSC_EAP_CODE_RESPONSE) { p->failed = true; return -1; }
  }
  if (wf.isIdentity) return 0;
  if (wf.opCode == WSC_Start) {
    p->started = true;
    if (!p->isRegistrar) { p->hasLastReqId = true; p->lastReqId = wf.eapId; }
    return 0;
  }
  if (wf.opCode == WSC_FRAG_ACK) {
    if (!p->isRegistrar) { p->hasLastReqId = true; p->lastReqId = wf.eapId; }
    return 0;
  }
  const uint8_t *msgData = wf.payload;
  size_t msgLen = wf.payloadLen;
  if (wf.flags & WSC_FLAGS_MF) {
    if (wf.hasTotalLen) {
      if (p->reasmLen > 0 || wf.totalLen == 0 || wf.totalLen < wf.payloadLen ||
          wf.totalLen > sizeof(p->reasm)) {
        p->failed = true;
        return -1;
      }
      p->reasmExpected = wf.totalLen;
      p->reasmOpCode = wf.opCode;
    } else if (p->reasmLen == 0) {
      p->reasmOpCode = wf.opCode;
    } else if (wf.opCode != p->reasmOpCode) {
      p->failed = true;
      return -1;
    }
    if (wf.payloadLen > sizeof(p->reasm) - p->reasmLen) { p->failed = true; return -1; }
    if (wf.payloadLen) memcpy(p->reasm + p->reasmLen, wf.payload, wf.payloadLen);
    p->reasmLen += wf.payloadLen;
    p->needFragAck = true;
    if (!p->isRegistrar) { p->hasLastReqId = true; p->lastReqId = wf.eapId; }
    return 0;
  }
  if (p->reasmLen > 0) {
    if (wf.hasTotalLen || wf.opCode != p->reasmOpCode ||
        wf.payloadLen > sizeof(p->reasm) - p->reasmLen) {
      p->failed = true;
      return -1;
    }
    if (wf.payloadLen) memcpy(p->reasm + p->reasmLen, wf.payload, wf.payloadLen);
    p->reasmLen += wf.payloadLen;
    if (p->reasmExpected && p->reasmLen != p->reasmExpected) { p->failed = true; return -1; }
    msgData = p->reasm;
    msgLen = p->reasmLen;
  } else if (wf.hasTotalLen && (wf.totalLen == 0 || wf.totalLen != wf.payloadLen)) {
    p->failed = true;
    return -1;
  }
  struct wpabuf buf;
  wpabuf_set(&buf, msgData, msgLen);
  enum wps_process_res res = wps_process_msg(p->wps, (enum wsc_op_code)wf.opCode, &buf);
  forced_memzero(p->reasm, p->reasmLen);
  p->reasmLen = 0;
  p->reasmExpected = 0;
  p->reasmOpCode = 0;
  if (res == WPS_DONE) {
    if (!p->isRegistrar) { p->hasLastReqId = true; p->lastReqId = wf.eapId; }
    p->done = true;
    return 0;
  }
  if (res == WPS_CONTINUE) {
    if (!p->isRegistrar) { p->hasLastReqId = true; p->lastReqId = wf.eapId; }
    return 0;
  }
  p->failed = true;
  return -1;
}

// ---------------- Wi-Fi Easy Connect (DPP) ----------------

enum {
  DPP_FRAME_AUTH_REQ = 0,
  DPP_FRAME_AUTH_RESP = 1,
  DPP_FRAME_AUTH_CONF = 2,
  DPP_FRAME_PRESENCE_ANN = 13,
  DPP_CRYPTO_SUITE_P256 = 1,
  DPP_GAS_INITIAL_REQ = 10,
  DPP_GAS_INITIAL_RESP = 11,
  DPP_ACTION_HDR_LEN = 8 // cat(1) + act(1) + OUI(3) + type(1) + suite(1) + subtype(1)
};

static const uint8_t dppAdvProtoIe[10] = {
  WLAN_EID_ADV_PROTO, 8, 0x7f, WLAN_EID_VENDOR_SPECIFIC, 5,
  0x50, 0x6f, 0x9a, 0x1a, 0x01
};

struct DppActionFrame {
  uint8_t cryptoSuite;
  uint8_t frameType;
  const uint8_t *hdr6;    // OUI(3) + type(1) + suite(1) + subtype(1) AD for AES-SIV
  const uint8_t *attrs;
  size_t attrsLen;
};

struct DppBootstrapPeer {
  struct dpp_global *global;
  struct dpp_bootstrap_info *bi;
  char uri[512];
  uint8_t ownMac[ETH_ALEN];
};

static bool dppValidChanList(const char *chanList) {
  if (!chanList || !chanList[0]) return false;
  for (size_t i = 0; chanList[i]; i++) {
    char c = chanList[i];
    if (!((c >= '0' && c <= '9') || c == '/' || c == ',')) return false;
  }
  return true;
}

static void dppBootstrapDeinit(struct DppBootstrapPeer *peer) {
  if (!peer) return;
  if (peer->global) {
    dpp_global_deinit(peer->global);
    peer->global = NULL;
    peer->bi = NULL;
  }
  forced_memzero(peer, sizeof(*peer));
}

static int dppGenerateBootstrap(struct DppBootstrapPeer *peer,
                                const uint8_t mac[ETH_ALEN],
                                const char *chanList) {
  if (!peer) return -1;
  if (mac && !wpsValidUnicastMac(mac)) return -1;
  if (chanList && !dppValidChanList(chanList)) return -1;
  memset(peer, 0, sizeof(*peer));
  peer->global = dpp_global_init(NULL);
  if (!peer->global) return -1;

  char cmd[256];
  int n;
  if (mac && chanList) {
    n = snprintf(cmd, sizeof(cmd),
                 "type=qrcode curve=P-256 chan=%s mac=%02x%02x%02x%02x%02x%02x",
                 chanList, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    memcpy(peer->ownMac, mac, ETH_ALEN);
  } else if (chanList) {
    n = snprintf(cmd, sizeof(cmd), "type=qrcode curve=P-256 chan=%s", chanList);
  } else if (mac) {
    n = snprintf(cmd, sizeof(cmd), "type=qrcode curve=P-256 mac=%02x%02x%02x%02x%02x%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    memcpy(peer->ownMac, mac, ETH_ALEN);
  } else {
    n = snprintf(cmd, sizeof(cmd), "type=qrcode curve=P-256");
  }
  if (n < 0 || (size_t)n >= sizeof(cmd)) {
    dppBootstrapDeinit(peer);
    return -1;
  }
  int id = dpp_bootstrap_gen(peer->global, cmd);
  if (id <= 0) {
    dppBootstrapDeinit(peer);
    return -1;
  }
  peer->bi = dpp_bootstrap_get_id(peer->global, (unsigned int)id);
  const char *uri = dpp_bootstrap_get_uri(peer->global, (unsigned int)id);
  if (!peer->bi || !uri || strlen(uri) >= sizeof(peer->uri)) {
    dppBootstrapDeinit(peer);
    return -1;
  }
  snprintf(peer->uri, sizeof(peer->uri), "%s", uri);
  return 0;
}

// Strict DPP QR URI parser/validator wrapping wpa_supplicant's dpp_add_qr_code().
static int dppParseQrUri(struct dpp_global *dpp, const char *uri,
                         struct dpp_bootstrap_info **outBi) {
  if (!dpp || !uri) return -1;
  size_t len = strlen(uri);
  if (len < 10 || len >= 512) return -1;
  if (strncmp(uri, "DPP:", 4) != 0) return -1;
  if (uri[len - 2] != ';' || uri[len - 1] != ';') return -1;
  bool seenC = false, seenM = false, seenK = false, seenI = false;
  const char *p = uri + 4;
  while (p < uri + len - 2) {
    if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x7f) return -1;
    const char *semi = strchr(p, ';');
    if (!semi || semi == p) return -1;
    if (semi - p < 2 || p[1] != ':') return -1;
    if (p[0] == 'C') { if (seenC) return -1; seenC = true; }
    else if (p[0] == 'M') { if (seenM) return -1; seenM = true; }
    else if (p[0] == 'K') { if (seenK || semi - p == 2) return -1; seenK = true; }
    else if (p[0] == 'I') { if (seenI) return -1; seenI = true; }
    for (const char *q = p; q < semi; q++) {
      if ((unsigned char)*q < 0x20 || (unsigned char)*q >= 0x7f) return -1;
    }
    p = semi + 1;
  }
  if (!seenK) return -1;
  struct dpp_bootstrap_info *bi = dpp_add_qr_code(dpp, uri);
  if (!bi || !bi->pubkey || !bi->curve) {
    if (bi) {
      char idStr[16];
      snprintf(idStr, sizeof(idStr), "%u", bi->id);
      dpp_bootstrap_remove(dpp, idStr);
    }
    return -1;
  }
  if (outBi) *outBi = bi;
  return 0;
}

static bool dppValidFrameType(uint8_t frameType) {
  return frameType == DPP_FRAME_AUTH_REQ ||
         frameType == DPP_FRAME_AUTH_RESP ||
         frameType == DPP_FRAME_AUTH_CONF ||
         frameType == DPP_FRAME_PRESENCE_ANN;
}

static int dppWrapActionFrame(uint8_t frameType, const uint8_t *attrs, size_t attrsLen,
                              uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen || !dppValidFrameType(frameType)) return -1;
  if (attrsLen > 0 && !attrs) return -1;
  if (attrsLen > outCap || DPP_ACTION_HDR_LEN > outCap - attrsLen) return -1;
  out[0] = WLAN_ACTION_PUBLIC;
  out[1] = WLAN_PA_VENDOR_SPECIFIC;
  out[2] = 0x50; out[3] = 0x6f; out[4] = 0x9a;
  out[5] = DPP_OUI_TYPE;
  out[6] = DPP_CRYPTO_SUITE_P256;
  out[7] = frameType;
  if (attrsLen) memcpy(out + DPP_ACTION_HDR_LEN, attrs, attrsLen);
  *outLen = DPP_ACTION_HDR_LEN + attrsLen;
  return 0;
}

static int dppUnwrapActionFrame(const uint8_t *frame, size_t frameLen,
                                struct DppActionFrame *out) {
  if (!frame || !out || frameLen < DPP_ACTION_HDR_LEN) return -1;
  memset(out, 0, sizeof(*out));
  if (frame[0] != WLAN_ACTION_PUBLIC || frame[1] != WLAN_PA_VENDOR_SPECIFIC) return -1;
  if (frame[2] != 0x50 || frame[3] != 0x6f || frame[4] != 0x9a) return -1;
  if (frame[5] != DPP_OUI_TYPE || frame[6] != DPP_CRYPTO_SUITE_P256) return -1;
  if (!dppValidFrameType(frame[7])) return -1;
  const uint8_t *attrs = frame + DPP_ACTION_HDR_LEN;
  size_t attrsLen = frameLen - DPP_ACTION_HDR_LEN;
  if (dpp_check_attrs(attrs, attrsLen) < 0) return -1;
  out->cryptoSuite = frame[6];
  out->frameType = frame[7];
  out->hdr6 = frame + 2;
  out->attrs = attrs;
  out->attrsLen = attrsLen;
  return 0;
}

static int dppWrapPresenceAnnouncement(const struct dpp_bootstrap_info *bi,
                                       uint8_t *out, size_t outCap, size_t *outLen) {
  if (!bi || !out || !outLen) return -1;
  uint8_t attr[4 + SHA256_MAC_LEN];
  WPA_PUT_LE16(attr, DPP_ATTR_R_BOOTSTRAP_KEY_HASH);
  WPA_PUT_LE16(attr + 2, SHA256_MAC_LEN);
  memcpy(attr + 4, bi->pubkey_hash_chirp, SHA256_MAC_LEN);
  return dppWrapActionFrame(DPP_FRAME_PRESENCE_ANN, attr, sizeof(attr), out, outCap, outLen);
}

static int dppWrapGasConfigResp(uint8_t dialogToken, uint16_t status,
                                const uint8_t *confRespAttrs, size_t attrsLen,
                                uint8_t *out, size_t outCap, size_t *outLen) {
  if (!out || !outLen || (attrsLen > 0 && !confRespAttrs)) return -1;
  if (attrsLen > 0xffffu) return -1;
  size_t hdrLen = 7 + sizeof(dppAdvProtoIe) + 2;
  if (hdrLen > outCap || attrsLen > outCap - hdrLen) return -1;
  size_t pos = 0;
  out[pos++] = WLAN_ACTION_PUBLIC;
  out[pos++] = DPP_GAS_INITIAL_RESP;
  out[pos++] = dialogToken;
  WPA_PUT_LE16(out + pos, status); pos += 2;
  WPA_PUT_LE16(out + pos, 0); pos += 2; // Comeback Delay = 0
  memcpy(out + pos, dppAdvProtoIe, sizeof(dppAdvProtoIe)); pos += sizeof(dppAdvProtoIe);
  WPA_PUT_LE16(out + pos, (u16)attrsLen); pos += 2;
  if (attrsLen) { memcpy(out + pos, confRespAttrs, attrsLen); pos += attrsLen; }
  *outLen = pos;
  return 0;
}

static int dppUnwrapGasConfigReq(const uint8_t *frame, size_t frameLen,
                                 uint8_t *dialogToken,
                                 const uint8_t **attrs, size_t *attrsLen) {
  if (!frame || !dialogToken || !attrs || !attrsLen) return -1;
  size_t hdrLen = 3 + sizeof(dppAdvProtoIe) + 2;
  if (frameLen < hdrLen) return -1;
  if (frame[0] != WLAN_ACTION_PUBLIC || frame[1] != DPP_GAS_INITIAL_REQ) return -1;
  if (memcmp(frame + 3, dppAdvProtoIe, sizeof(dppAdvProtoIe)) != 0) return -1;
  uint16_t qlen = WPA_GET_LE16(frame + 3 + sizeof(dppAdvProtoIe));
  if ((size_t)qlen != frameLen - hdrLen) return -1;
  const uint8_t *q = frame + hdrLen;
  if (dpp_check_attrs(q, qlen) < 0) return -1;
  *dialogToken = frame[2];
  *attrs = q;
  *attrsLen = qlen;
  return 0;
}

static int dppUnwrapGasConfigResp(const uint8_t *frame, size_t frameLen,
                                  uint8_t *dialogToken, uint16_t *status,
                                  const uint8_t **attrs, size_t *attrsLen) {
  if (!frame || !dialogToken || !status || !attrs || !attrsLen) return -1;
  size_t hdrLen = 7 + sizeof(dppAdvProtoIe) + 2;
  if (frameLen < hdrLen) return -1;
  if (frame[0] != WLAN_ACTION_PUBLIC || frame[1] != DPP_GAS_INITIAL_RESP) return -1;
  if (memcmp(frame + 7, dppAdvProtoIe, sizeof(dppAdvProtoIe)) != 0) return -1;
  uint16_t qlen = WPA_GET_LE16(frame + 7 + sizeof(dppAdvProtoIe));
  if ((size_t)qlen != frameLen - hdrLen) return -1;
  const uint8_t *q = frame + hdrLen;
  if (dpp_check_attrs(q, qlen) < 0) return -1;
  *dialogToken = frame[2];
  *status = WPA_GET_LE16(frame + 3);
  *attrs = q;
  *attrsLen = qlen;
  return 0;
}

// Explicitly wipe DPP shared secrets, k1/k2/ke/bk, nonces, and provisioned credentials.
static void dppWipeAuthSecrets(struct dpp_authentication *auth) {
  if (!auth) return;
  forced_memzero(auth->Mx, sizeof(auth->Mx)); auth->Mx_len = 0;
  forced_memzero(auth->Nx, sizeof(auth->Nx)); auth->Nx_len = 0;
  forced_memzero(auth->Lx, sizeof(auth->Lx)); auth->Lx_len = 0;
  forced_memzero(auth->k1, sizeof(auth->k1));
  forced_memzero(auth->k2, sizeof(auth->k2));
  forced_memzero(auth->ke, sizeof(auth->ke));
  forced_memzero(auth->bk, sizeof(auth->bk));
  forced_memzero(auth->i_nonce, sizeof(auth->i_nonce));
  forced_memzero(auth->r_nonce, sizeof(auth->r_nonce));
  forced_memzero(auth->e_nonce, sizeof(auth->e_nonce));
  forced_memzero(auth->c_nonce, sizeof(auth->c_nonce));
  for (unsigned i = 0; i < DPP_MAX_CONF_OBJ; i++) {
    forced_memzero(auth->conf_obj[i].ssid, sizeof(auth->conf_obj[i].ssid));
    auth->conf_obj[i].ssid_len = 0;
    forced_memzero(auth->conf_obj[i].passphrase, sizeof(auth->conf_obj[i].passphrase));
    forced_memzero(auth->conf_obj[i].psk, sizeof(auth->conf_obj[i].psk));
    auth->conf_obj[i].psk_set = 0;
  }
  if (auth->req_msg) { wpabuf_clear_free(auth->req_msg); auth->req_msg = NULL; }
  if (auth->resp_msg) { wpabuf_clear_free(auth->resp_msg); auth->resp_msg = NULL; }
  if (auth->conf_req) { wpabuf_clear_free(auth->conf_req); auth->conf_req = NULL; }
  if (auth->net_access_key) { wpabuf_clear_free(auth->net_access_key); auth->net_access_key = NULL; }
}

static void dppAuthFreeClean(struct dpp_authentication *auth) {
  if (!auth) return;
  dppWipeAuthSecrets(auth);
  dpp_auth_deinit(auth);
}

// Convert channel number (optional, 0 = default 2.4 GHz social channels) to DPP opclass/channel.
static int dppChanSpecForChannel(unsigned channel, char *out, size_t outCap) {
  if (!out || outCap < 16) return -1;
  if (channel == 0) {
    snprintf(out, outCap, "81/1,81/6,81/11");
    return 0;
  }
  if (channel >= 1 && channel <= 13) {
    snprintf(out, outCap, "81/%u", channel);
    return 0;
  }
  if (channel >= 36 && channel <= 48 && ((channel - 36) % 4) == 0) {
    snprintf(out, outCap, "115/%u", channel);
    return 0;
  }
  if (channel >= 149 && channel <= 165 && ((channel - 149) % 4) == 0) {
    snprintf(out, outCap, "125/%u", channel);
    return 0;
  }
  return -1;
}

static int dppBootstrapCommand(unsigned channel, bool jsonOut) {
  char chanList[32];
  if (dppChanSpecForChannel(channel, chanList, sizeof(chanList)) != 0) return 2;
  struct DppBootstrapPeer peer;
  if (dppGenerateBootstrap(&peer, NULL, chanList) != 0) {
    fputs("dpp-bootstrap: failed to generate ephemeral P-256 bootstrap key\n", stderr);
    return 1;
  }
  if (jsonOut) {
    printf("{\"type\":\"dpp_bootstrap\",\"curve\":\"P-256\",\"channels\":\"%s\",\"uri\":\"%s\"}\n",
           chanList, peer.uri);
  } else {
    puts(peer.uri);
  }
  dppBootstrapDeinit(&peer);
  return 0;
}

static bool wpsDppBufAllZero(const void *buf, size_t len) {
  const uint8_t *b = (const uint8_t *)buf;
  for (size_t i = 0; i < len; i++) {
    if (b[i] != 0) return false;
  }
  return true;
}

// ---------------- Offline selftests ----------------

static int wpsRunHandshakeSelftest(bool pbc, const char *pin) {
  const uint8_t staMac[ETH_ALEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t apMac[ETH_ALEN]  = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  const char *ssid = pbc ? "T2U-WPS-PBC" : "T2U-WPS-PIN";
  const char *pass = pbc ? "PushButtonPassphrase2026" : "AuthorizedPinPass2026";
  struct WpsPeer enr, reg;
  int rc = 1;
  memset(&enr, 0, sizeof(enr));
  memset(&reg, 0, sizeof(reg));

  if (wpsEnrolleeInit(&enr, staMac, pbc, pin) != 0) goto out;
  if (wpsRegistrarInit(&reg, apMac, ssid, (const uint8_t *)pass, strlen(pass), pbc, pin) != 0)
    goto out;

  // EAP-Identity round-trip check
  uint8_t frame[2048];
  size_t frameLen = 0;
  if (wpsWrapEapolWscIdentity(WSC_EAP_CODE_RESPONSE, 1, WSC_ID_ENROLLEE,
                              WSC_ID_ENROLLEE_LEN, frame, sizeof(frame), &frameLen) != 0)
    goto out;
  struct EapWscFrame wf;
  if (wpsUnwrapEapolWsc(frame, frameLen, &wf) != 0 || !wf.isIdentity ||
      wf.payloadLen != WSC_ID_ENROLLEE_LEN ||
      memcmp(wf.payload, WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN) != 0)
    goto out;
  if (wpsProcessFrame(&reg, frame, frameLen) != 0) goto out;

  // Full WSC_Start -> M1 -> M2 -> M3 -> M4 -> M5 -> M6 -> M7 -> M8 -> WSC_Done
  bool regTurn = true;
  bool gotCred = false;
  for (unsigned step = 0; step < 20; step++) {
    struct WpsPeer *tx = regTurn ? &reg : &enr;
    struct WpsPeer *rx = regTurn ? &enr : &reg;
    if (tx->done && rx->done) break;
    int got = wpsNextFrame(tx, frame, sizeof(frame), &frameLen);
    if (got != 1) goto out;
    if (wpsUnwrapEapolWsc(frame, frameLen, &wf) != 0 || wf.isIdentity) goto out;
    if (wpsProcessFrame(rx, frame, frameLen) != 0) goto out;
    if (enr.hasCred) gotCred = true;
    if (enr.done && reg.done) break;
    regTurn = !regTurn;
  }
  if (!gotCred || !enr.hasCred || !enr.done || !reg.done) goto out;
  if (enr.ssidLen != strlen(ssid) || memcmp(enr.ssid, ssid, enr.ssidLen) != 0) goto out;
  if (enr.keyLen != strlen(pass) || memcmp(enr.key, pass, enr.keyLen) != 0) goto out;
  if (enr.cred.auth_type != WPS_AUTH_WPA2PSK || enr.cred.encr_type != WPS_ENCR_AES) goto out;

  // Verify explicit key wiping zeroes DH private key, AuthKey, KeyWrapKey, EMSK, and secrets.
  wpsWipeSecrets(&enr);
  wpsWipeSecrets(&reg);
  if (enr.wps->dh_privkey != NULL || reg.wps->dh_privkey != NULL) goto out;
  if (!wpsDppBufAllZero(enr.wps->authkey, sizeof(enr.wps->authkey)) ||
      !wpsDppBufAllZero(enr.wps->keywrapkey, sizeof(enr.wps->keywrapkey)) ||
      !wpsDppBufAllZero(enr.wps->emsk, sizeof(enr.wps->emsk)) ||
      !wpsDppBufAllZero(reg.wps->authkey, sizeof(reg.wps->authkey)) ||
      !wpsDppBufAllZero(reg.wps->keywrapkey, sizeof(reg.wps->keywrapkey)) ||
      !wpsDppBufAllZero(reg.wps->emsk, sizeof(reg.wps->emsk)) ||
      !wpsDppBufAllZero(enr.key, sizeof(enr.key)) ||
      !wpsDppBufAllZero(enr.ssid, sizeof(enr.ssid)) ||
      !wpsDppBufAllZero(reg.networkKeyBuf, sizeof(reg.networkKeyBuf)) ||
      !wpsDppBufAllZero(reg.pin, sizeof(reg.pin)))
    goto out;

  rc = 0;
out:
  wpsPeerDeinit(&enr);
  wpsPeerDeinit(&reg);
  return rc;
}

static int wpsDppSelftest(void) {
  // 1. WPS PIN checksum validation
  if (wpsPinChecksum(1234567) != 0) return 1;
  if (!wpsPinValid("12345670")) return 1;
  char validPin[9];
  unsigned int generated = 0;
  if (wps_generate_pin(&generated) != 0) return 1;
  snprintf(validPin, sizeof(validPin), "%08u", generated);
  if (strcmp(validPin, "00000000") == 0) memcpy(validPin, "12345670", 9);
  if (!wpsPinValid(validPin)) return 1;
  if (wpsPinValid(NULL) || wpsPinValid("") || wpsPinValid("1234567") ||
      wpsPinValid("123456789") || wpsPinValid("12345671") ||
      wpsPinValid("1234abcd") || wpsPinValid("00000000"))
    return 1;

  // 2. WPS Vendor IE build & parse round-trip + malformed rejection
  const uint8_t uuid[WPS_UUID_LEN] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t ieBuf[256];
  size_t ieLen = 0;
  struct WpsBeaconInfo info;
  if (wpsBuildApIe(WPS_STATE_CONFIGURED, true, DEV_PW_PUSHBUTTON, WPS_CONFIG_PUSHBUTTON,
                   uuid, WPS_RF_24GHZ | WPS_RF_50GHZ, "TestAP", ieBuf, sizeof(ieBuf), &ieLen) != 0)
    return 1;
  if (wpsParseBeaconIe(ieBuf, ieLen, &info) != 0 || !info.present ||
      info.wpsState != WPS_STATE_CONFIGURED || !info.selectedRegistrar ||
      !info.pbcActive || info.pinActive || info.devPasswordId != DEV_PW_PUSHBUTTON ||
      !info.hasUuidE || memcmp(info.uuidE, uuid, WPS_UUID_LEN) != 0 ||
      strcmp(info.deviceName, "TestAP") != 0)
    return 1;
  if (wpsBuildApIe(WPS_STATE_CONFIGURED, true, DEV_PW_DEFAULT, WPS_CONFIG_LABEL | WPS_CONFIG_DISPLAY,
                   uuid, WPS_RF_50GHZ, "PinAP", ieBuf, sizeof(ieBuf), &ieLen) != 0)
    return 1;
  if (wpsParseBeaconIe(ieBuf, ieLen, &info) != 0 || !info.present ||
      info.pbcActive || !info.pinActive || info.devPasswordId != DEV_PW_DEFAULT)
    return 1;
  // Truncated IE rejected, absent IE returns present=false
  if (wpsParseBeaconIe(ieBuf, ieLen - 1, &info) == 0) return 1;
  const uint8_t nonWpsIe[] = {0, 4, 't', 'e', 's', 't'};
  if (wpsParseBeaconIe(nonWpsIe, sizeof(nonWpsIe), &info) != 0 || info.present) return 1;
  // Malformed EAP-WSC unwrap rejection + fragmentation WSC_FRAG_ACK & LF checks
  uint8_t badEapol[20] = {2, 0, 0, 12, 1, 1, 0, 12, 254, 0, 0x37, 0x2a, 0, 0, 0, 99, 4, 0};
  struct EapWscFrame badWf;
  if (wpsUnwrapEapolWsc(badEapol, sizeof(badEapol), &badWf) == 0) return 1;
  {
    const uint8_t macA[ETH_ALEN] = {0x02, 0x21, 0x22, 0x23, 0x24, 0x25};
    struct WpsPeer fp;
    uint8_t frag[128], ack[128];
    size_t fragLen = 0, ackLen = 0;
    struct EapWscFrame awf;
    if (wpsEnrolleeInit(&fp, macA, true, NULL) != 0) return 1;
    // Reject MF with totalLen < payloadLen.
    if (wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, 1, WSC_MSG, WSC_FLAGS_MF | WSC_FLAGS_LF, 2,
                        (const uint8_t *)"ABCD", 4, frag, sizeof(frag), &fragLen) != 0 ||
        wpsProcessFrame(&fp, frag, fragLen) == 0) {
      wpsPeerDeinit(&fp);
      return 1;
    }
    wpsPeerDeinit(&fp);
    // Valid first fragment sets needFragAck -> wpsNextFrame emits WSC_FRAG_ACK; duplicate eapId ignored; repeated LF rejected.
    if (wpsEnrolleeInit(&fp, macA, true, NULL) != 0) return 1;
    if (wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, 2, WSC_MSG, WSC_FLAGS_MF | WSC_FLAGS_LF, 8,
                        (const uint8_t *)"ABCD", 4, frag, sizeof(frag), &fragLen) != 0 ||
        wpsProcessFrame(&fp, frag, fragLen) != 0 || !fp.needFragAck ||
        wpsNextFrame(&fp, ack, sizeof(ack), &ackLen) != 1 ||
        wpsUnwrapEapolWsc(ack, ackLen, &awf) != 0 || awf.opCode != WSC_FRAG_ACK || fp.needFragAck) {
      wpsPeerDeinit(&fp);
      return 1;
    }
    if (wpsProcessFrame(&fp, frag, fragLen) != 0 || fp.needFragAck || fp.reasmLen != 4) {
      wpsPeerDeinit(&fp);
      return 1;
    }
    if (wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, 3, WSC_MSG, WSC_FLAGS_LF, 4,
                        (const uint8_t *)"EFGH", 4, frag, sizeof(frag), &fragLen) != 0 ||
        wpsProcessFrame(&fp, frag, fragLen) == 0) {
      wpsPeerDeinit(&fp);
      return 1;
    }
    wpsPeerDeinit(&fp);
  }

  // 3. Full WPS Enrollee <-> Registrar M1-M8 handshakes (PBC + authorized PIN)
  if (wpsRunHandshakeSelftest(true, NULL) != 0) return 1;
  if (wpsRunHandshakeSelftest(false, "12345670") != 0) return 1;

  // Reject wrong PIN cleanly in Registrar vs Enrollee
  {
    const uint8_t staMac[ETH_ALEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x66};
    const uint8_t apMac[ETH_ALEN]  = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xff};
    struct WpsPeer enr, reg;
    memset(&enr, 0, sizeof(enr));
    memset(&reg, 0, sizeof(reg));
    if (wpsEnrolleeInit(&enr, staMac, false, "12345670") != 0 ||
        wpsRegistrarInit(&reg, apMac, "T2U-WPS-PIN", (const uint8_t *)"SecretPass2026", 14,
                         false, "87654325") != 0) {
      wpsPeerDeinit(&enr); wpsPeerDeinit(&reg);
      return 1;
    }
    uint8_t frame[2048];
    size_t frameLen = 0;
    bool regTurn = true, rejected = false;
    for (unsigned step = 0; step < 16; step++) {
      struct WpsPeer *tx = regTurn ? &reg : &enr;
      struct WpsPeer *rx = regTurn ? &enr : &reg;
      if (wpsNextFrame(tx, frame, sizeof(frame), &frameLen) != 1 ||
          wpsProcessFrame(rx, frame, frameLen) != 0) {
        rejected = true;
        break;
      }
      regTurn = !regTurn;
    }
    bool leaked = enr.hasCred;
    wpsPeerDeinit(&enr);
    wpsPeerDeinit(&reg);
    if (!rejected || leaked) return 1;
  }

  // 4. DPP QR URI generate / parse round-trip + invalid URI rejection
  const uint8_t enrMac[ETH_ALEN] = {0x02, 0xde, 0xad, 0xbe, 0xef, 0x01};
  const uint8_t cfgMac[ETH_ALEN] = {0x02, 0xde, 0xad, 0xbe, 0xef, 0x02};
  struct DppBootstrapPeer enrBoot, cfgBoot;
  struct dpp_authentication *cfgAuth = NULL, *enrAuth = NULL;
  struct wpabuf *authConf = NULL, *gasReq = NULL, *confRespAttrs = NULL;
  int dppRc = 1;
  memset(&enrBoot, 0, sizeof(enrBoot));
  memset(&cfgBoot, 0, sizeof(cfgBoot));

  if (dppGenerateBootstrap(&enrBoot, enrMac, "81/1,81/6,115/36") != 0) goto dpp_out;
  if (strncmp(enrBoot.uri, "DPP:", 4) != 0) goto dpp_out;
  size_t uriLen = strlen(enrBoot.uri);
  if (uriLen < 20 || enrBoot.uri[uriLen - 2] != ';' || enrBoot.uri[uriLen - 1] != ';')
    goto dpp_out;
  if (!strstr(enrBoot.uri, "C:81/1,81/6,115/36;") || !strstr(enrBoot.uri, "M:02deadbeef01;") ||
      !strstr(enrBoot.uri, "K:"))
    goto dpp_out;

  if (dppGenerateBootstrap(&cfgBoot, cfgMac, NULL) != 0) goto dpp_out;
  struct dpp_bootstrap_info *parsedEnr = NULL;
  if (dppParseQrUri(cfgBoot.global, enrBoot.uri, &parsedEnr) != 0 || !parsedEnr) goto dpp_out;

  // Reject malformed DPP URIs
  if (dppParseQrUri(cfgBoot.global, NULL, NULL) == 0 ||
      dppParseQrUri(cfgBoot.global, "WIFI:S:foo;;", NULL) == 0 ||
      dppParseQrUri(cfgBoot.global, "DPP:C:81/1;M:02deadbeef01;;", NULL) == 0 ||
      dppParseQrUri(cfgBoot.global, "DPP:K:not-valid-base64;;", NULL) == 0 ||
      dppParseQrUri(cfgBoot.global, "DPP:K:AAAA;K:BBBB;;", NULL) == 0 ||
      dppParseQrUri(cfgBoot.global, "DPP:C:81/1;M:02deadbeef01;K:AAAA", NULL) == 0)
    goto dpp_out;

  // Presence Announcement framing round-trip (subtype 13)
  uint8_t paFrame[128];
  size_t paLen = 0;
  struct DppActionFrame af;
  if (dppWrapPresenceAnnouncement(enrBoot.bi, paFrame, sizeof(paFrame), &paLen) != 0) goto dpp_out;
  if (dppUnwrapActionFrame(paFrame, paLen, &af) != 0 || af.frameType != DPP_FRAME_PRESENCE_ANN ||
      paFrame[0] != 4 || paFrame[1] != 9 || paFrame[2] != 0x50 || paFrame[3] != 0x6f ||
      paFrame[4] != 0x9a || paFrame[5] != 0x1a)
    goto dpp_out;

  // 5. Full DPP Configurator <-> Enrollee Auth Req/Resp/Conf + GAS Config Req/Resp round-trip
  const char *dppSsid = "T2U-EasyConnect";
  const char *dppPass = "EasyConnectSecret2026";
  char ssidHex[65], passHex[129], confParams[256];
  if (wpa_snprintf_hex(ssidHex, sizeof(ssidHex), (const u8 *)dppSsid, strlen(dppSsid)) !=
      (int)(strlen(dppSsid) * 2))
    goto dpp_out;
  if (wpa_snprintf_hex(passHex, sizeof(passHex), (const u8 *)dppPass, strlen(dppPass)) !=
      (int)(strlen(dppPass) * 2))
    goto dpp_out;
  int pn = snprintf(confParams, sizeof(confParams),
                    "conf=sta-psk ssid=%s pass=%s", ssidHex, passHex);
  if (pn < 0 || (size_t)pn >= sizeof(confParams)) goto dpp_out;

  cfgAuth = dpp_auth_init(cfgBoot.global, NULL, parsedEnr, NULL,
                          DPP_CAPAB_CONFIGURATOR, 2412, NULL, 0);
  if (!cfgAuth || !cfgAuth->req_msg) goto dpp_out;
  if (dpp_set_configurator(cfgAuth, confParams) != 0) goto dpp_out;

  // Auth Req framing check (Cat 4 Act 9, 50:6f:9a:1a, subtype 0)
  uint8_t dppBuf[2048];
  size_t dppLen = 0;
  if (dppUnwrapActionFrame(wpabuf_head_u8(cfgAuth->req_msg), wpabuf_len(cfgAuth->req_msg), &af) != 0 ||
      af.frameType != DPP_FRAME_AUTH_REQ)
    goto dpp_out;
  if (dppWrapActionFrame(DPP_FRAME_AUTH_REQ, af.attrs, af.attrsLen,
                         dppBuf, sizeof(dppBuf), &dppLen) != 0)
    goto dpp_out;
  if (dppUnwrapActionFrame(dppBuf, dppLen, &af) != 0) goto dpp_out;

  enrAuth = dpp_auth_req_rx(enrBoot.global, NULL, DPP_CAPAB_ENROLLEE, 0,
                            NULL, enrBoot.bi, 2412, af.hdr6, af.attrs, af.attrsLen);
  if (!enrAuth || !enrAuth->resp_msg) goto dpp_out;

  // Auth Resp framing check (subtype 1)
  if (dppUnwrapActionFrame(wpabuf_head_u8(enrAuth->resp_msg), wpabuf_len(enrAuth->resp_msg), &af) != 0 ||
      af.frameType != DPP_FRAME_AUTH_RESP)
    goto dpp_out;
  if (dppWrapActionFrame(DPP_FRAME_AUTH_RESP, af.attrs, af.attrsLen,
                         dppBuf, sizeof(dppBuf), &dppLen) != 0)
    goto dpp_out;
  if (dppUnwrapActionFrame(dppBuf, dppLen, &af) != 0) goto dpp_out;

  authConf = dpp_auth_resp_rx(cfgAuth, af.hdr6, af.attrs, af.attrsLen);
  if (!authConf) goto dpp_out;

  // Auth Conf framing check (subtype 2)
  if (dppUnwrapActionFrame(wpabuf_head_u8(authConf), wpabuf_len(authConf), &af) != 0 ||
      af.frameType != DPP_FRAME_AUTH_CONF)
    goto dpp_out;
  if (dppWrapActionFrame(DPP_FRAME_AUTH_CONF, af.attrs, af.attrsLen,
                         dppBuf, sizeof(dppBuf), &dppLen) != 0)
    goto dpp_out;
  if (dppUnwrapActionFrame(dppBuf, dppLen, &af) != 0) goto dpp_out;

  if (dpp_auth_conf_rx(enrAuth, af.hdr6, af.attrs, af.attrsLen) != 0) goto dpp_out;

  // GAS Config Request -> Configurator -> GAS Config Response -> Enrollee
  gasReq = dpp_build_conf_req_helper(enrAuth, "t2u-sta", DPP_NETROLE_STA,
                                     NULL, NULL, NULL, NULL);
  if (!gasReq) goto dpp_out;
  uint8_t dialogTok = 0;
  const uint8_t *reqAttrs = NULL;
  size_t reqAttrsLen = 0;
  if (dppUnwrapGasConfigReq(wpabuf_head_u8(gasReq), wpabuf_len(gasReq),
                            &dialogTok, &reqAttrs, &reqAttrsLen) != 0)
    goto dpp_out;

  confRespAttrs = dpp_conf_req_rx(cfgAuth, reqAttrs, reqAttrsLen);
  if (!confRespAttrs) goto dpp_out;

  uint8_t gasRespFrame[2048];
  size_t gasRespLen = 0;
  if (dppWrapGasConfigResp(dialogTok, 0, wpabuf_head_u8(confRespAttrs),
                           wpabuf_len(confRespAttrs), gasRespFrame, sizeof(gasRespFrame),
                           &gasRespLen) != 0)
    goto dpp_out;
  uint8_t respTok = 0;
  uint16_t respStatus = 0xffffu;
  const uint8_t *respAttrs = NULL;
  size_t respAttrsLen = 0;
  if (dppUnwrapGasConfigResp(gasRespFrame, gasRespLen, &respTok, &respStatus,
                             &respAttrs, &respAttrsLen) != 0 ||
      respTok != dialogTok || respStatus != 0)
    goto dpp_out;

  struct wpabuf respBuf;
  wpabuf_set(&respBuf, respAttrs, respAttrsLen);
  if (dpp_conf_resp_rx(enrAuth, &respBuf) != 0 || enrAuth->num_conf_obj < 1) goto dpp_out;
  if (enrAuth->conf_obj[0].ssid_len != strlen(dppSsid) ||
      memcmp(enrAuth->conf_obj[0].ssid, dppSsid, strlen(dppSsid)) != 0 ||
      strcmp(enrAuth->conf_obj[0].passphrase, dppPass) != 0)
    goto dpp_out;

  // Verify explicit key wiping zeroes shared secrets, k1/k2/ke/bk, and provisioned credentials.
  dppWipeAuthSecrets(cfgAuth);
  dppWipeAuthSecrets(enrAuth);
  if (!wpsDppBufAllZero(cfgAuth->k1, sizeof(cfgAuth->k1)) ||
      !wpsDppBufAllZero(cfgAuth->k2, sizeof(cfgAuth->k2)) ||
      !wpsDppBufAllZero(cfgAuth->ke, sizeof(cfgAuth->ke)) ||
      !wpsDppBufAllZero(cfgAuth->bk, sizeof(cfgAuth->bk)) ||
      !wpsDppBufAllZero(cfgAuth->Mx, sizeof(cfgAuth->Mx)) ||
      !wpsDppBufAllZero(enrAuth->k1, sizeof(enrAuth->k1)) ||
      !wpsDppBufAllZero(enrAuth->k2, sizeof(enrAuth->k2)) ||
      !wpsDppBufAllZero(enrAuth->ke, sizeof(enrAuth->ke)) ||
      !wpsDppBufAllZero(enrAuth->bk, sizeof(enrAuth->bk)) ||
      !wpsDppBufAllZero(enrAuth->conf_obj[0].ssid, sizeof(enrAuth->conf_obj[0].ssid)) ||
      !wpsDppBufAllZero(enrAuth->conf_obj[0].passphrase, sizeof(enrAuth->conf_obj[0].passphrase)) ||
      !wpsDppBufAllZero(enrAuth->conf_obj[0].psk, sizeof(enrAuth->conf_obj[0].psk)))
    goto dpp_out;

  forced_memzero(confParams, sizeof(confParams));
  forced_memzero(passHex, sizeof(passHex));
  dppRc = 0;

dpp_out:
  wpabuf_clear_free(confRespAttrs);
  wpabuf_clear_free(gasReq);
  wpabuf_clear_free(authConf);
  dppAuthFreeClean(cfgAuth);
  dppAuthFreeClean(enrAuth);
  dppBootstrapDeinit(&cfgBoot);
  dppBootstrapDeinit(&enrBoot);
  if (dppRc != 0) return 1;

  puts("PASS: WPS PIN/IE/M1-M8 (PBC+PIN+bad-PIN) and DPP URI/Action/GAS provisioning with key wiping");
  return 0;
}

#endif // !T2U_WPS_DPP_RADIO && !T2U_WPS_DPP_H

#if defined(T2U_WPS_DPP_RADIO) && !defined(T2U_WPS_DPP_RADIO_H)
#define T2U_WPS_DPP_RADIO_H

static unsigned wpsDppStepTimeoutMs = 2000;
static unsigned wpsDppTotalTimeoutMs = 30000;
static unsigned wpsDppScanDwellMs = 350;
static unsigned wpsDppTargetDwellMs = 1500;
static unsigned dppDwellMs = 1200;
static unsigned wpsDppMaxRetries = 3;

static int wpsDppExtractCred(const uint8_t *ssid, size_t ssidLen,
                             const uint8_t *key, size_t keyLen,
                             const uint8_t *rawPsk, bool hasRawPsk,
                             struct WpsDppOnboardResult *out) {
  if (!out || !ssid || ssidLen == 0 || ssidLen > SSID_MAX_LEN) return -1;
  if (memchr(ssid, 0, ssidLen)) return -1;
  forced_memzero(out, sizeof(*out));
  memcpy(out->ssid, ssid, ssidLen);
  out->ssid[ssidLen] = '\0';
  out->ssidLen = ssidLen;
  if (hasRawPsk && rawPsk) {
    memcpy(out->pmk, rawPsk, 32);
    out->hasPassphrase = false;
    return 0;
  }
  if (!key) { forced_memzero(out, sizeof(*out)); return -1; }
  if (keyLen == 64) {
    char hex[65];
    memcpy(hex, key, 64);
    hex[64] = '\0';
    int rc = wifiPmk(out->ssid, hex, out->pmk);
    forced_memzero(hex, sizeof(hex));
    if (rc != 0) { forced_memzero(out, sizeof(*out)); return -1; }
    out->hasPassphrase = false;
    return 0;
  }
  if (keyLen >= 8 && keyLen <= 63) {
    for (size_t i = 0; i < keyLen; i++) {
      if (key[i] < 0x20 || key[i] > 0x7e) {
        forced_memzero(out, sizeof(*out));
        return -1;
      }
    }
    memcpy(out->passphrase, key, keyLen);
    out->passphrase[keyLen] = '\0';
    if (wifiPmk(out->ssid, out->passphrase, out->pmk) != 0) {
      forced_memzero(out, sizeof(*out));
      return -1;
    }
    out->hasPassphrase = true;
    return 0;
  }
  forced_memzero(out, sizeof(*out));
  return -1;
}

static int wpsDppProgramTxPower(libusb_device_handle *usb, const uint8_t efuse[512],
                                unsigned channel) {
  if (managedChannel(channel))
    return programChannelTxPower(usb, efuse, channel, 20, 0);
  if (!stationTxChannel(channel)) return LIBUSB_ERROR_NOT_SUPPORTED;
  int ofdm = staTxPower(efuse, channel, POWER_OFDM);
  if (ofdm < 0) return LIBUSB_ERROR_NOT_SUPPORTED;
  struct Beacon profile = {.channel = (uint8_t)channel};
  uint32_t readback = 0;
  TRY(writeReg(usb, 0xc20, 4, 0));
  for (unsigned rate = 4; rate < 12; rate++) {
    uint32_t idx = (uint32_t)ratePower(&profile, rate, ofdm);
    TRY(writeReg(usb, 0xc20 + rate, 1, idx));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  return 0;
}

static int wpsDppSetupStaMac(libusb_device_handle *usb, const uint8_t own[6],
                             const uint8_t bssid[6], bool acceptAction, bool acceptData) {
  uint32_t readback = 0;
  uint16_t mgmtFilter = acceptAction ? 0x3d02 : 0x1d02;
  TRY(writeReg(usb, 0x610, 4, WPA_GET_LE32(own)));
  TRY(writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4)));
  TRY(writeReg(usb, 0x618, 4, WPA_GET_LE32(bssid)));
  TRY(writeReg(usb, 0x61c, 2, WPA_GET_LE16(bssid + 4)));
  TRY(writeReg(usb, 0x608, 4, acceptAction ? 0x9000200a : 0x9000208a));
  TRY(writeReg(usb, 0x6a0, 2, mgmtFilter));
  TRY(readReg(usb, 0x6a0, 2, &readback));
  if (readback != mgmtFilter) return LIBUSB_ERROR_IO;
  TRY(writeReg(usb, 0x6a2, 2, 0));
  TRY(writeReg(usb, 0x6a4, 2, acceptData ? 0xffff : 0));
  return 0;
}

static int wpsDppSendMgmtMpdu(libusb_device_handle *usb, const uint8_t *mpdu,
                              size_t mpduLen, unsigned channel) {
  if (!mpdu || mpduLen < 24 || mpduLen > 2000u || !stationTxChannel(channel))
    return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t buf[2048];
  memcpy(buf + 40, mpdu, mpduLen);
  txDescriptor(buf, mpduLen, channel, 18); // QSEL=18 for management frames.
  if (is_multicast_ether_addr(mpdu + 4)) {
    WPA_PUT_LE32(buf, WPA_GET_LE32(buf) | (1u << 24));
    txChecksum(buf);
  }
  return transmitFrame(usb, 0x09, buf, 40 + mpduLen);
}

static int wpsDppSendActionFrame(libusb_device_handle *usb, const uint8_t da[6],
                                 const uint8_t sa[6], const uint8_t bssid[6],
                                 unsigned channel, const uint8_t *body, size_t bodyLen) {
  if (!da || !sa || !bssid || !body || bodyLen == 0 || bodyLen > 1950u)
    return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t mpdu[2000];
  memset(mpdu, 0, 24);
  mpdu[0] = 0xd0; // Action frame.
  memcpy(mpdu + 4, da, ETH_ALEN);
  memcpy(mpdu + 10, sa, ETH_ALEN);
  memcpy(mpdu + 16, bssid, ETH_ALEN);
  memcpy(mpdu + 24, body, bodyLen);
  return wpsDppSendMgmtMpdu(usb, mpdu, 24 + bodyLen, channel);
}

static int wpsDppSendDeauth(libusb_device_handle *usb, const uint8_t apBssid[6],
                            const uint8_t own[6], unsigned channel) {
  uint8_t mpdu[26] = {0};
  mpdu[0] = 0xc0;
  memcpy(mpdu + 4, apBssid, ETH_ALEN);
  memcpy(mpdu + 10, own, ETH_ALEN);
  memcpy(mpdu + 16, apBssid, ETH_ALEN);
  WPA_PUT_LE16(mpdu + 24, 3);
  return wpsDppSendMgmtMpdu(usb, mpdu, sizeof(mpdu), channel);
}

static int wpsDppSendEapol(libusb_device_handle *usb, const uint8_t apBssid[6],
                           const uint8_t own[6], unsigned channel,
                           const uint8_t *eapol, size_t eapolLen) {
  if (!apBssid || !own || !eapol || eapolLen < 4 || eapolLen > 2048u ||
      !stationTxChannel(channel))
    return LIBUSB_ERROR_INVALID_PARAM;
  static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
  uint8_t buf[2128];
  memset(buf, 0, 64);
  uint8_t *frame = buf + 40;
  frame[0] = 0x08;
  frame[1] = 0x01; // ToDS=1.
  memcpy(frame + 4, apBssid, ETH_ALEN);
  memcpy(frame + 10, own, ETH_ALEN);
  memcpy(frame + 16, apBssid, ETH_ALEN);
  memcpy(frame + 24, snap, sizeof(snap));
  memcpy(frame + 32, eapol, eapolLen);
  txDescriptor(buf, 32 + eapolLen, channel, 0);
  int rc = transmitFrame(usb, 0x08, buf, 72 + eapolLen);
  forced_memzero(buf, sizeof(buf));
  return rc;
}

static size_t wpsBuildAssocReqMpdu(uint8_t mpdu[512], const struct Beacon *ap,
                                   const uint8_t own[6],
                                   const uint8_t *wscIe, size_t wscIeLen) {
  if (!mpdu || !ap || !own || !wscIe || wscIeLen == 0 || ap->ssidLength > 32 ||
      ap->rateCount == 0 || ap->rateCount > sizeof(ap->rates))
    return 0;
  memset(mpdu, 0, 512);
  mpdu[0] = 0x00; // Association Request.
  memcpy(mpdu + 4, ap->bssid, ETH_ALEN);
  memcpy(mpdu + 10, own, ETH_ALEN);
  memcpy(mpdu + 16, ap->bssid, ETH_ALEN);
  WPA_PUT_LE16(mpdu + 24, ap->capability & 0x431);
  WPA_PUT_LE16(mpdu + 26, 10);
  size_t len = 28;
  mpdu[len++] = 0;
  mpdu[len++] = ap->ssidLength;
  memcpy(mpdu + len, ap->ssid, ap->ssidLength);
  len += ap->ssidLength;
  unsigned first = ap->rateCount > 8 ? 8 : ap->rateCount;
  mpdu[len++] = 1;
  mpdu[len++] = (uint8_t)first;
  memcpy(mpdu + len, ap->rates, first);
  len += first;
  if (ap->rateCount > first) {
    mpdu[len++] = 50;
    mpdu[len++] = (uint8_t)(ap->rateCount - first);
    memcpy(mpdu + len, ap->rates + first, ap->rateCount - first);
    len += ap->rateCount - first;
  }
  // WPS Association Request carries WSC Request IE with NO RSN IE.
  if (len + wscIeLen > 472) return 0;
  memcpy(mpdu + len, wscIe, wscIeLen);
  len += wscIeLen;
  return len;
}

static bool wpsIsDeauthOrDisassoc(const uint8_t *frame, size_t len,
                                  const uint8_t own[6], const uint8_t apBssid[6]) {
  return len >= 26 && (frame[0] == 0xc0 || frame[0] == 0xa0) &&
         !memcmp(frame + 4, own, ETH_ALEN) &&
         !memcmp(frame + 10, apBssid, ETH_ALEN) &&
         !memcmp(frame + 16, apBssid, ETH_ALEN);
}

static int wpsExchangeMgmt(libusb_device_handle *usb, const struct Beacon *ap,
                           const uint8_t own[6], const uint8_t *mpdu,
                           size_t mpduLen, bool association) {
  uint8_t rxBuf[32768];
  for (unsigned attempt = 0; attempt < wpsDppMaxRetries && !interrupted; attempt++) {
    TRY(wpsDppSendMgmtMpdu(usb, mpdu, mpduLen, ap->channel));
    uint64_t start = monotonicMs();
    if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
    for (;;) {
      uint64_t now = monotonicMs();
      if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
      if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
      if (now - start >= wpsDppStepTimeoutMs) break;
      unsigned waitMs = wpsDppStepTimeoutMs - (unsigned)(now - start);
      if (waitMs > 250) waitMs = 250;
      int recvd = 0;
      int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &recvd, waitMs);
      if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) return r;
      if (recvd < 0 || recvd > (int)sizeof(rxBuf)) return LIBUSB_ERROR_IO;
      for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + off, (size_t)recvd - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h) continue;
        if (wpsIsDeauthOrDisassoc(rx.frame, rx.length, own, ap->bssid))
          return LIBUSB_ERROR_ACCESS;
        uint16_t val = 0;
        int resp = managementResponse(rx.frame, rx.length, own, ap->bssid, association, &val);
        if (resp < 0) {
          fprintf(stderr, "WPS %s rejected/malformed: status_or_aid=%u\n",
                  association ? "association" : "authentication", val);
          return LIBUSB_ERROR_ACCESS;
        }
        if (resp == 1) return 0;
      }
    }
  }
  return interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;
}

static int wpsOnboardRadio(libusb_device_handle *usb, const uint8_t efuse[512],
                           const char *targetSsid, unsigned targetChannel,
                           const struct WpsDppConfig *cfg,
                           struct WpsDppOnboardResult *out) {
  if (!efuse || !targetSsid || !targetSsid[0] || strlen(targetSsid) > SSID_MAX_LEN ||
      !cfg || !out)
    return LIBUSB_ERROR_INVALID_PARAM;
  if (!cfg->wpsPbc && !(cfg->wpsPinSet && wpsPinValid(cfg->wpsPin)))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (targetChannel && !stationTxChannel(targetChannel))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  forced_memzero(out, sizeof(*out));

  uint8_t rxBuf[32768];
  struct Beacon ap;
  memset(&ap, 0, sizeof(ap));
  bool found = false, foundActive = false, sawLocked = false;
  int result = 0;
  bool associated = false;
  struct WpsPeer enr;
  memset(&enr, 0, sizeof(enr));
  uint8_t txFrame[2048], lastTx[2048];
  memset(txFrame, 0, sizeof(txFrame));
  memset(lastTx, 0, sizeof(lastTx));
  size_t lastTxLen = 0;
  const uint8_t *own = activeOwnMac(efuse);

  // 1. Scan for target SSID AP with a valid WPS IE (non-DFS unless --dfs-client).
  TRY(writeReg(usb, 0x522, 1, 0xff));
  unsigned scanAttempts = targetChannel ? 3 : 2;
  unsigned dwellMs = targetChannel ? wpsDppTargetDwellMs : wpsDppScanDwellMs;
  for (unsigned attempt = 0; attempt < scanAttempts && !foundActive && !interrupted; attempt++) {
    for (unsigned c = 0; c < COUNT(channels) && !foundActive && !interrupted; c++) {
      unsigned ch = channels[c];
      if (targetChannel ? ch != targetChannel : !stationTxChannel(ch)) continue;
      TRY(setChannel(usb, ch, efuse));
      uint64_t start = monotonicMs();
      if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
      for (;;) {
        uint64_t now = monotonicMs();
        if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
        if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
        if (now - start >= dwellMs) break;
        unsigned waitMs = dwellMs - (unsigned)(now - start);
        if (waitMs > 100) waitMs = 100;
        int recvd = 0;
        int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &recvd, waitMs);
        if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) return r;
        if (recvd < 0 || recvd > (int)sizeof(rxBuf)) return LIBUSB_ERROR_IO;
        for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
          struct RxRecord rx;
          if (decodeRx(rxBuf + off, (size_t)recvd - off, &rx)) break;
          off += rx.consumed;
          if (rx.bad || rx.c2h || rx.length < 40) continue;
          struct Beacon cand;
          if (decodeBeacon(rx.frame, rx.length, &cand)) continue;
          if (!cand.channel) cand.channel = (uint8_t)ch;
          if (!stationTxChannel(cand.channel)) continue;
          if (!matchesTarget(&cand, targetSsid, targetChannel,
                             bssidSelected ? selectedBssid : NULL)) continue;
          struct WpsBeaconInfo wi;
          if (wpsParseBeaconIe(rx.frame + 36, rx.length - 40, &wi) != 0 || !wi.present)
            continue;
          if (wi.apSetupLocked) { sawLocked = true; continue; }
          cand.hasSignal = rx.hasSignal;
          cand.signalDbm = rx.signalDbm;
          bool modeActive = cfg->wpsPbc ? wi.pbcActive : wi.pinActive;
          if (!found || (modeActive && !foundActive) ||
              (modeActive == foundActive && cand.hasSignal &&
               (!ap.hasSignal || cand.signalDbm > ap.signalDbm))) {
            ap = cand;
            found = true;
            foundActive = modeActive;
          }
          if (foundActive) break;
        }
        if (foundActive) break;
      }
    }
  }
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  if (!found) {
    fputs(sawLocked ? "WPS: target AP has setup locked\n"
                    : "WPS: no matching AP advertising a WPS IE was found\n", stderr);
    return sawLocked ? LIBUSB_ERROR_ACCESS : LIBUSB_ERROR_NOT_FOUND;
  }
  if (!stationTxChannel(ap.channel)) return LIBUSB_ERROR_NOT_SUPPORTED;

  // 2. Tune, calibrate, program TX power, configure MAC for Auth/Assoc + EAPOL.
  TRY(setChannel(usb, ap.channel, efuse));
  if (managedChannel(ap.channel)) TRY(calibrateRadio(usb, ap.channel, 20));
  else TRY(calibrateRadioDfs(usb, ap.channel, 20));
  TRY(wpsDppProgramTxPower(usb, efuse, ap.channel));
  forceDfsTxNotice(ap.channel);
  TRY(wpsDppSetupStaMac(usb, own, ap.bssid, false, true));
  TRY(writeReg(usb, 0x522, 1, 0x6b)); // Management + BE (EAPOL) queues.

  // 3. Open System Auth + Assoc Request with WSC Request IE (no RSN IE, QSEL=18).
  uint8_t authMpdu[30] = {0};
  authMpdu[0] = 0xb0;
  memcpy(authMpdu + 4, ap.bssid, ETH_ALEN);
  memcpy(authMpdu + 10, own, ETH_ALEN);
  memcpy(authMpdu + 16, ap.bssid, ETH_ALEN);
  WPA_PUT_LE16(authMpdu + 26, 1);
  result = wpsExchangeMgmt(usb, &ap, own, authMpdu, sizeof(authMpdu), false);
  if (result < 0) goto cleanup;

  uint8_t wscIe[128], assocMpdu[512];
  size_t wscIeLen = 0, assocLen = 0;
  if (wpsBuildAssocWscReqIe(wscIe, sizeof(wscIe), &wscIeLen) != 0 ||
      (assocLen = wpsBuildAssocReqMpdu(assocMpdu, &ap, own, wscIe, wscIeLen)) == 0) {
    result = LIBUSB_ERROR_INVALID_PARAM;
    goto cleanup;
  }
  result = wpsExchangeMgmt(usb, &ap, own, assocMpdu, assocLen, true);
  if (result < 0) goto cleanup;
  associated = true;

  // 4. EAPOL-Start, EAP-Identity, and EAP-WSC M1..M8 exchange with bounded retries.
  if (wpsEnrolleeInit(&enr, own, cfg->wpsPbc, cfg->wpsPbc ? NULL : cfg->wpsPin) != 0) {
    result = LIBUSB_ERROR_NO_MEM;
    goto cleanup;
  }
  static const uint8_t eapolStart[4] = {WSC_EAPOL_VERSION, 1, 0, 0};
  result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, eapolStart, sizeof(eapolStart));
  if (result < 0) goto cleanup;
  memcpy(lastTx, eapolStart, sizeof(eapolStart));
  lastTxLen = sizeof(eapolStart);

  uint64_t overallStart = monotonicMs(), stepStart = overallStart;
  if (overallStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto cleanup; }
  unsigned retries = 0;
  while (!interrupted && result == 0) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < overallStart || now < stepStart) {
      result = LIBUSB_ERROR_IO;
      break;
    }
    if (now - overallStart >= wpsDppTotalTimeoutMs) {
      result = LIBUSB_ERROR_TIMEOUT;
      break;
    }
    if (now - stepStart >= wpsDppStepTimeoutMs) {
      if (retries < wpsDppMaxRetries && lastTxLen > 0) {
        result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, lastTx, lastTxLen);
        retries++;
        stepStart = now;
        continue;
      }
      result = LIBUSB_ERROR_TIMEOUT;
      break;
    }
    unsigned remStep = wpsDppStepTimeoutMs - (unsigned)(now - stepStart);
    unsigned remAll = wpsDppTotalTimeoutMs - (unsigned)(now - overallStart);
    unsigned waitMs = remStep < remAll ? remStep : remAll;
    if (waitMs > 250) waitMs = 250;
    int recvd = 0;
    int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &recvd, waitMs);
    if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) { result = r; break; }
    if (recvd < 0 || recvd > (int)sizeof(rxBuf)) { result = LIBUSB_ERROR_IO; break; }

    for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
      struct RxRecord rx;
      if (decodeRx(rxBuf + off, (size_t)recvd - off, &rx)) break;
      off += rx.consumed;
      if (rx.bad || rx.c2h) continue;
      if (wpsIsDeauthOrDisassoc(rx.frame, rx.length, own, ap.bssid)) {
        result = enr.hasCred ? 0 : LIBUSB_ERROR_ACCESS;
        goto finish_exchange;
      }
      const uint8_t *eapol = NULL;
      size_t eapolLen = eapolPayload(rx.frame, rx.length, own, ap.bssid, &eapol);
      if (!eapolLen || !eapol) continue;
      if (eapolLen >= 8 && eapol[1] == WSC_EAPOL_TYPE_EAP &&
          (eapol[4] == 3 || eapol[4] == 4)) {
        // EAP-Success (3) or EAP-Failure (4).
        result = enr.hasCred ? 0 : LIBUSB_ERROR_ACCESS;
        goto finish_exchange;
      }
      struct EapWscFrame wf;
      if (wpsUnwrapEapolWsc(eapol, eapolLen, &wf) != 0) continue;
      if (wf.eapCode != WSC_EAP_CODE_REQUEST) continue;
      if (wf.isIdentity) {
        size_t idLen = 0;
        if (wpsWrapEapolWscIdentity(WSC_EAP_CODE_RESPONSE, wf.eapId, WSC_ID_ENROLLEE,
                                    WSC_ID_ENROLLEE_LEN, txFrame, sizeof(txFrame), &idLen) != 0) {
          result = LIBUSB_ERROR_IO;
          break;
        }
        result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, txFrame, idLen);
        if (result < 0) break;
        memcpy(lastTx, txFrame, idLen);
        lastTxLen = idLen;
        stepStart = monotonicMs();
        if (stepStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
        retries = 0;
        continue;
      }
      if (enr.hasLastReqId && wf.eapId == enr.lastReqId) {
        if (retries < wpsDppMaxRetries && lastTxLen > 0) {
          result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, lastTx, lastTxLen);
          retries++;
          stepStart = monotonicMs();
          if (stepStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
        }
        continue;
      }
      if (wpsProcessFrame(&enr, eapol, eapolLen) != 0) {
        result = LIBUSB_ERROR_ACCESS;
        break;
      }
      while (enr.needFragAck) {
        size_t ackLen = 0;
        if (wpsNextFrame(&enr, txFrame, sizeof(txFrame), &ackLen) != 1) {
          result = LIBUSB_ERROR_IO;
          break;
        }
        result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, txFrame, ackLen);
        if (result < 0) break;
        memcpy(lastTx, txFrame, ackLen);
        lastTxLen = ackLen;
        stepStart = monotonicMs();
        if (stepStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
        retries = 0;
      }
      if (result < 0) break;
      if (enr.reasmLen > 0) {
        stepStart = monotonicMs();
        if (stepStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
        retries = 0;
        continue;
      }
      if (wf.opCode == WSC_NACK) {
        result = LIBUSB_ERROR_ACCESS;
        break;
      }
      if (!enr.done) {
        size_t outLen = 0;
        int got = wpsNextFrame(&enr, txFrame, sizeof(txFrame), &outLen);
        if (got != 1) { result = LIBUSB_ERROR_ACCESS; break; }
        result = wpsDppSendEapol(usb, ap.bssid, own, ap.channel, txFrame, outLen);
        if (result < 0) break;
        memcpy(lastTx, txFrame, outLen);
        lastTxLen = outLen;
        stepStart = monotonicMs();
        if (stepStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
        retries = 0;
        if (enr.failed) { result = LIBUSB_ERROR_ACCESS; break; }
      }
      if (enr.done) {
        result = enr.hasCred ? 0 : LIBUSB_ERROR_ACCESS;
        goto finish_exchange;
      }
    }
  }
finish_exchange:
  if (result == 0 && interrupted) result = LIBUSB_ERROR_INTERRUPTED;
  if (result == 0) {
    bool credWpa2Aes = (enr.cred.auth_type == WPS_AUTH_WPA2PSK &&
                        enr.cred.encr_type == WPS_ENCR_AES);
    bool credOpen = (secCfg.openMode &&
                     enr.cred.auth_type == WPS_AUTH_OPEN &&
                     enr.cred.encr_type == WPS_ENCR_NONE);
    if (!enr.hasCred || (!credWpa2Aes && !credOpen)) {
      result = LIBUSB_ERROR_ACCESS;
    } else if (credOpen) {
      if (enr.ssidLen == 0 || enr.ssidLen > SSID_MAX_LEN ||
          memchr(enr.ssid, 0, enr.ssidLen)) {
        result = LIBUSB_ERROR_ACCESS;
      } else {
        forced_memzero(out, sizeof(*out));
        memcpy(out->ssid, enr.ssid, enr.ssidLen);
        out->ssid[enr.ssidLen] = '\0';
        out->ssidLen = enr.ssidLen;
        out->isDpp = false;
        out->channel = ap.channel;
        memcpy(out->bssid, ap.bssid, ETH_ALEN);
        out->hasBssid = true;
      }
    } else if (wpsDppExtractCred(enr.ssid, enr.ssidLen, enr.key, enr.keyLen,
                                 NULL, false, out) != 0) {
      result = LIBUSB_ERROR_ACCESS;
    } else {
      out->isDpp = false;
      out->channel = ap.channel;
      memcpy(out->bssid, ap.bssid, ETH_ALEN);
      out->hasBssid = true;
    }
  }
cleanup:
  if (associated) {
    int deauthRc = wpsDppSendDeauth(usb, ap.bssid, own, ap.channel);
    result = afterCleanup(result, deauthRc);
  }
  result = afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
  forced_memzero(lastTx, sizeof(lastTx));
  forced_memzero(txFrame, sizeof(txFrame));
  wpsPeerDeinit(&enr);
  if (result < 0) forced_memzero(out, sizeof(*out));
  return result;
}

static int dppOnboardRadio(libusb_device_handle *usb, const uint8_t efuse[512],
                           const char *dppUri, unsigned fallbackChannel,
                           struct WpsDppOnboardResult *out) {
  if (!efuse || !dppUri || !dppUri[0] || !out) return LIBUSB_ERROR_INVALID_PARAM;
  if (fallbackChannel && !apChannel(fallbackChannel)) return LIBUSB_ERROR_NOT_SUPPORTED;
  forced_memzero(out, sizeof(*out));

  char chanSpec[32];
  if (dppChanSpecForChannel(fallbackChannel, chanSpec, sizeof(chanSpec)) != 0)
    return LIBUSB_ERROR_NOT_SUPPORTED;

  const uint8_t *own = activeOwnMac(efuse);
  struct DppBootstrapPeer enrBoot;
  memset(&enrBoot, 0, sizeof(enrBoot));
  struct dpp_bootstrap_info *peerBi = NULL;
  struct dpp_authentication *enrAuth = NULL, *initAuth = NULL;
  struct wpabuf *authConf = NULL, *gasReq = NULL;
  int result = 0;

  if (dppGenerateBootstrap(&enrBoot, own, chanSpec) != 0)
    return LIBUSB_ERROR_IO;
  if (dppParseQrUri(enrBoot.global, dppUri, &peerBi) != 0 || !peerBi) {
    result = LIBUSB_ERROR_INVALID_PARAM;
    goto cleanup;
  }

  // Enforce non-DFS channels strictly via apChannel().
  unsigned chanList[16];
  size_t chanCount = 0;
  if (peerBi->num_freq > 0) {
    for (unsigned i = 0; i < peerBi->num_freq && chanCount < COUNT(chanList); i++) {
      unsigned ch = dppFreqToChannel(peerBi->freq[i]);
      if (!apChannel(ch)) continue;
      bool dup = false;
      for (size_t j = 0; j < chanCount; j++)
        if (chanList[j] == ch) { dup = true; break; }
      if (!dup) chanList[chanCount++] = ch;
    }
    if (chanCount == 0) {
      fputs("DPP: URI channel list contains no legal non-DFS channels\n", stderr);
      result = LIBUSB_ERROR_NOT_SUPPORTED;
      goto cleanup;
    }
  } else if (fallbackChannel) {
    chanList[chanCount++] = fallbackChannel;
  } else {
    chanList[0] = 1; chanList[1] = 6; chanList[2] = 11;
    chanCount = 3;
  }

  static const uint8_t bcast[ETH_ALEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  bool hasPeerMac = wpsValidUnicastMac(peerBi->mac_addr);
  const uint8_t *targetMac = hasPeerMac ? peerBi->mac_addr : bcast;
  uint8_t paFrame[128], rxBuf[32768];
  size_t paLen = 0;
  if (dppWrapPresenceAnnouncement(enrBoot.bi, paFrame, sizeof(paFrame), &paLen) != 0) {
    result = LIBUSB_ERROR_IO;
    goto cleanup;
  }

  uint64_t overallStart = monotonicMs();
  if (overallStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto cleanup; }
  bool gotCred = false;

  for (unsigned round = 0; round < wpsDppMaxRetries && !gotCred && !interrupted && result == 0; round++) {
    for (size_t ci = 0; ci < chanCount && !gotCred && !interrupted && result == 0; ci++) {
      unsigned ch = chanList[ci];
      unsigned freq = dppChannelToFreq(ch);
      if (!apChannel(ch) || !freq) { result = LIBUSB_ERROR_NOT_SUPPORTED; goto cleanup; }

      if ((result = setChannel(usb, ch, efuse)) < 0) goto cleanup;
      if ((result = calibrateRadio(usb, ch, 20)) < 0) goto cleanup;
      if ((result = programChannelTxPower(usb, efuse, ch, 20, 0)) < 0) goto cleanup;
      if ((result = wpsDppSetupStaMac(usb, own, targetMac, true, false)) < 0) goto cleanup;
      if ((result = writeReg(usb, 0x522, 1, 0x6f)) < 0) goto cleanup; // Mgmt queue only.

      // Transmit DPP Presence Announcement (QSEL=18, Cat 4, Act 9, OUI 50:6f:9a:1a).
      result = wpsDppSendActionFrame(usb, targetMac, own, targetMac, ch, paFrame, paLen);
      if (result < 0) goto cleanup;

      bool sentAuthReq = false, gasSent = false;
      uint8_t gasTok = 0;
      uint8_t activePeer[ETH_ALEN] = {0};
      uint64_t dwellStart = monotonicMs();
      if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto cleanup; }

      while (!gotCred && !interrupted && result == 0) {
        uint64_t now = monotonicMs();
        if (now == UINT64_MAX || now < overallStart || now < dwellStart) {
          result = LIBUSB_ERROR_IO;
          break;
        }
        if (now - overallStart >= wpsDppTotalTimeoutMs) {
          result = LIBUSB_ERROR_TIMEOUT;
          break;
        }
        if (now - dwellStart >= dppDwellMs) break;

        // If no Configurator Auth Request arrived after half the dwell, initiate
        // DPP Auth Request directly using the parsed --dpp-uri bootstrap key.
        if (!enrAuth && !initAuth && !sentAuthReq && now - dwellStart >= dppDwellMs / 2) {
          initAuth = dpp_auth_init(enrBoot.global, NULL, peerBi, NULL,
                                   DPP_CAPAB_ENROLLEE, freq, NULL, 0);
          if (initAuth && initAuth->req_msg) {
            result = wpsDppSendActionFrame(usb, targetMac, own, targetMac, ch,
                                           wpabuf_head_u8(initAuth->req_msg),
                                           wpabuf_len(initAuth->req_msg));
            if (result < 0) break;
            sentAuthReq = true;
            dwellStart = now;
            continue;
          }
          dppAuthFreeClean(initAuth);
          initAuth = NULL;
          sentAuthReq = true;
        }

        unsigned remDwell = dppDwellMs - (unsigned)(now - dwellStart);
        unsigned remAll = wpsDppTotalTimeoutMs - (unsigned)(now - overallStart);
        unsigned waitMs = remDwell < remAll ? remDwell : remAll;
        if (waitMs > 100) waitMs = 100;
        int recvd = 0;
        int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &recvd, waitMs);
        if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) { result = r; break; }
        if (recvd < 0 || recvd > (int)sizeof(rxBuf)) { result = LIBUSB_ERROR_IO; break; }

        for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
          struct RxRecord rx;
          if (decodeRx(rxBuf + off, (size_t)recvd - off, &rx)) break;
          off += rx.consumed;
          if (rx.bad || rx.c2h || rx.length < 28) continue;
          if (rx.frame[0] != 0xd0 || (rx.frame[1] & 0xc7) != 0 || (rx.frame[22] & 15) != 0 ||
              memcmp(rx.frame + 4, own, ETH_ALEN) != 0) continue;
          const uint8_t *sa = rx.frame + 10;
          if (hasPeerMac && memcmp(sa, peerBi->mac_addr, ETH_ALEN) != 0) continue;
          const uint8_t *body = rx.frame + 24;
          size_t bodyLen = rx.length - 28; // Strip 4-byte FCS.

          struct DppActionFrame af;
          if (dppUnwrapActionFrame(body, bodyLen, &af) == 0) {
            if (af.frameType == DPP_FRAME_AUTH_REQ && !enrAuth) {
              struct dpp_authentication *cand =
                dpp_auth_req_rx(enrBoot.global, NULL, DPP_CAPAB_ENROLLEE, 0,
                                NULL, enrBoot.bi, freq, af.hdr6, af.attrs, af.attrsLen);
              if (cand && cand->resp_msg) {
                if (initAuth) { dppAuthFreeClean(initAuth); initAuth = NULL; }
                enrAuth = cand;
                memcpy(activePeer, sa, ETH_ALEN);
                result = wpsDppSendActionFrame(usb, activePeer, own, activePeer, ch,
                                               wpabuf_head_u8(enrAuth->resp_msg),
                                               wpabuf_len(enrAuth->resp_msg));
                if (result < 0) break;
                dwellStart = monotonicMs();
                if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
              } else {
                dppAuthFreeClean(cand);
              }
            } else if (af.frameType == DPP_FRAME_AUTH_RESP && initAuth && !gasSent) {
              authConf = dpp_auth_resp_rx(initAuth, af.hdr6, af.attrs, af.attrsLen);
              if (!authConf) {
                // Discard malformed/unmatched Auth Resp and keep listening until timeout.
                continue;
              }
              memcpy(activePeer, sa, ETH_ALEN);
              result = wpsDppSendActionFrame(usb, activePeer, own, activePeer, ch,
                                             wpabuf_head_u8(authConf), wpabuf_len(authConf));
              wpabuf_clear_free(authConf);
              authConf = NULL;
              if (result < 0) break;
              if (initAuth->remove_on_tx_status ||
                  initAuth->auth_resp_status != DPP_STATUS_OK) {
                dppAuthFreeClean(initAuth);
                initAuth = NULL;
                result = LIBUSB_ERROR_ACCESS;
                break;
              }
              gasReq = dpp_build_conf_req_helper(initAuth, "t2u-sta", DPP_NETROLE_STA,
                                                 NULL, NULL, NULL, NULL);
              if (!gasReq || wpabuf_len(gasReq) < 3) {
                result = LIBUSB_ERROR_ACCESS;
                break;
              }
              gasTok = wpabuf_head_u8(gasReq)[2];
              result = wpsDppSendActionFrame(usb, activePeer, own, activePeer, ch,
                                             wpabuf_head_u8(gasReq), wpabuf_len(gasReq));
              wpabuf_clear_free(gasReq);
              gasReq = NULL;
              if (result < 0) break;
              gasSent = true;
              dwellStart = monotonicMs();
              if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
            } else if (af.frameType == DPP_FRAME_AUTH_CONF && enrAuth && !gasSent &&
                       memcmp(sa, activePeer, ETH_ALEN) == 0) {
              if (dpp_auth_conf_rx(enrAuth, af.hdr6, af.attrs, af.attrsLen) != 0) {
                // Discard malformed/failed Auth Conf and keep listening until timeout.
                enrAuth->waiting_auth_conf = 1; // Cleared by hostap before it validates anything.
                continue;
              }
              gasReq = dpp_build_conf_req_helper(enrAuth, "t2u-sta", DPP_NETROLE_STA,
                                                 NULL, NULL, NULL, NULL);
              if (!gasReq || wpabuf_len(gasReq) < 3) {
                result = LIBUSB_ERROR_ACCESS;
                break;
              }
              gasTok = wpabuf_head_u8(gasReq)[2];
              result = wpsDppSendActionFrame(usb, activePeer, own, activePeer, ch,
                                             wpabuf_head_u8(gasReq), wpabuf_len(gasReq));
              wpabuf_clear_free(gasReq);
              gasReq = NULL;
              if (result < 0) break;
              gasSent = true;
              dwellStart = monotonicMs();
              if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
            }
            continue;
          }

          uint8_t respTok = 0;
          uint16_t respStatus = 0xffffu;
          const uint8_t *respAttrs = NULL;
          size_t respAttrsLen = 0;
          struct dpp_authentication *active = enrAuth ? enrAuth : initAuth;
          if (active && gasSent && memcmp(sa, activePeer, ETH_ALEN) == 0 &&
              dppUnwrapGasConfigResp(body, bodyLen, &respTok, &respStatus,
                                     &respAttrs, &respAttrsLen) == 0 &&
              respTok == gasTok && respStatus == 0) {
            struct wpabuf respBuf;
            wpabuf_set(&respBuf, respAttrs, respAttrsLen);
            int confErr = dpp_conf_resp_rx(active, &respBuf);
            if (confErr && active->conf_resp_status == 255) continue; // Never authenticated: spoofed or corrupt.
            if (confErr || active->num_conf_obj < 1) {
              result = LIBUSB_ERROR_ACCESS;
              break;
            }
            const struct dpp_config_obj *obj = &active->conf_obj[0];
            if (wpsDppExtractCred(obj->ssid, obj->ssid_len,
                                  (const uint8_t *)obj->passphrase, strlen(obj->passphrase),
                                  obj->psk, obj->psk_set != 0, out) != 0) {
              result = LIBUSB_ERROR_ACCESS;
              break;
            }
            out->isDpp = true;
            out->channel = ch;
            memcpy(out->bssid, activePeer, ETH_ALEN);
            out->hasBssid = true;
            gotCred = true;
            break;
          }
        }
      }

      wpabuf_clear_free(gasReq); gasReq = NULL;
      wpabuf_clear_free(authConf); authConf = NULL;
      dppAuthFreeClean(enrAuth); enrAuth = NULL;
      dppAuthFreeClean(initAuth); initAuth = NULL;
    }
  }
  if (result == 0 && !gotCred)
    result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;

cleanup:
  result = afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
  wpabuf_clear_free(gasReq);
  wpabuf_clear_free(authConf);
  dppAuthFreeClean(enrAuth);
  dppAuthFreeClean(initAuth);
  dppBootstrapDeinit(&enrBoot);
  if (result < 0) forced_memzero(out, sizeof(*out));
  return result;
}

#endif // T2U_WPS_DPP_RADIO && !T2U_WPS_DPP_RADIO_H
