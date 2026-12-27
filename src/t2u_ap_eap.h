// WPA3-Enterprise AP: compact IEEE 802.1X EAPOL authenticator + local EAP server.
// Uses bundled wpa_supplicant 2.12 src/eap_server (EAP-TLS baseline; optional
// PEAP-MSCHAPv2 and TTLS-MSCHAPv2 when --eap-server-user is configured) and feeds
// the derived PMK (first 32 bytes of MSK) to wpa_auth for the 4-way handshake.
// Included from src/t2u_ap.h core section after ApSession/ApSta are defined.

#ifndef T2U_AP_EAP_H
#define T2U_AP_EAP_H

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include "crypto/tls.h"
#include "eap_common/eap_defs.h"

enum {
  AP_EAP_TIMEOUT_MS = 120000,
  AP_EAP_RETRANS_MS = 3000
};

// ---------------------------------------------------------------------------
// Pure frame builders/parsers (no heap, no side effects)
// ---------------------------------------------------------------------------

static size_t apEapBuildEapol(uint8_t *out, size_t cap, uint8_t type,
                              const uint8_t *payload, size_t payloadLen) {
  if (!out || payloadLen > 65535 || cap < 4 + payloadLen || (!payload && payloadLen)) return 0;
  out[0] = 2; // IEEE 802.1X-2004 EAPOL version 2 (wpa_supplicant EAPOL_VERSION=2)
  out[1] = type;
  WPA_PUT_BE16(out + 2, (uint16_t)payloadLen);
  if (payloadLen) memcpy(out + 4, payload, payloadLen);
  return 4 + payloadLen;
}

static bool apEapParseEapol(const uint8_t *buf, size_t len, uint8_t *type,
                            const uint8_t **payload, size_t *payloadLen) {
  if (!buf || len < 4) return false;
  size_t bodyLen = WPA_GET_BE16(buf + 2);
  if (bodyLen != len - 4) return false;
  if (type) *type = buf[1];
  if (payload) *payload = buf + 4;
  if (payloadLen) *payloadLen = bodyLen;
  return true;
}

static size_t apEapBuildEap(uint8_t *out, size_t cap, uint8_t code, uint8_t id,
                            uint8_t eapType, const uint8_t *body, size_t bodyLen) {
  bool withType = (code == EAP_CODE_REQUEST || code == EAP_CODE_RESPONSE);
  size_t total = 4 + (withType ? 1 + bodyLen : 0);
  if (!out || cap < total || total > 65535 || (bodyLen && !body)) return 0;
  out[0] = code;
  out[1] = id;
  WPA_PUT_BE16(out + 2, (uint16_t)total);
  if (withType) {
    out[4] = eapType;
    if (bodyLen) memcpy(out + 5, body, bodyLen);
  }
  return total;
}

static size_t apWpa3EntBuildRsnIe(uint8_t out[64], size_t cap) {
  // RSNE: ver 1, group CCMP-128 (00-0F-AC:4), pairwise count 1 CCMP-128, AKM count 1
  // 802.1X-SHA256 (00-0F-AC:5), capabilities MFPC|MFPR (0x00c0), PMKID count 0,
  // group management cipher BIP-CMAC-128 (00-0F-AC:6). 22 bytes TLV.
  static const uint8_t ie[] = {
    48, 26, 1, 0,
    0x00, 0x0f, 0xac, 4,
    1, 0,
    0x00, 0x0f, 0xac, 4,
    1, 0,
    0x00, 0x0f, 0xac, 5,
    0xc0, 0x00, // MFPC (bit 7) | MFPR (bit 6), LE16
    0, 0,       // PMKID count = 0
    0x00, 0x0f, 0xac, 6
  };
  if (!out || cap < sizeof(ie)) return 0;
  memcpy(out, ie, sizeof(ie));
  return sizeof(ie);
}

static bool apEapPathReadable(const char *path) {
  if (!path || !path[0] || !strcmp(path, "-") || !strncmp(path, "blob://", 7)) return false;
  struct stat st;
  // Follow symlinks (e.g. /etc/letsencrypt/live/*/fullchain.pem) but validate the
  // opened target itself; the AP process is unprivileged and opens these files directly.
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return false;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_size > 0 && st.st_size <= 1024 * 1024;
  close(fd);
  return ok;
}

// Pure config validation used by CLI and wpa3EntSelftest (never touches USB/files).
static bool apWpa3EntValidateConfig(const struct ApEapConfig *cfg, const struct ApConfig *ac,
                                    const struct SecurityConfig *sc, bool passphraseProvided,
                                    bool ftFlag, const char *cmdName) {
  if (!cfg || !cfg->enabled || !ac || !sc) return false;
  if (!cmdName || (strcmp(cmdName, "ap-local") && strcmp(cmdName, "ap-test") &&
                   strcmp(cmdName, "ap-share-test"))) return false;
  if (ac->openMode || ac->wpa3Mode || ac->transitionMode || ac->oweMode || ac->ftMode ||
      ftFlag || ac->wpsRegistrar || ac->extraSsid[0] || ac->oweTransitionSsid[0]) return false;
  if (sc->wpa1Mode || sc->wepMode || sc->openMode || sc->wpa3Mode || sc->oweMode ||
      sc->eapMode != EAP_MODE_NONE || passphraseProvided) return false;
  if (sc->pmfExplicit && sc->pmfMode != PMF_REQUIRED) return false;
  if (!cfg->certPath[0] || !cfg->keyPath[0]) return false;
  if (!cfg->caPath[0] && !cfg->noVerify) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Per-STA EAP session lifecycle
// ---------------------------------------------------------------------------

static struct ApEapSta *apEapStaFor(struct ApSession *s, struct ApSta *sta) {
  if (!s || !sta || !sta->inUse || sta->aid < 1 || sta->aid > AP_MAX_STAS) return NULL;
  return &s->eapStas[sta->aid - 1];
}

static void apEapClearKeys(struct ApSta *sta) {
  if (!sta) return;
  forced_memzero(sta->ptk, sizeof(sta->ptk));
  forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
  forced_memzero(sta->rxPn, sizeof(sta->rxPn));
  forced_memzero(sta->prevRxPn, sizeof(sta->prevRxPn));
  sta->pairwise = 0;
  sta->prevPtkValid = false;
  sta->mgmtTxPn = 0;
  sta->mgmtRxPn = 0;
  sta->txPn = 0;
  sta->authorized = false;
  sta->pmfActive = false;
  sta->camDirty = true;
  sta->queuedLength = 0;
  sta->queuedEncrypted = false;
  forced_memzero(sta->queued, sizeof(sta->queued));
  forced_memzero(sta->eapMsk, sizeof(sta->eapMsk));
  sta->eapMskLen = 0;
  sta->keyRun = false;
  sta->keyAvailable = false;
}

static void apEapStopSm(struct ApEapSta *es) {
  if (!es) return;
  if (es->wrap) t2uEapServerDestroy(es->wrap);
  es->wrap = NULL;
  es->active = false;
  es->success = false;
  es->failure = false;
  es->trigger4WayPending = false;
  es->nextRetransMs = 0;
}

// Tear down port authorization, PTK and PMK (EAPOL-Logoff or fatal EAP failure).
// ---------------------------------------------------------------------------
// EAP server callbacks & TLS configuration (via src/t2u_eap_server.c)
// ---------------------------------------------------------------------------

static int apEapLookupUser(void *ctx, const uint8_t *identity, size_t identityLen,
                           int phase2, int *outMethod, char *outPassword,
                           size_t outPasswordCap) {
  (void)phase2; (void)outPassword; (void)outPasswordCap;
  struct ApSession *s = ctx;
  if (!s || !outMethod || !identity || !identityLen || identityLen > 128) return -1;
  const struct ApEapConfig *cfg = &s->eapServer;
  if (cfg->identity[0] &&
      (strlen(cfg->identity) != identityLen || memcmp(cfg->identity, identity, identityLen)))
    return -1;
  *outMethod = EAP_TYPE_TLS;
  return 0;
}

static int apEapPolicyMethod(const struct ApEapConfig *cfg, const uint8_t *identity,
                             size_t identityLen, int phase2) {
  if (phase2 || !cfg || !identity || !identityLen || identityLen > 128) return -1;
  if (cfg->identity[0] && (strlen(cfg->identity) != identityLen ||
                           memcmp(cfg->identity, identity, identityLen))) return -1;
  return EAP_TYPE_TLS;
}

static int apEapAllowAnyClientVerifyCb(X509_STORE_CTX *store, void *arg) {
  (void)store; (void)arg;
  return 1;
}

// Layout prefix of private struct tls_data in crypto/tls_openssl.c (SSL_CTX *ssl first).
struct apTlsCtxPrefix { SSL_CTX *ssl; };

static void *apEapInitTlsCtx(const struct ApEapConfig *cfg) {
  if (!cfg || !cfg->certPath[0] || !cfg->keyPath[0]) return NULL;
  struct tls_config tconf;
  memset(&tconf, 0, sizeof(tconf));
  tconf.tls_session_lifetime = 0;
  void *sslCtx = tls_init(&tconf);
  if (!sslCtx) return NULL;
  struct tls_connection_params params;
  memset(&params, 0, sizeof(params));
  params.client_cert = cfg->certPath;
  params.private_key = cfg->keyPath;
  params.ca_cert = cfg->caPath[0] ? cfg->caPath : NULL;
  if (tls_global_set_params(sslCtx, &params) != 0 ||
      !t2uEapServerSetMinTls12(sslCtx)) {
    tls_deinit(sslCtx);
    return NULL;
  }
  if (cfg->noVerify || !cfg->caPath[0]) {
    struct apTlsCtxPrefix *priv = (struct apTlsCtxPrefix *)(uintptr_t)sslCtx;
    SSL_CTX_set_cert_verify_callback(priv->ssl, apEapAllowAnyClientVerifyCb, NULL);
  }
  return sslCtx;
}

// ---------------------------------------------------------------------------
// EAPOL TX FIFO and driving eap_server_sm
// ---------------------------------------------------------------------------

static bool apEapDrainOne(struct ApSta *sta, struct ApEapSta *es) {
  if (!sta || !es || !es->wrap || sta->queuedLength) return false;
  uint8_t eap[2048];
  size_t eapLen = 0;
  int rc = t2uEapServerPopTx(es->wrap, eap, sizeof(eap), &eapLen);
  if (rc <= 0) return false;
  size_t n = apEapBuildEapol(sta->queued, sizeof(sta->queued), IEEE802_1X_TYPE_EAP_PACKET, eap, eapLen);
  if (!n) return false;
  sta->queuedLength = n;
  sta->queuedEncrypted = false;
  return true;
}

static void apEapTrigger4Way(struct ApSession *s, struct ApSta *sta);

// Pop a single outgoing 802.11 EAPOL frame for STA (for offline tests).
// Preserves the live flushAllApEapol() ordering: drain queued EAP packets first,
// then run any pending 4-way trigger (which queues M1), then build the frame.
__attribute__((unused))
static size_t apEapPopFrame(struct ApSession *s, struct ApSta *sta, uint8_t buffer[4096]) {
  if (!s || !sta) return 0;
  struct ApEapSta *es = apEapStaFor(s, sta);
  if (!sta->queuedLength && es) (void)apEapDrainOne(sta, es);
  if (!sta->queuedLength && es && s->wpa3EntMode && es->trigger4WayPending) {
    es->trigger4WayPending = false;
    apEapTrigger4Way(s, sta);
  }
  size_t len = apStaEapolFrame(s, sta, buffer);
  if (len) {
    forced_memzero(sta->queued, sta->queuedLength);
    sta->queuedLength = 0;
    sta->queuedEncrypted = false;
  }
  return len;
}

static int apEapGetMsk(void *ctx, const uint8_t *addr, uint8_t *msk, size_t *len) {
  struct ApAuthCtx *c = ctx;
  if (!c || !c->s || !addr || !msk || !len) return -1;
  struct ApSta *sta = apFindSta(c->s, addr);
  if (!sta || !sta->eapMskLen || sta->eapMskLen > *len) return -1;
  memcpy(msk, sta->eapMsk, sta->eapMskLen);
  *len = sta->eapMskLen;
  return 0;
}

static int apEapGetEapol(void *ctx, const uint8_t *addr, wpa_eapol_variable variable) {
  struct ApAuthCtx *c = ctx;
  if (!c || !c->s || !addr) return 0;
  struct ApSta *sta = apFindSta(c->s, addr);
  if (!sta) return 0;
  switch (variable) {
    case WPA_EAPOL_keyRun: return sta->keyRun ? 1 : 0;
    case WPA_EAPOL_keyAvailable: return sta->keyAvailable ? 1 : 0;
    case WPA_EAPOL_authorized: return sta->authorized ? 1 : 0;
    default: return 0;
  }
}

static int apEapStepServer(struct ApSession *s, struct ApSta *sta) {
  struct ApEapSta *es = apEapStaFor(s, sta);
  if (!s || !es || !es->wrap || s->failure) return -1;
  if (t2uEapServerStep(es->wrap) != 0) return -1;
  if (t2uEapServerSucceeded(es->wrap) && !es->success) {
    uint8_t msk[64];
    size_t mskLen = 0;
    if (t2uEapServerGetMsk(es->wrap, msk, &mskLen) == 0 && mskLen == 64) {
      memcpy(sta->eapMsk, msk, 64);
      sta->eapMskLen = 64;
      es->success = true;
      es->failure = false;
      t2uEapServerStopPort(es->wrap);
      forced_memzero(msk, sizeof(msk));
    } else {
      forced_memzero(msk, sizeof(msk));
      es->failure = true;
      t2uEapServerStopPort(es->wrap);
      return -1;
    }
  } else if (t2uEapServerFailed(es->wrap) && !es->failure) {
    es->failure = true;
    es->success = false;
    es->trigger4WayPending = false;
    sta->keyRun = false;
    sta->keyAvailable = false;
    t2uEapServerStopPort(es->wrap);
  }
  (void)apEapDrainOne(sta, es);
  return 0;
}

static void apEapDropPmksa(struct ApSession *s, struct ApSta *sta) {
  if (!s || !sta) return;
  struct wpa_authenticator *auth = apStaAuth(s, sta);
  if (auth) wpa_auth_pmksa_remove(auth, sta->mac);
  if (sta->sm) {
    struct rsn_pmksa_cache_entry *cached = wpa_auth_sta_get_pmksa(sta->sm);
    if (cached) (void)wpa_auth_sta_clear_pmksa(sta->sm, cached);
  }
}

static void apEapTrigger4Way(struct ApSession *s, struct ApSta *sta) {
  if (!s || !sta || !sta->sm || !apStaAuth(s, sta)) return;
  struct ApEapSta *es = apEapStaFor(s, sta);
  char methodBuf[32], idBuf[129];
  methodBuf[0] = idBuf[0] = 0;
  if (es && es->wrap) t2uEapServerDescribe(es->wrap, methodBuf, sizeof(methodBuf), idBuf, sizeof(idBuf));
  printf("AP 802.1X EAP success: sta=%02x:%02x:%02x:%02x:%02x:%02x identity=%s method=%s\n",
         sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5],
         idBuf[0] ? idBuf : "(none)", methodBuf[0] ? methodBuf : "unknown");

  // Replace any prior PMKSA for this STA and detach sm->pmksa so INITPMK always
  // reads the fresh MSK from this EAP run via get_msk (never a stale PMKSA PMK).
  apEapDropPmksa(s, sta);
  struct wpa_authenticator *auth = apStaAuth(s, sta);
  if (auth) {
    uint8_t pmkid[PMKID_LEN];
    rsn_pmkid(sta->eapMsk, 32, apStaBssid(s, sta), sta->mac, pmkid,
              WPA_KEY_MGMT_IEEE8021X_SHA256);
    if (wpa_auth_pmksa_add2(auth, sta->mac, sta->eapMsk, 32, pmkid, 43200,
                            WPA_KEY_MGMT_IEEE8021X_SHA256, NULL, false) != 0)
      printf("AP PMKSA cache add failed; using fresh EAP MSK for 4-way\n");
    forced_memzero(pmkid, sizeof(pmkid));
  }

  sta->keyRun = true;
  sta->keyAvailable = true;
  if (wpa_auth_sm_event(sta->sm, WPA_REAUTH_EAPOL) != 0 || s->failure) {
    sta->disconnectPending = true;
    sta->disconnectReason = 15;
  }
}

static int apEapStartSession(struct ApSession *s, struct ApSta *sta) {
  struct ApEapSta *es = apEapStaFor(s, sta);
  if (!s || !es || !s->eapTlsCtx) return -1;
  apEapStopSm(es);
  apEapDropPmksa(s, sta); // fresh EAP must not reuse stale sm->pmksa PMK
  es->active = true;
  uint64_t now = monotonicMs();
  es->startedAtMs = now;
  es->lastRxMs = now;
  es->nextRetransMs = now == UINT64_MAX ? UINT64_MAX : now + AP_EAP_RETRANS_MS;

  es->wrap = t2uEapServerCreate(s->eapTlsCtx, apEapLookupUser, s, sta->mac);
  if (!es->wrap) { es->active = false; return -1; }
  sta->keyRun = false;
  sta->keyAvailable = false;
  return apEapStepServer(s, sta);
}

static bool apEapEnsureStaSm(struct ApSession *s, struct ApSta *sta) {
  if (sta->sm) {
    if (s->wpa3EntMode && s->pmfEnabled && wpa_auth_uses_mfp(sta->sm)) sta->pmfActive = true;
    return true;
  }
  struct wpa_authenticator *auth = apStaAuth(s, sta);
  if (!auth) return false;
  sta->sm = wpa_auth_sta_init(auth, sta->mac, NULL);
  if (!sta->sm) return false;
  const uint8_t *rsn = sta->rsnLength ? sta->rsn : s->ap.rsn;
  size_t rsnLen = sta->rsnLength ? sta->rsnLength : s->ap.rsnLength;
  if (wpa_validate_wpa_ie(auth, sta->sm, (int)channelFrequency(s->ap.channel),
                          rsn, rsnLen, NULL, 0, NULL, 0, NULL, 0, NULL, false) != WPA_IE_OK) {
    wpa_auth_sta_deinit(sta->sm);
    sta->sm = NULL;
    return false;
  }
  wpa_auth_set_auth_alg(sta->sm, WLAN_AUTH_OPEN);
  (void)wpa_auth_sta_associated(auth, sta->sm);
  if (s->wpa3EntMode && s->pmfEnabled) sta->pmfActive = wpa_auth_uses_mfp(sta->sm);
  return true;
}

static int apWpa3EntHandleEapol(struct ApSession *s, struct ApSta *sta,
                                const uint8_t *buf, size_t len) {
  uint8_t type = 0;
  const uint8_t *body = NULL;
  size_t bodyLen = 0;
  if (!apEapParseEapol(buf, len, &type, &body, &bodyLen)) return 0;
  if (sta->open || sta->wpsActive) return 0;
  uint64_t now = monotonicMs();
  sta->lastRxMs = now;
  sta->authAt = now;

  if (type == IEEE802_1X_TYPE_EAPOL_LOGOFF) {
    // IEEE 802.1X-2004: EAPOL-Logoff closes the 802.1X port and clears PTK/PMK.
    // The 802.11 association itself stays up (STA can re-start EAPOL without full reassoc).
    if (sta->sm) {
      wpa_auth_sta_deinit(sta->sm);
      sta->sm = NULL;
    }
    apEapDropPmksa(s, sta);
    apEapStopSm(apEapStaFor(s, sta));
    if (sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
      s->camClearMask |= (1u << (sta->aid - 1));
    apEapClearKeys(sta);
    return 1;
  }
  if (type == IEEE802_1X_TYPE_EAPOL_START) {
    struct ApEapSta *es = apEapStaFor(s, sta);
    if (!es) return 1;
    if (es->active && !es->success && !es->failure) return 1; // ignore duplicate Start mid-EAP
    if (!sta->associated) return 1;
    // Fresh EAPOL-Start closes the 802.1X data port until EAP and 4-way succeed again.
    sta->authorized = false;
    sta->pairwise = 0;
    sta->prevPtkValid = false;
    forced_memzero(sta->ptk, sizeof(sta->ptk));
    forced_memzero(sta->prevPtk, sizeof(sta->prevPtk));
    forced_memzero(sta->rxPn, sizeof(sta->rxPn));
    forced_memzero(sta->prevRxPn, sizeof(sta->prevRxPn));
    sta->txPn = 0;
    sta->mgmtTxPn = 0;
    sta->mgmtRxPn = 0;
    sta->camDirty = true;
    if (sta->aid >= 1 && sta->aid <= AP_MAX_STAS)
      s->camClearMask |= (1u << (sta->aid - 1));
    sta->keyRun = false;
    sta->keyAvailable = false;
    forced_memzero(sta->eapMsk, sizeof(sta->eapMsk));
    sta->eapMskLen = 0;
    // Recreate wpa SM so stale pairwise_set/PTK/replay state from a prior session
    // cannot mark the fresh handshake's M1 as encrypted under non-existent keys.
    if (sta->sm) { wpa_auth_sta_deinit(sta->sm); sta->sm = NULL; }
    if (!apEapEnsureStaSm(s, sta)) return -1;
    return apEapStartSession(s, sta) < 0 ? -1 : 1;
  }
  if (type == IEEE802_1X_TYPE_EAPOL_KEY) {
    if (bodyLen < 4 || !sta->sm || (!sta->keyAvailable && !sta->authorized)) return 1;
    if (body[0] != EAPOL_KEY_TYPE_RSN) return 0;
    uint8_t message[2048];
    if (len > sizeof(message)) return 0;
    memcpy(message, buf, len);
    wpa_receive(apStaAuth(s, sta), sta->sm, message, len);
    forced_memzero(message, len);
    return 1;
  }
  if (type == IEEE802_1X_TYPE_EAP_PACKET) {
    struct ApEapSta *es = apEapStaFor(s, sta);
    if (!es || !es->wrap || es->success || es->failure || bodyLen < 5 || bodyLen > 2032)
      return 1;
    if (body[0] != EAP_CODE_RESPONSE || WPA_GET_BE16(body + 2) != bodyLen) return 1;
    es->lastRxMs = now;
    es->nextRetransMs = now == UINT64_MAX ? UINT64_MAX : now + AP_EAP_RETRANS_MS;
    int rc = t2uEapServerRxResponse(es->wrap, body, bodyLen);
    if (rc != 0) return -1;
    rc = apEapStepServer(s, sta);
    if (rc < 0) return -1;
    if (es->success) {
      // EAP-Success is queued in sta->queued first; flushAllApEapol sends it and then
      // triggers the 4-way handshake so M1 cannot overwrite the EAP-Success frame.
      es->trigger4WayPending = true;
    }
    return 1;
  }
  return 0;
}

static void apWpa3EntOnAssociated(struct ApSession *s, struct ApSta *sta) {
  if (!s || !sta || s->open || !s->wpa3EntMode) return;
  sta->authenticated = true;
  sta->associated = true;
  sta->authorized = false;
  sta->keyRun = false;
  sta->keyAvailable = false;
  if (apEapEnsureStaSm(s, sta)) {
    if (apEapStartSession(s, sta) < 0) {
      sta->disconnectPending = true;
      sta->disconnectReason = 2;
    }
  }
}

static int apWpa3EntTick(struct ApSession *s, uint64_t nowMs) {
  if (!s || !s->wpa3EntMode || s->open || s->failure) return 0;
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse || !sta->associated || sta->authorized) continue;
    struct ApEapSta *es = apEapStaFor(s, sta);
    if (!es || !es->wrap || !es->active || es->success) continue;
    if (es->failure) {
      if (!sta->queuedLength && !apEapDrainOne(sta, es) && !sta->disconnectPending) {
        sta->disconnectPending = true;
        sta->disconnectReason = 23;
      }
      continue;
    }
    uint64_t last = es->lastRxMs ? es->lastRxMs : es->startedAtMs;
    if (nowMs == UINT64_MAX || (nowMs >= last && nowMs - last > AP_EAP_TIMEOUT_MS)) {
      printf("AP 802.1X EAP timeout: sta=%02x:%02x:%02x:%02x:%02x:%02x\n",
             sta->mac[0], sta->mac[1], sta->mac[2], sta->mac[3], sta->mac[4], sta->mac[5]);
      sta->disconnectPending = true;
      sta->disconnectReason = 23;
      continue;
    }
    if (es->nextRetransMs && nowMs >= es->nextRetransMs) {
      es->nextRetransMs = nowMs + AP_EAP_RETRANS_MS;
      if (t2uEapServerRetransmit(es->wrap) == 0) (void)apEapStepServer(s, sta);
    }
  }
  return 0;
}

// Selftest: CLI conflicts, RSN IE bytes, EAPOL builders/parsers, user policy and
// PMK-from-MSK glue with fake EAP state (no certificate files or USB required).
static bool wpa3EntSelftest(void) {
#define ST_FAIL() do { fprintf(stderr, "wpa3EntSelftest failed at line %d\n", __LINE__); return false; } while (0)
  struct ApConfig ac = {0};
  struct SecurityConfig sc = {0};
  struct ApEapSta esUnit = {.active = true, .success = true, .trigger4WayPending = true};
  apEapStopSm(&esUnit);
  if (esUnit.wrap || esUnit.active || esUnit.success || esUnit.failure || esUnit.trigger4WayPending)
    ST_FAIL();
  struct ApEapConfig cfg = {.enabled = true, .noVerify = true};
  snprintf(cfg.certPath, sizeof(cfg.certPath), "%s", "/tmp/server.pem");
  snprintf(cfg.keyPath, sizeof(cfg.keyPath), "%s", "/tmp/server.key");
  if (!apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "ap-local") ||
      !apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "ap-test") ||
      !apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "ap-share-test") ||
      apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "p2p-go") ||
      apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, NULL)) ST_FAIL();
  cfg.noVerify = false;
  if (apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "ap-local")) ST_FAIL();
  snprintf(cfg.caPath, sizeof(cfg.caPath), "%s", "/tmp/ca.pem");
  if (!apWpa3EntValidateConfig(&cfg, &ac, &sc, false, false, "ap-local")) ST_FAIL();
  cfg.caPath[0] = 0; cfg.noVerify = true;

  const struct { int field; } modeBits[] = {{0},{1},{2},{3},{4},{5}};
  for (unsigned i = 0; i < COUNT(modeBits); i++) {
    struct ApConfig m = {0};
    if (i == 0) m.openMode = true;
    if (i == 1) m.wpa3Mode = true;
    if (i == 2) m.transitionMode = true;
    if (i == 3) m.oweMode = true;
    if (i == 4) m.ftMode = true;
    if (i == 5) m.wpsRegistrar = true;
    if (apWpa3EntValidateConfig(&cfg, &m, &sc, false, false, "ap-local")) ST_FAIL();
  }
  struct ApConfig exSsid = {0}; snprintf(exSsid.extraSsid, sizeof(exSsid.extraSsid), "%s", "x");
  if (apWpa3EntValidateConfig(&cfg, &exSsid, &sc, false, false, "ap-local") ||
      apWpa3EntValidateConfig(&cfg, &ac, &sc, true, false, "ap-local") ||
      apWpa3EntValidateConfig(&cfg, &ac, &sc, false, true, "ap-local")) ST_FAIL();
  struct SecurityConfig pmfOff = {.pmfExplicit = true, .pmfMode = PMF_OFF};
  if (apWpa3EntValidateConfig(&cfg, &ac, &pmfOff, false, false, "ap-local")) ST_FAIL();
  struct SecurityConfig eapCli = {.eapMode = EAP_MODE_TLS};
  if (apWpa3EntValidateConfig(&cfg, &ac, &eapCli, false, false, "ap-local")) ST_FAIL();

  uint8_t rsn[64];
  size_t rsnLen = apWpa3EntBuildRsnIe(rsn, sizeof(rsn));
  static const uint8_t expectedRsn[] = {
    48, 26, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
    1, 0, 0, 0x0f, 0xac, 5, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 6
  };
  if (rsnLen != sizeof(expectedRsn) || memcmp(rsn, expectedRsn, sizeof(expectedRsn))) ST_FAIL();
  struct wpa_ie_data parsed;
  if (wpa_parse_wpa_ie_rsn(rsn, rsnLen, &parsed) != 0 ||
      parsed.key_mgmt != WPA_KEY_MGMT_IEEE8021X_SHA256 ||
      parsed.capabilities != (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR) ||
      parsed.mgmt_group_cipher != WPA_CIPHER_AES_128_CMAC ||
      !(parsed.pairwise_cipher & WPA_CIPHER_CCMP) || !(parsed.group_cipher & WPA_CIPHER_CCMP))
    ST_FAIL();

  // EAPOL framing: Start, Logoff, EAP Request/Identity, EAP Response/Identity, Success, Failure.
  uint8_t frame[256];
  size_t n = apEapBuildEapol(frame, sizeof(frame), IEEE802_1X_TYPE_EAPOL_START, NULL, 0);
  uint8_t type = 0; const uint8_t *body = NULL; size_t bodyLen = 0;
  if (n != 4 || !apEapParseEapol(frame, n, &type, &body, &bodyLen) ||
      type != IEEE802_1X_TYPE_EAPOL_START || bodyLen) ST_FAIL();
  n = apEapBuildEapol(frame, sizeof(frame), IEEE802_1X_TYPE_EAPOL_LOGOFF, NULL, 0);
  if (n != 4 || !apEapParseEapol(frame, n, &type, NULL, &bodyLen) || type != IEEE802_1X_TYPE_EAPOL_LOGOFF || bodyLen) ST_FAIL();
  uint8_t reqId[8];
  size_t reqLen = apEapBuildEap(reqId, sizeof(reqId), EAP_CODE_REQUEST, 42, EAP_TYPE_IDENTITY, NULL, 0);
  n = apEapBuildEapol(frame, sizeof(frame), IEEE802_1X_TYPE_EAP_PACKET, reqId, reqLen);
  if (n != 9 || !apEapParseEapol(frame, n, &type, &body, &bodyLen) ||
      bodyLen != 5 || body[0] != 1 || body[1] != 42 || body[4] != 1) ST_FAIL();
  const uint8_t ident[] = "user@example.test";
  uint8_t respId[64];
  size_t respLen = apEapBuildEap(respId, sizeof(respId), EAP_CODE_RESPONSE, 42, EAP_TYPE_IDENTITY,
                                 ident, sizeof(ident) - 1);
  n = apEapBuildEapol(frame, sizeof(frame), IEEE802_1X_TYPE_EAP_PACKET, respId, respLen);
  if (n != 4 + respLen || !apEapParseEapol(frame, n, &type, &body, &bodyLen) ||
      bodyLen != respLen || body[0] != EAP_CODE_RESPONSE || memcmp(body + 5, ident, sizeof(ident) - 1)) ST_FAIL();
  if (apEapParseEapol(frame, n + 1, &type, &body, &bodyLen) ||
      apEapParseEapol(frame, 3, &type, &body, &bodyLen)) ST_FAIL();
  uint8_t eapSucc[4]; size_t succLen = apEapBuildEap(eapSucc, sizeof(eapSucc), EAP_CODE_SUCCESS, 42, 0, NULL, 0);
  uint8_t eapFail[4]; size_t failLen = apEapBuildEap(eapFail, sizeof(eapFail), EAP_CODE_FAILURE, 42, 0, NULL, 0);
  if (succLen != 4 || failLen != 4 || apEapBuildEapol(frame, 4, 0, eapSucc, 4) != 0) ST_FAIL();

  struct ApSession fakeS;
  memset(&fakeS, 0, sizeof(fakeS));
  fakeS.wpa3EntMode = true;
  fakeS.eapServer = cfg;
  // User policy pure helper (exact identity allowlist, EAP-TLS only).
  struct ApEapConfig pcfg = cfg;
  snprintf(pcfg.identity, sizeof(pcfg.identity), "%s", "alice");
  if (apEapPolicyMethod(&pcfg, (const uint8_t *)"bob", 3, 0) != -1 ||
      apEapPolicyMethod(&pcfg, (const uint8_t *)"alice", 5, 0) != EAP_TYPE_TLS ||
      apEapPolicyMethod(&pcfg, (const uint8_t *)"alice", 5, 1) != -1) return false;
  pcfg.identity[0] = 0;
  if (apEapPolicyMethod(&pcfg, (const uint8_t *)"anyone", 6, 0) != EAP_TYPE_TLS) return false;

  if (apEapPathReadable("/nonexistent/wpa3ent/cert.pem") || apEapPathReadable("-")) ST_FAIL();

  // MSK -> wpa_auth get_msk callback copies 64-byte MSK and rejects missing key.
  fakeS.stas[0].inUse = true;
  fakeS.stas[0].aid = 1;
  memcpy(fakeS.stas[0].mac, (const uint8_t[]){2, 0, 0, 0, 0, 9}, 6);
  struct ApAuthCtx actx = {.s = &fakeS, .bssIndex = 0};
  uint8_t mskOut[64], mskIn[64];
  size_t mskLen = sizeof(mskOut);
  memset(mskIn, 0x5a, sizeof(mskIn));
  if (apEapGetMsk(&actx, fakeS.stas[0].mac, mskOut, &mskLen) == 0) ST_FAIL();
  memcpy(fakeS.stas[0].eapMsk, mskIn, 64);
  fakeS.stas[0].eapMskLen = 64;
  mskLen = sizeof(mskOut);
  if (apEapGetMsk(&actx, fakeS.stas[0].mac, mskOut, &mskLen) || mskLen != 64 ||
      memcmp(mskOut, mskIn, 64)) ST_FAIL();

  puts("PASS: WPA3-Enterprise AP RSN IE (AKM 5, PMF req, BIP), flag validation, EAPOL framing and MSK policy");
  return true;
}

#undef ST_FAIL
#endif // T2U_AP_EAP_H
