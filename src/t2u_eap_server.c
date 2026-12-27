// SPDX-License-Identifier: BSD-3-Clause
// Standalone translation unit wrapping wpa_supplicant 2.12 local EAP server SM.
#include "utils/includes.h"
#include "utils/common.h"
#include "eap_common/eap_defs.h"
#include "eap_server/eap.h"
#include "eap_server/eap_methods.h"
#include "t2u_eap_server.h"
#include <openssl/ssl.h>

#define T2U_EAP_WRAP_SLOTS 16
#define T2U_EAP_WRAP_MAX_PKT 2048

struct T2uEapWrap {
  struct eap_config cfg;
  struct eapol_callbacks cb;
  T2uEapUserLookup lookup;
  void *lookupCtx;
  struct eap_sm *sm;
  bool succeeded, failed, successQueued, failureQueued;
  uint8_t lastId;
  uint8_t fifo[T2U_EAP_WRAP_SLOTS][T2U_EAP_WRAP_MAX_PKT];
  size_t fifoLen[T2U_EAP_WRAP_SLOTS];
  unsigned head, count;
};

static int wrapGetUser(void *ctx, const u8 *identity, size_t identity_len,
                       int phase2, struct eap_user *user) {
  struct T2uEapWrap *w = ctx;
  if (!w || !w->lookup || !user || !identity) return -1;
  int method = 0;
  char pw[129];
  memset(pw, 0, sizeof(pw));
  if (w->lookup(w->lookupCtx, identity, identity_len, phase2, &method, pw, sizeof(pw)) != 0)
    return -1;
  user->methods[0].vendor = EAP_VENDOR_IETF;
  user->methods[0].method = (u32)method;
  user->methods[1].vendor = EAP_VENDOR_IETF;
  user->methods[1].method = EAP_TYPE_NONE;
  // Only EAP-PEAP / EAP-TTLS need inner user lookup at phase 2; EAP-TLS method
  // list for phase 1 is decided by eap_sm_Policy_getDecision (single method).
  // Note: eap_server's policy reads methods[0] for the *next* method; PEAP
  // also inspects sm->user->methods[0] inside phase 2 for inner method. For
  // phase 1 PEAP lookup we return EAP_TYPE_PEAP; inner lookup (phase2=1)
  // returns EAP_TYPE_MSCHAPV2.
  if (phase2) {
    size_t plen = strlen(pw);
    if (!plen || plen > 128) {
      forced_memzero(pw, sizeof(pw));
      return -1;
    }
    user->password = os_memdup(pw, plen);
    if (!user->password) {
      forced_memzero(pw, sizeof(pw));
      return -1;
    }
    user->password_len = plen;
  }
  forced_memzero(pw, sizeof(pw));
  return 0;
}

static void wrapLogMsg(void *ctx, const char *msg) {
  (void)ctx; (void)msg;
}

bool t2uEapServerRegisterMethods(void) {
  static bool registered = false;
  if (registered) return true;
  int rc = eap_server_identity_register();
  if (rc != 0 && rc != -2) return false;
  rc = eap_server_tls_register();
  if (rc != 0 && rc != -2) return false;
  registered = true;
  return true;
}

// Layout prefix of private struct tls_data in crypto/tls_openssl.c (SSL_CTX *ssl first).
struct t2uTlsCtxPrefix { SSL_CTX *ssl; };

bool t2uEapServerSetMinTls12(void *tlsCtx) {
  if (!tlsCtx) return false;
  SSL_CTX *ctx = ((struct t2uTlsCtxPrefix *)(uintptr_t)tlsCtx)->ssl;
  if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
      SSL_CTX_get_min_proto_version(ctx) != TLS1_2_VERSION) return false;
  return true;
}

void *t2uEapServerCreate(void *sslCtx, T2uEapUserLookup lookup, void *lookupCtx,
                         const uint8_t peerAddr[6]) {
  if (!sslCtx || !lookup || !t2uEapServerSetMinTls12(sslCtx)) return NULL;
  struct T2uEapWrap *w = os_zalloc(sizeof(*w));
  if (!w) return NULL;
  w->lookup = lookup;
  w->lookupCtx = lookupCtx;
  w->cb.get_eap_user = wrapGetUser;
  w->cb.log_msg = wrapLogMsg;
  w->cfg.ssl_ctx = sslCtx;
  w->cfg.eap_server = 1;
  w->cfg.backend_auth = false;
  w->cfg.fragment_size = 1398;
  w->cfg.max_auth_rounds = 100;
  w->cfg.max_auth_rounds_short = 50;
  w->cfg.tls_session_lifetime = 0;
  w->cfg.tls_flags = 0;
  struct eap_session_data sess;
  memset(&sess, 0, sizeof(sess));
  sess.peer_addr = peerAddr;
  w->sm = eap_server_sm_init(w, &w->cb, &w->cfg, &sess);
  if (!w->sm) { os_free(w); return NULL; }
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (eif) { eif->portEnabled = true; eif->retransWhile = 3; }
  return w;
}

void t2uEapServerDestroy(void *handle) {
  struct T2uEapWrap *w = handle;
  if (!w) return;
  if (w->sm) eap_server_sm_deinit(w->sm);
  forced_memzero(w->fifo, sizeof(w->fifo));
  os_free(w);
}

static bool wrapPush(struct T2uEapWrap *w, const uint8_t *data, size_t len) {
  if (!w || !data || len < 4 || len > T2U_EAP_WRAP_MAX_PKT || w->count >= T2U_EAP_WRAP_SLOTS)
    return false;
  unsigned tail = (w->head + w->count) % T2U_EAP_WRAP_SLOTS;
  memcpy(w->fifo[tail], data, len);
  w->fifoLen[tail] = len;
  w->count++;
  return true;
}

static void wrapHarvest(struct T2uEapWrap *w) {
  if (!w || !w->sm) return;
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (!eif) return;
  for (unsigned round = 0; round < 2; round++) {
    if (eif->eapSuccess && !w->succeeded) {
      uint8_t succ[4] = {EAP_CODE_SUCCESS, w->lastId, 0, 4};
      if (eif->eapReqData && wpabuf_len(eif->eapReqData) >= 4)
        succ[1] = ((const uint8_t *)wpabuf_head(eif->eapReqData))[1];
      if (!w->successQueued && wrapPush(w, succ, sizeof(succ))) {
        w->successQueued = true;
        w->succeeded = true;
        eif->eapReq = false;
      }
    }
    if (eif->eapFail && !w->failed) {
      uint8_t fail[4] = {EAP_CODE_FAILURE, w->lastId, 0, 4};
      if (eif->eapReqData && wpabuf_len(eif->eapReqData) >= 4)
        fail[1] = ((const uint8_t *)wpabuf_head(eif->eapReqData))[1];
      if (!w->failureQueued && wrapPush(w, fail, sizeof(fail))) {
        w->failureQueued = true;
        w->failed = true;
        eif->eapReq = false;
      }
    }
    if (eif->eapTimeout && !w->failed) {
      w->failed = true;
      eif->portEnabled = false;
    }
    if (eif->eapReq && eif->eapReqData) {
      const uint8_t *p = wpabuf_head(eif->eapReqData);
      size_t n = wpabuf_len(eif->eapReqData);
      if (n >= 4 && n <= T2U_EAP_WRAP_MAX_PKT && p[0] == EAP_CODE_REQUEST) {
        if (wrapPush(w, p, n)) {
          w->lastId = p[1];
          eif->eapReq = false;
        }
      } else {
        eif->eapReq = false;
      }
    }
  }
}

int t2uEapServerStep(void *handle) {
  struct T2uEapWrap *w = handle;
  if (!w || !w->sm) return -1;
  for (unsigned i = 0; i < 16; i++) {
    wrapHarvest(w);
    if (w->succeeded || w->failed) break;
    int changed = eap_server_sm_step(w->sm);
    wrapHarvest(w);
    if (!changed) break;
  }
  return 0;
}

int t2uEapServerRxResponse(void *handle, const uint8_t *eap, size_t eapLen) {
  struct T2uEapWrap *w = handle;
  if (!w || !w->sm || !eap || eapLen < 5 || eapLen > T2U_EAP_WRAP_MAX_PKT - 16) return -1;
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (!eif || !eif->portEnabled || w->succeeded || w->failed) return -1;
  if (eap[0] != EAP_CODE_RESPONSE || WPA_GET_BE16(eap + 2) != eapLen) return -1;
  w->lastId = eap[1];
  wpabuf_free(eif->eapRespData);
  eif->eapRespData = wpabuf_alloc_copy(eap, eapLen);
  if (!eif->eapRespData) { eif->eapResp = false; return -1; }
  eif->eapResp = true;
  return t2uEapServerStep(handle);
}

int t2uEapServerRetransmit(void *handle) {
  struct T2uEapWrap *w = handle;
  if (!w || !w->sm) return -1;
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (!eif || !eif->portEnabled || w->succeeded || w->failed) return -1;
  eif->retransWhile = 0;
  return t2uEapServerStep(handle);
}

int t2uEapServerPopTx(void *handle, uint8_t *out, size_t cap, size_t *outLen) {
  struct T2uEapWrap *w = handle;
  if (!w || !out || !outLen) return -1;
  if (!w->count) return 0;
  size_t n = w->fifoLen[w->head];
  if (n > cap) return -1;
  memcpy(out, w->fifo[w->head], n);
  *outLen = n;
  forced_memzero(w->fifo[w->head], sizeof(w->fifo[w->head]));
  w->fifoLen[w->head] = 0;
  w->head = (w->head + 1) % T2U_EAP_WRAP_SLOTS;
  w->count--;
  return 1;
}

int t2uEapServerGetMsk(void *handle, uint8_t *out, size_t *outLen) {
  struct T2uEapWrap *w = handle;
  if (!w || !w->sm || !out || !outLen || !w->succeeded) return -1;
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (!eif || !eif->eapKeyData || eif->eapKeyDataLen < 64) return -1;
  memcpy(out, eif->eapKeyData, 64);
  *outLen = 64;
  return 0;
}

bool t2uEapServerSucceeded(void *handle) {
  struct T2uEapWrap *w = handle;
  return w && w->succeeded;
}

bool t2uEapServerFailed(void *handle) {
  struct T2uEapWrap *w = handle;
  return w && w->failed;
}

void t2uEapServerStopPort(void *handle) {
  struct T2uEapWrap *w = handle;
  if (!w || !w->sm) return;
  struct eap_eapol_interface *eif = eap_get_interface(w->sm);
  if (eif) eif->portEnabled = false;
}

void t2uEapServerDescribe(void *handle, char *methodBuf, size_t methodCap,
                          char *idBuf, size_t idCap) {
  struct T2uEapWrap *w = handle;
  if (methodBuf && methodCap) {
    const char *m = (w && w->sm) ? eap_get_method(w->sm) : NULL;
    os_snprintf(methodBuf, methodCap, "%s", m ? m : "unknown");
  }
  if (idBuf && idCap) {
    size_t idLen = 0;
    const u8 *id = (w && w->sm) ? eap_get_identity(w->sm, &idLen) : NULL;
    size_t n = idLen < idCap - 1 ? idLen : idCap - 1;
    for (size_t i = 0; i < n; i++) {
      u8 c = id ? id[i] : 0;
      idBuf[i] = (c >= 32 && c < 127) ? (char)c : '.';
    }
    idBuf[n] = 0;
  }
}
