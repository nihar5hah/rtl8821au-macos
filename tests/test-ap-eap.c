// Offline WPA3-Enterprise AP integration harness (no USB).
// Exercises startApSession (AKM 802.1X-SHA256, PMF required, BIP-CMAC-128),
// EAPOL authenticator state machine, bundled EAP server (EAP-TLS + wrong-client-cert
// rejection + --eap-server-no-verify), wpa_auth 4-way handshake, CCMP data gating,
// SA Query/PMF gating and EAPOL-Logoff teardown using the project's own STA EAPOL
// supplicant (startWpa / receiveWpa) driven entirely in memory.
#define main driverMain
#include "../src/t2u.c"
#undef main
#include <assert.h>
#include <openssl/sha.h>

#define FIXTURE_DIR "tests/fixtures/wpa3ent/"
#define SERVER_CERT FIXTURE_DIR "server.pem"
#define SERVER_KEY  FIXTURE_DIR "server.key"
#define CA_CERT     FIXTURE_DIR "ca.pem"
#define CLIENT_CERT FIXTURE_DIR "client.pem"
#define CLIENT_KEY  FIXTURE_DIR "client.key"
#define BAD_CERT    FIXTURE_DIR "bad-client.pem"
#define BAD_KEY     FIXTURE_DIR "bad-client.key"

static void makeEntBeacon(struct Beacon *ap) {
  *ap = (struct Beacon){
    .bssid = {2, 0, 0, 0, 0, 0x40},
    .channel = 6,
    .rates = {0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108},
    .rateCount = 8,
    .capability = 0x11,
    .privacy = true,
    .open = false,
    .ssid = {'e', 'n', 't', '-', 't', 'e', 's', 't'},
    .ssidLength = 8
  };
}

static size_t buildProtectedEapolToAp(struct ApSession *s, struct ApSta *sta,
                                      uint8_t seq, const uint8_t *eapol, size_t eapolLen,
                                      uint8_t out[256]);

// Deliver queued AP->STA EAPOL frames and STA->AP EAPOL frames until `maxSteps`
// expire or `done` returns true. Returns true if `done` became true.
struct PumpCtx {
  struct ApSession *ap;
  struct WpaSession *client;
  bool injectLogoff;
  bool logoffSent;
  bool sawPortBlockedWhilePairwiseSet;
};

static bool pumpStep(struct PumpCtx *p, bool (*done)(struct PumpCtx *)) {
  struct ApSession *s = p->ap;
  struct WpaSession *w = p->client;
  uint8_t wire[4096], plain[4096];

  // STA -> AP frames
  if (w->pendingLength) {
    uint8_t copied[4096];
    size_t flen = w->pendingLength - 40;
    assert(flen + 4 <= sizeof(copied));
    memcpy(copied, w->pending + 40, flen);
    memset(copied + flen, 0, 4); // dummy FCS expected by AP RX helpers
    w->pendingLength = 0;
    if (flen >= 24 && (copied[1] & 0x40)) {
      bool handled = false;
      uint8_t plain[4096];
      (void)apDecryptSta(s, copied, flen + 4, plain, NULL, &handled);
      assert(handled);
    } else {
      assert(receiveApEapol(s, copied, flen + 4) == 1);
    }
  }

  if (p->injectLogoff && !p->logoffSent && w->state == WPA_COMPLETED) {
    uint8_t logoff[4] = {2, IEEE802_1X_TYPE_EAPOL_LOGOFF, 0, 0};
    uint8_t frame[256];
    size_t flen = buildProtectedEapolToAp(s, &s->stas[0], 1, logoff, sizeof(logoff), frame);
    assert(flen > 44);
    bool handled = false;
    assert(apDecryptSta(s, frame, flen, plain, NULL, &handled) == 0 && handled);
    p->logoffSent = true;
  }

  // AP -> STA frames (all STAs, FIFO + sta->queued drained in order)
  for (unsigned i = 0; i < AP_MAX_STAS; i++) {
    struct ApSta *sta = &s->stas[i];
    if (!sta->inUse) continue;
    size_t txLen = apEapPopFrame(s, sta, wire);
    if (txLen) {
      assert(txLen >= 72);
      size_t n = receiveWpa(w, wire + 40, txLen - 40 + 4, plain);
      (void)n;
    }
  }

  // Run eloop timers (wpa_auth retransmits / wpa_sm handshake timeout) + client EAPOL SM.
  (void)runDueTimers();
  if (w->eapol) eapol_sm_step(w->eapol);
  return done ? done(p) : true;
}

static bool done4wayAndAuth(struct PumpCtx *p) {
  struct ApSession *s = p->ap;
  struct WpaSession *w = p->client;
  return w->state == WPA_COMPLETED && s->stas[0].authorized && s->stas[0].pairwise == 2;
}

// Build a CCMP-protected ToDS EAPOL frame from the authorized client to the AP.
static size_t buildProtectedEapolToAp(struct ApSession *s, struct ApSta *sta,
                                      uint8_t seq, const uint8_t *eapol, size_t eapolLen,
                                      uint8_t out[256]) {
  uint8_t plain[8 + 64];
  if (eapolLen > 64) return 0;
  memcpy(plain, "\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8);
  memcpy(plain + 8, eapol, eapolLen);
  size_t payloadLen = 8 + eapolLen;
  memset(out, 0, 24 + 8 + sizeof(plain) + 8 + 4);
  uint8_t *frame = out;
  frame[0] = 0x08; frame[1] = 0x41; // ToDS | Protected
  memcpy(frame + 4, s->ap.bssid, 6);
  memcpy(frame + 10, sta->mac, 6);
  memcpy(frame + 16, s->ap.bssid, 6);
  WPA_PUT_LE16(frame + 22, seq << 4);
  uint64_t pn = ++sta->txPn;
  uint8_t *iv = frame + 24;
  iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[3] = 0x20;
  for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
  uint8_t aad[24], nonce[13];
  size_t aadLen = ccmpHeader(frame, 24, pn, aad, nonce);
  if (!aadLen || ccm(true, sta->ptk, nonce, aad, aadLen, plain, payloadLen,
                     iv + 8, iv + 8 + payloadLen))
    return 0;
  // AP RX helpers take the 4-byte FCS as part of the frame length; leave it zeroed.
  return 24 + 8 + payloadLen + 8 + 4;
}

static bool runTlsScenario(const char *caPath, bool noVerify,
                           const char *cliCert, const char *cliKey,
                           const char *serverAllowedIdentity, const char *clientIdentity,
                           bool expectSuccess) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  bool savedJson = jsonOutput;

  apCfg = (struct ApConfig){.width = 20, .wpa3EntMode = true};
  apCfg.eapServer.enabled = true;
  snprintf(apCfg.eapServer.certPath, sizeof(apCfg.eapServer.certPath), "%s", SERVER_CERT);
  snprintf(apCfg.eapServer.keyPath, sizeof(apCfg.eapServer.keyPath), "%s", SERVER_KEY);
  if (caPath) snprintf(apCfg.eapServer.caPath, sizeof(apCfg.eapServer.caPath), "%s", caPath);
  apCfg.eapServer.noVerify = noVerify;
  if (serverAllowedIdentity)
    snprintf(apCfg.eapServer.identity, sizeof(apCfg.eapServer.identity), "%s", serverAllowedIdentity);

  struct Beacon ap = {0};
  makeEntBeacon(&ap);
  struct ApSession s = {0};
  assert(!startApSession(&s, &ap, NULL));
  assert(s.wpa3EntMode && s.auth && s.eapTlsCtx); // wpa_auth omits explicit BIP field for default BIP-CMAC-128 (implicit in 802.11).
  assert(s.ap.rsnLength == 22 || s.ap.rsnLength == 28);
  // Beacon / ProbeResp / AssocResp all advertise RSN IE with AKM 5 and MFPC|MFPR.
  uint8_t beacon[512];
  size_t bLen = apBeacon(beacon, &s.ap);
  struct Beacon decoded;
  assert(bLen && !decodeBeacon(beacon, bLen + 4, &decoded));
  assert(decoded.rsnLength == s.ap.rsnLength && !memcmp(decoded.rsn, s.ap.rsn, s.ap.rsnLength));
  struct wpa_ie_data rsnInfo;
  assert(!wpa_parse_wpa_ie_rsn(s.ap.rsn, s.ap.rsnLength, &rsnInfo));
  assert(rsnInfo.key_mgmt == WPA_KEY_MGMT_IEEE8021X_SHA256);
  assert((rsnInfo.capabilities & (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR)) ==
         (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR));
  assert(rsnInfo.mgmt_group_cipher == WPA_CIPHER_AES_128_CMAC); // BIP-CMAC-128 (explicit or default)
  assert(rsnInfo.group_cipher == WPA_CIPHER_CCMP);
  assert(rsnInfo.pairwise_cipher == WPA_CIPHER_CCMP);

  // Client setup via real startWpa supplicant
  secCfg = (struct SecurityConfig){0};
  secCfg.eapMode = EAP_MODE_TLS;
  secCfg.eapNoCaVerify = true;
  snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "%s",
           clientIdentity ? clientIdentity : "client1@t2u.test");
  snprintf(secCfg.eapClientCert, sizeof(secCfg.eapClientCert), "%s", cliCert);
  snprintf(secCfg.eapPrivateKey, sizeof(secCfg.eapPrivateKey), "%s", cliKey);

  const uint8_t clientMac[6] = {2, 0, 0, 0, 0, 0x51};
  struct WpaSession client;
  assert(!startWpa(&client, &s.ap, clientMac, NULL, monotonicMs()));
  assert(client.eapol && client.sm && client.pmfActive);

  // Build Association Request with client RSN IE (AKM 5 + PMF required)
  struct ieee802_11_elems elems;
  uint8_t assoc[512];
  size_t assocLen = managementFrame(assoc, &s.ap, clientMac, 0);
  assert(assocLen && apManagementRequest(&s.ap, assoc + 40, assocLen - 40, &elems) == 2);
  const uint8_t *rsn = elems.rsn_ie ? elems.rsn_ie - 2 : NULL;
  size_t rsnLen = elems.rsn_ie ? elems.rsn_ie_len + 2 : 0;
  assert(rsn && rsnLen > 10);

  // Associate STA directly (simulating auth seq 1 already accepted in radio loop).
  struct ApSta *sta = apAllocSta(&s, clientMac, monotonicMs());
  assert(sta);
  sta->authenticated = true;
  int arc = associateApSession(&s, clientMac, rsn, rsnLen);
  assert(!arc);
  assert(sta->associated && !sta->authorized && sta->pairwise == 0 && sta->sm);
  assert(wpa_auth_uses_mfp(sta->sm));
  assert(!s.open);

  // Data port must remain blocked before EAP / 4-way completes.
  const uint8_t ipPayload[] = {0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t dataTx[4096], plain[4096];
  assert(!apEncrypt(&s, s.ap.bssid, clientMac, ipPayload, sizeof(ipPayload), dataTx));
  assert(!apDecrypt(&s, NULL, 0, plain));

  struct PumpCtx pc = {.ap = &s, .client = &client};
  bool completed = false;
  for (unsigned step = 0; step < 400; step++) {
    (void)pumpStep(&pc, NULL);
    (void)apWpa3EntTick(&s, monotonicMs());
    if (expectSuccess && done4wayAndAuth(&pc)) { completed = true; break; }
    if (!expectSuccess) {
      struct ApEapSta *es = &s.eapStas[0];
      if ((es->failure || client.state == WPA_DISCONNECTED || client.failure) && step > 4) break;
      // Give server enough rounds to reject bad cert or EAPOL-Start to timeout.
    }
    usleep(1000);
  }

  if (!expectSuccess) {
    assert(!s.stas[0].authorized);
    assert(s.stas[0].pairwise != 2);
    assert(!s.stas[0].keyAvailable);
    assert(!apEncrypt(&s, s.ap.bssid, clientMac, ipPayload, sizeof(ipPayload), dataTx));
    assert(!s.failure);
    stopWpa(&client);
    stopApSession(&s);
    secCfg = savedSec; apCfg = savedAp; jsonOutput = savedJson;
    return true;
  }


  assert(completed);
  assert(!memcmp(s.stas[0].ptk, client.keys[4], 16));
  assert(s.stas[0].pmfActive && client.pmfActive);
  assert(client.keySet[1] || client.keySet[2]); // GTK installed from M3 KDE

  // CCMP data encryption/decryption both ways after port authorized.
  size_t encLen = apEncrypt(&s, s.ap.bssid, clientMac, ipPayload, sizeof(ipPayload), dataTx);
  uint8_t dt[4096]; memcpy(dt, dataTx + 40, encLen - 40); memset(dt + encLen - 40, 0, 4); assert(ccmpDecrypt(&client, dt, encLen - 40 + 4, plain) == sizeof(ipPayload));
  assert(!memcmp(plain, ipPayload, sizeof(ipPayload)));

  // Unprotected robust deauth from STA is rejected via SA Query while PMF active.
  uint8_t deauth[64] = {0xc0, 0x00};
  memcpy(deauth + 4, s.ap.bssid, 6);
  memcpy(deauth + 10, clientMac, 6);
  memcpy(deauth + 16, s.ap.bssid, 6);
  uint8_t saqOut[4096];
  uint16_t reason = 0;
  size_t saqLen = 0;
  enum ApDisconnectResult dr = apClientDisconnect(&s, &s.stas[0], deauth, 30, &reason, saqOut, &saqLen);
  if (!(dr == AP_DISCONNECT_SA_QUERY && saqLen > 0 && !s.stas[0].disconnectPending))
    fprintf(stderr, "dr=%d saqLen=%zu discPend=%d reason=%u\n", dr, saqLen, s.stas[0].disconnectPending, s.stas[0].disconnectReason);
  assert(dr == AP_DISCONNECT_SA_QUERY && saqLen > 0 && !s.stas[0].disconnectPending);

  // Plaintext EAPOL-Logoff from an authorized PMF client must be rejected (spoof bypass).
  uint8_t logoffFrame[64] = {0x08, 0x01};
  memcpy(logoffFrame + 4, s.ap.bssid, 6);
  memcpy(logoffFrame + 10, clientMac, 6);
  memcpy(logoffFrame + 16, s.ap.bssid, 6);
  uint8_t logoffBody[12] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e, 2, 2, 0, 0};
  memcpy(logoffFrame + 24, logoffBody, 12);
  assert(receiveApEapol(&s, logoffFrame, 40) == 0);
  assert(s.stas[0].authorized && s.stas[0].pairwise == 2 && s.stas[0].sm != NULL);
  // Protected EAPOL-Logoff tears down port authorization, EAP session and PTK/PMK.
  uint8_t logoffEapol[4] = {2, IEEE802_1X_TYPE_EAPOL_LOGOFF, 0, 0};
  uint8_t protectedLogoff[256];
  size_t protectedLen = buildProtectedEapolToAp(&s, &s.stas[0], 1, logoffEapol, sizeof(logoffEapol),
                                                protectedLogoff);
  assert(protectedLen > 44);
  bool handled = false;
  uint8_t ignoredPlain[4096];
  assert(apDecryptSta(&s, protectedLogoff, protectedLen, ignoredPlain, NULL, &handled) == 0 && handled);
  assert(!s.stas[0].authorized && s.stas[0].pairwise == 0 && !s.stas[0].sm);
  assert(!s.stas[0].keyRun && !s.stas[0].keyAvailable && s.stas[0].eapMskLen == 0);
  assert(!apEncrypt(&s, s.ap.bssid, clientMac, ipPayload, sizeof(ipPayload), dataTx));

  // Post-Logoff rejoin (Open Auth -> Assoc -> EAPOL-Start/EAP -> 4-way) with a fresh client SM.
  stopWpa(&client);
  assert(!startWpa(&client, &s.ap, clientMac, NULL, monotonicMs()));
  struct ApSta *sta2 = apAllocSta(&s, clientMac, monotonicMs());
  assert(sta2);
  sta2->authenticated = true;
  assert(!associateApSession(&s, clientMac, rsn, rsnLen));
  struct PumpCtx pc2 = {.ap = &s, .client = &client};
  bool reauthed = false;
  for (unsigned step = 0; step < 400; step++) {
    (void)pumpStep(&pc2, NULL);
    if (done4wayAndAuth(&pc2)) { reauthed = true; break; }
    (void)apWpa3EntTick(&s, monotonicMs());
    usleep(1000);
  }
  if (!reauthed)
    fprintf(stderr, "post-logoff reauth state: c.state=%d c.pend=%zu s.authz=%d pair=%d keyRun=%d keyAvail=%d es.active=%d succ=%d fail=%d\n",
            client.state, client.pendingLength, s.stas[0].authorized, s.stas[0].pairwise, s.stas[0].keyRun, s.stas[0].keyAvailable, s.eapStas[0].active, s.eapStas[0].success, s.eapStas[0].failure);
  assert(reauthed && s.stas[0].authorized && s.stas[0].pairwise == 2);

  stopWpa(&client);
  stopApSession(&s);
  secCfg = savedSec;
  apCfg = savedAp;
  jsonOutput = savedJson;
  return true;
}

static void checkRejectedAssocRsn(void) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  apCfg = (struct ApConfig){.width = 20, .wpa3EntMode = true};
  apCfg.eapServer.enabled = true;
  snprintf(apCfg.eapServer.certPath, sizeof(apCfg.eapServer.certPath), "%s", SERVER_CERT);
  snprintf(apCfg.eapServer.keyPath, sizeof(apCfg.eapServer.keyPath), "%s", SERVER_KEY);
  snprintf(apCfg.eapServer.caPath, sizeof(apCfg.eapServer.caPath), "%s", CA_CERT);
  struct Beacon ap = {0};
  makeEntBeacon(&ap);
  struct ApSession s = {0};
  assert(!startApSession(&s, &ap, NULL));

  // WPA2-PSK client RSN IE must be rejected with WPA_INVALID_AKMP.
  uint8_t pskRsn[] = {48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0};
  const uint8_t peer[6] = {2, 0, 0, 0, 0, 0x77};
  struct ApSta *sta = apAllocSta(&s, peer, monotonicMs());
  assert(sta);
  sta->authenticated = true;
  assert(associateApSession(&s, peer, pskRsn, sizeof(pskRsn)) == WLAN_STATUS_INVALID_AKMP);

  // PMF-disabled (MFPC=0) AKM 5 IE must be rejected for PMF policy violation.
  uint8_t noPmfRsn[] = {48, 22, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 5, 0, 0, 0, 0, 0x0f, 0xac, 6};
  noPmfRsn[1] = sizeof(noPmfRsn) - 2;
  sta->authenticated = true;
  int r = associateApSession(&s, peer, noPmfRsn, sizeof(noPmfRsn));
  assert(r == WPA_MGMT_FRAME_PROTECTION_VIOLATION && s.stas[0].sm == NULL);

  // startApSession rejects conflicting AP flags itself without USB.
  struct Beacon ap2 = {0};
  makeEntBeacon(&ap2);
  struct ApSession s2 = {0};
  apCfg.wpa3Mode = true;
  assert(startApSession(&s2, &ap2, NULL) == LIBUSB_ERROR_INVALID_PARAM);
  apCfg.wpa3Mode = false;
  apCfg.openMode = true;
  assert(startApSession(&s2, &ap2, NULL) == LIBUSB_ERROR_INVALID_PARAM);
  apCfg.openMode = false;
  stopApSession(&s);
  secCfg = savedSec;
  apCfg = savedAp;
}

int main(void) {
  assert(eloop_init() == 0);
  ensureEapProvidersRegistered();
  checkRejectedAssocRsn();

  // 1. Full EAP-TLS handshake verified against CA + 4-way handshake + CCMP + PMF + Logoff.
  assert(runTlsScenario(CA_CERT, false, CLIENT_CERT, CLIENT_KEY, "client1@t2u.test", "client1@t2u.test", true));
  puts("PASS: WPA3-Enterprise AP EAP-TLS (CA-verified) -> MSK -> 4-way -> CCMP/PMF -> EAPOL-Logoff teardown");

  // 2. Wrong identity is rejected before EAP-TLS starts; data port stays closed.
  assert(runTlsScenario(CA_CERT, false, CLIENT_CERT, CLIENT_KEY, "allowed-only", "client1@t2u.test", false));
  puts("PASS: WPA3-Enterprise AP rejects disallowed EAP identity and keeps 802.1X port blocked");

  // 3. Client cert signed by untrusted CA is rejected by server TLS verify.
  assert(runTlsScenario(CA_CERT, false, BAD_CERT, BAD_KEY, NULL, NULL, false));
  puts("PASS: WPA3-Enterprise AP rejects untrusted client certificate (no PMK, port blocked)");

  // 4. Explicit --eap-server-no-verify permits untrusted client certificate EAP-TLS -> 4-way.
  assert(runTlsScenario(NULL, true, BAD_CERT, BAD_KEY, NULL, NULL, true));
  puts("PASS: WPA3-Enterprise AP --eap-server-no-verify completes EAP-TLS and 4-way handshake");

  eloop_destroy();
  puts("PASS: test-ap-eap (all WPA3-Enterprise AP offline checks)");
  return 0;
}
