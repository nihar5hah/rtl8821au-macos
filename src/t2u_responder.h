// RX+TX responder tools (capability-roadmap section 4):
//   - Probe Request responder (Karma/MANA-style): parse Probe Requests, answer
//     with Probe Responses for the requested SSID, optional periodic beacons.
//   - Lookalike AP builder: parse a Beacon/Probe Response from a PCAP (radiotap
//     DLT 127 or raw 802.11 DLT 105) or raw hex, map its security, and copy the
//     BSSID/SSID/channel/RSN/HT/VHT IEs into the AP beacon and probe responses.
// Included by src/t2u.c after t2u_mon_tx.h and the T2U_AP_RADIO include of
// t2u_ap.h, where the RX/TX/AP helpers and apCfg are declared.
#ifndef T2U_RESPONDER_H
#define T2U_RESPONDER_H

#define KARMA_MAX_SSIDS 256
#define KARMA_MAX_RATE_ENTRIES 256

struct KarmaProbeRequest {
  uint8_t requester[6];
  uint8_t bssid[6];
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint16_t seq;
  bool wildcard;
  bool hasSsid;
  bool hasRsn;
  uint8_t rsn[257];
  uint16_t rsnLen;
};

struct KarmaProbeResponseSpec {
  uint8_t bssid[6];
  uint8_t requester[6];
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint8_t channel;
  uint16_t seq;
  bool privacy;
  bool includeRsn;
  bool includeTim;
};

struct KarmaConfig {
  bool active;
  unsigned channel;
  unsigned seconds;
  unsigned width;
  unsigned rate;
  bool rateSet;
  bool privacy;
  bool beacon;
  unsigned beaconIntervalMs;
  unsigned maxSsids;
  uint64_t rateLimitMs;
  bool bssidSet;
  uint8_t bssid[6];
  bool hasSsidOverride;
  uint8_t ssidOverride[32];
  uint8_t ssidOverrideLen;
};
static struct KarmaConfig karmaCfg = {.width = 20, .beaconIntervalMs = 200,
                                      .maxSsids = 32, .rateLimitMs = 1000};

struct KarmaSeenSsid {
  bool used;
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint64_t firstSeenMs, lastSeenMs;
  uint32_t probes;
};

struct KarmaRateEntry {
  bool used;
  uint8_t client[6];
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint64_t lastMs;
};

struct KarmaState {
  unsigned maxSsids;
  uint64_t rateLimitMs;
  struct KarmaSeenSsid ssids[KARMA_MAX_SSIDS];
  unsigned ssidCount;
  struct KarmaRateEntry rates[KARMA_MAX_RATE_ENTRIES];
  unsigned rateCount;
  uint16_t seq;
  uint64_t probes, replies, beacons, rateLimited, malformed, ssidsDropped;
};

struct ResponderCloneInfo {
  bool valid;
  uint8_t bssid[6];
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint8_t channel;
  uint16_t capability;
  bool privacy;
  uint8_t rsn[257];
  uint16_t rsnLen;
  uint8_t wpaIe[257];
  uint16_t wpaIeLen;
  uint8_t htCap[28];
  uint8_t htCapLen;
  uint8_t htOp[24];
  uint8_t htOpLen;
  uint8_t vhtCap[14];
  uint8_t vhtCapLen;
  uint8_t vhtOp[7];
  uint8_t vhtOpLen;
};

enum ResponderCloneSecurity {
  RESPONDER_SEC_OPEN = 0,
  RESPONDER_SEC_WPA2_PSK,
  RESPONDER_SEC_WPA3_SAE,
  RESPONDER_SEC_WPA2_WPA3,
  RESPONDER_SEC_OWE
};

static const uint8_t karmaRsnIe[22] = {
  48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0
};
// Canonical 4-byte TIM: ID 5, length 4, DTIM count 0, period 1, bitmap ctrl 0, partial bitmap 0.
static const uint8_t karmaTimIe[6] = {5, 4, 0, 1, 0, 0};

static void karmaDefaultBssid(unsigned channel, uint8_t bssid[6]) {
  // Locally administered "KARM" prefix plus the channel byte.
  bssid[0] = 0x02; bssid[1] = 0x4b; bssid[2] = 0x41;
  bssid[3] = 0x52; bssid[4] = 0x4d; bssid[5] = (uint8_t)channel;
}

// Parse a raw Probe Request MPDU (FC 0x0040) without Radiotap stripping.
// Returns 1 for a valid Probe Request with an SSID IE, 0 for another frame,
// -1 for a malformed Probe Request or information element length.
static int karmaParseProbeRequestMpdu(const uint8_t *frame, size_t length,
                                      struct KarmaProbeRequest *out) {
  if (!frame || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (length < 24) return 0;
  if (frame[0] != 0x40 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return 0;
  if (!unicastMac(frame + 10)) return -1;
  memcpy(out->requester, frame + 10, 6);
  memcpy(out->bssid, frame + 16, 6);
  out->seq = (uint16_t)(WPA_GET_LE16(frame + 22) >> 4);
  size_t p = 24;
  while (p < length) {
    if (length - p < 2) return -1;
    unsigned id = frame[p], n = frame[p + 1];
    if (n > length - p - 2) return -1;
    if (id == 0) {
      if (out->hasSsid || n > 32) return -1;
      out->hasSsid = true;
      out->ssidLen = (uint8_t)n;
      if (n) memcpy(out->ssid, frame + p + 2, n);
    } else if (id == 48) {
      if (n < 2 || out->hasRsn || n + 2 > sizeof(out->rsn)) return -1;
      memcpy(out->rsn, frame + p, n + 2);
      out->rsnLen = (uint16_t)(n + 2);
      out->hasRsn = true;
    }
    p += n + 2;
  }
  if (!out->hasSsid) return -1;
  out->wildcard = out->ssidLen == 0;
  return 1;
}

// Parse a Probe Request (FC 0x0040), optionally carrying a Radiotap header.
static int karmaParseProbeRequest(const uint8_t *frame, size_t length,
                                  struct KarmaProbeRequest *out) {
  if (!frame || !out) return -1;
  memset(out, 0, sizeof(*out));
  // Strip Radiotap only when the header fully validates (version 0, length,
  // present-field bitmap and field bounds). Raw MPDUs stay untouched.
  struct RadiotapTx rt;
  if (length >= 8 && frame[0] == 0 && parseRadiotapTx(frame, length, &rt)) {
    frame = rt.mpdu;
    length = rt.length;
  }
  return karmaParseProbeRequestMpdu(frame, length, out);
}

// Build a Probe Response MPDU (no FCS, no TX descriptor). IEs are emitted in
// ascending element order: SSID, Supported Rates, DS, TIM, RSN.
static size_t karmaBuildProbeResponse(const struct KarmaProbeResponseSpec *spec,
                                      uint8_t frame[512]) {
  if (!spec || !frame || spec->ssidLen > 32 || !unicastMac(spec->bssid) ||
      !unicastMac(spec->requester) || !spec->channel || spec->channel > 196)
    return 0;
  static const uint8_t rates24[8] = {0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108};
  static const uint8_t rates5[8] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108};
  memset(frame, 0, 512);
  frame[0] = 0x50; frame[1] = 0;
  memcpy(frame + 4, spec->requester, 6);
  memcpy(frame + 10, spec->bssid, 6);
  memcpy(frame + 16, spec->bssid, 6);
  WPA_PUT_LE16(frame + 22, (uint16_t)((spec->seq & 0x0fffu) << 4));
  WPA_PUT_LE16(frame + 32, 100);
  WPA_PUT_LE16(frame + 34, (uint16_t)(spec->privacy ? 0x0011 : 0x0001));
  size_t offset = 36;
  frame[offset++] = 0; frame[offset++] = spec->ssidLen;
  if (spec->ssidLen) memcpy(frame + offset, spec->ssid, spec->ssidLen);
  offset += spec->ssidLen;
  const uint8_t *rates = band24(spec->channel) ? rates24 : rates5;
  frame[offset++] = 1; frame[offset++] = 8;
  memcpy(frame + offset, rates, 8); offset += 8;
  frame[offset++] = 3; frame[offset++] = 1; frame[offset++] = spec->channel;
  if (spec->includeTim) {
    memcpy(frame + offset, karmaTimIe, sizeof(karmaTimIe));
    offset += sizeof(karmaTimIe);
  }
  if (spec->privacy && spec->includeRsn) {
    memcpy(frame + offset, karmaRsnIe, sizeof(karmaRsnIe));
    offset += sizeof(karmaRsnIe);
  }
  return offset;
}

static size_t karmaBuildBeacon(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                               uint8_t channel, bool privacy, uint16_t seq, uint8_t frame[512]) {
  if (!bssid || !ssid || ssidLen > 32 || !channel || !unicastMac(bssid)) return 0;
  static const uint8_t rates24[8] = {0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108};
  static const uint8_t rates5[8] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108};
  struct Beacon ap = {.channel = channel,
                      .capability = (uint16_t)(privacy ? 0x0011 : 0x0001),
                      .privacy = privacy, .open = !privacy, .rateCount = 8};
  memcpy(ap.rates, band24(channel) ? rates24 : rates5, 8);
  memcpy(ap.bssid, bssid, 6);
  ap.ssidLength = ssidLen;
  if (ssidLen) memcpy(ap.ssid, ssid, ssidLen);
  if (privacy) {
    memcpy(ap.rsn, karmaRsnIe, sizeof(karmaRsnIe));
    ap.rsnLength = sizeof(karmaRsnIe);
  }
  static const uint8_t zero[3] = {0};
  size_t length = apBeaconTimExOpts(frame, &ap, 0, zero, NULL, NULL, NULL);
  if (length >= 24) WPA_PUT_LE16(frame + 22, (uint16_t)((seq & 0x0fffu) << 4));
  return length;
}

static bool karmaChooseSsid(const struct KarmaProbeRequest *req,
                            const uint8_t *overrideSsid, uint8_t overrideLen,
                            uint8_t out[32], uint8_t *outLen) {
  if (!req || !out || !outLen) return false;
  if (overrideSsid && overrideLen) {
    if (overrideLen > 32) return false;
    memcpy(out, overrideSsid, overrideLen);
    *outLen = overrideLen;
    return true;
  }
  if (req->ssidLen == 0 || req->ssidLen > 32) return false;
  memcpy(out, req->ssid, req->ssidLen);
  *outLen = req->ssidLen;
  return true;
}

static void karmaStateInit(struct KarmaState *st, unsigned maxSsids, uint64_t rateLimitMs) {
  if (!st) return;
  memset(st, 0, sizeof(*st));
  if (!maxSsids || maxSsids > KARMA_MAX_SSIDS) maxSsids = 32;
  st->maxSsids = maxSsids;
  st->rateLimitMs = rateLimitMs;
}

static struct KarmaSeenSsid *karmaRecordSsid(struct KarmaState *st, const uint8_t *ssid,
                                             uint8_t ssidLen, uint64_t now) {
  if (!st || !ssid || ssidLen == 0 || ssidLen > 32) return NULL;
  for (unsigned i = 0; i < st->ssidCount; i++) {
    struct KarmaSeenSsid *s = &st->ssids[i];
    if (s->used && s->ssidLen == ssidLen && !memcmp(s->ssid, ssid, ssidLen)) {
      s->lastSeenMs = now;
      if (s->probes < UINT32_MAX) s->probes++;
      return s;
    }
  }
  if (st->ssidCount >= st->maxSsids || st->ssidCount >= KARMA_MAX_SSIDS) {
    st->ssidsDropped++;
    return NULL;
  }
  struct KarmaSeenSsid *s = &st->ssids[st->ssidCount++];
  s->used = true;
  memcpy(s->ssid, ssid, ssidLen);
  s->ssidLen = ssidLen;
  s->firstSeenMs = s->lastSeenMs = now;
  s->probes = 1;
  return s;
}

// Per (client, SSID) rate limit. A bounded 256-entry table; the oldest entry is
// evicted when full. ponytail: linear scan, fine for a lab responder.
static bool karmaRateAllowed(struct KarmaState *st, const uint8_t client[6],
                             const uint8_t *ssid, uint8_t ssidLen, uint64_t now) {
  if (!st || !client || !ssid || ssidLen == 0 || ssidLen > 32) return false;
  struct KarmaRateEntry *e = NULL;
  for (unsigned i = 0; i < st->rateCount; i++) {
    struct KarmaRateEntry *c = &st->rates[i];
    if (c->used && c->ssidLen == ssidLen && !memcmp(c->client, client, 6) &&
        !memcmp(c->ssid, ssid, ssidLen)) { e = c; break; }
  }
  if (!e) {
    if (st->rateCount < KARMA_MAX_RATE_ENTRIES) {
      e = &st->rates[st->rateCount++];
    } else {
      e = &st->rates[0];
      for (unsigned i = 1; i < st->rateCount; i++)
        if (st->rates[i].lastMs < e->lastMs) e = &st->rates[i];
    }
    e->used = true;
    memcpy(e->client, client, 6);
    memcpy(e->ssid, ssid, ssidLen);
    e->ssidLen = ssidLen;
    e->lastMs = now;
    return true;
  }
  if (st->rateLimitMs && now >= e->lastMs && now - e->lastMs < st->rateLimitMs) return false;
  e->lastMs = now;
  return true;
}

static void karmaPrintMac(const uint8_t mac[6]) {
  printf("%02x:%02x:%02x:%02x:%02x:%02x",
         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void karmaPrintSsid(const uint8_t *ssid, uint8_t ssidLen) {
  for (unsigned i = 0; i < ssidLen; i++) {
    unsigned c = ssid[i];
    if (c >= 32 && c < 127 && c != '"' && c != '\\') putchar((int)c);
    else printf("\\x%02x", c);
  }
}

static void karmaEmitProbeEvent(const struct KarmaProbeRequest *req, unsigned channel,
                                bool hasSignal, int8_t signalDbm) {
  if (jsonOutput) {
    fputs("{\"event\":\"karma_probe\",\"client\":\"", stdout);
    karmaPrintMac(req->requester);
    fputs("\",\"ssid\":", stdout);
    jsonPrintEscaped(req->ssid, req->ssidLen);
    printf(",\"wildcard\":%s,\"seq\":%u,\"channel\":%u,\"rssi_dbm\":",
           req->wildcard ? "true" : "false", req->seq, channel);
    if (hasSignal) printf("%d", signalDbm); else fputs("null", stdout);
    fputs("}\n", stdout);
    return;
  }
  fputs("karma probe: client=", stdout);
  karmaPrintMac(req->requester);
  fputs(" ssid=\"", stdout);
  karmaPrintSsid(req->ssid, req->ssidLen);
  printf("\" wildcard=%s seq=%u channel=%u", req->wildcard ? "yes" : "no", req->seq, channel);
  if (hasSignal) printf(" rssi=%ddBm", signalDbm);
  putchar('\n');
}

static void karmaEmitReplyEvent(const uint8_t requester[6], const uint8_t bssid[6],
                                const uint8_t *ssid, uint8_t ssidLen, unsigned channel,
                                uint16_t seq, size_t bytes) {
  if (jsonOutput) {
    fputs("{\"event\":\"karma_reply\",\"client\":\"", stdout);
    karmaPrintMac(requester);
    fputs("\",\"bssid\":\"", stdout);
    karmaPrintMac(bssid);
    fputs("\",\"ssid\":", stdout);
    jsonPrintEscaped(ssid, ssidLen);
    printf(",\"channel\":%u,\"seq\":%u,\"bytes\":%zu}\n", channel, seq, bytes);
    return;
  }
  fputs("karma reply: client=", stdout);
  karmaPrintMac(requester);
  fputs(" bssid=", stdout);
  karmaPrintMac(bssid);
  fputs(" ssid=\"", stdout);
  karmaPrintSsid(ssid, ssidLen);
  printf("\" channel=%u seq=%u bytes=%zu\n", channel, seq, bytes);
}

static int karmaRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                          const struct KarmaConfig *cfg) {
  if (!usb || !efuse || !cfg) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned channel = cfg->channel, width = 20;
  unsigned rate = cfg->rateSet ? cfg->rate : (band24(channel) ? 0u : 4u);
  if (!managedChannel(channel) || cfg->width != 20 || !validInjectionRate(channel, width, rate))
    return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t bssid[6];
  memcpy(bssid, cfg->bssid, 6);
  if (!unicastMac(bssid)) return LIBUSB_ERROR_INVALID_PARAM;
  const uint8_t *own = activeOwnMac(efuse);
  unsigned l1 = 0;
  int result = writeReg(usb, 0x522, 1, 0xff);
  if (!result) result = updateReg(usb, 0x100, 4, 0x30040, 0x40);
  if (!result) result = updateReg(usb, 0x680, 2, 0x0c, 0);
  if (!result) result = writeReg(usb, 0x610, 4, WPA_GET_LE32(own));
  if (!result) result = writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4));
  if (!result) result = writeReg(usb, 0x608, 4, 0x90003b2f);
  if (!result) result = writeReg(usb, 0x6a0, 2, 0xffff);
  if (!result) result = writeReg(usb, 0x6a2, 2, 0xffff);
  if (!result) result = writeReg(usb, 0x6a4, 2, 0xffff);
  if (!result) result = writeReg(usb, 0x423, 1, 0xff);
  if (!result) result = writeReg(usb, 0x428, 2, 0x100a);
  if (!result) result = writeReg(usb, 0x63a, 2, 0x100a);
  if (!result) result = writeReg(usb, 0x514, 4, 0x100a100a);
  if (!result) result = writeReg(usb, 0x42a, 2, 0x3030);
  if (!result) result = writeReg(usb, 0x508, 4, 0x005ea42b);
  if (!result) result = writeReg(usb, 0x55c, 1, 0x50);
  if (!result) result = writeReg(usb, 0x638, 1, 0x50);
  if (!result) result = writeReg(usb, 0x640, 1, 0x80);
  if (!result) result = writeReg(usb, 0x420, 1, 0x80);
  if (!result) result = writeReg(usb, 0x460, 4, 0x03087777);
  if (!result) result = writeReg(usb, 0x458, 4, 0xffffffff);
  if (!result) result = updateReg(usb, 0x4c7, 1, 0x80, 0x80);
  if (!result) result = writeReg(usb, 0x4ca, 2, 0x1f1f);
  if (!result) result = writeReg(usb, 0x4cc, 4, 0x0201ffff);
  if (!result) result = writeReg(usb, 0x512, 1, 0);
  if (!result) result = aggregateRx(usb);
  if (!result) result = writeReg(usb, 0x522, 1, 0xff);
  if (!result) result = setRadioChannelDir(usb, efuse, channel, width, 0, &l1);
  if (!result) result = programChannelTxPower(usb, efuse, channel, width, 0);
  if (!result) result = calibrateRadio(usb, channel, width);
  if (!result) forceDfsTxNotice(channel);
  if (!result) result = writeReg(usb, 0x51b, 1, band24(channel) ? 20 : 9);
  if (!result) result = updateReg(usb, 0x440, 4, 0xfffff, band24(channel) ? 0x15f : 0x150);
  if (!result) result = writeReg(usb, 0x522, 1, 0x6f);
  if (!result) result = rxStart(usb);
  if (result) {
    (void)afterCleanup(result, rxStop());
    (void)writeReg(usb, 0x522, 1, 0xff);
    return result;
  }
  if (jsonOutput) {
    fputs("karma started: channel=", stderr); fprintf(stderr, "%u", channel);
    fputs(" width=20 rate=", stderr); fprintf(stderr, "%u", rate);
    fputs(" bssid=", stderr);
    for (unsigned i = 0; i < 6; i++) fprintf(stderr, "%s%02x", i ? ":" : "", bssid[i]);
    fprintf(stderr, " duration=%s\n", cfg->seconds ? "bounded" : "unlimited");
  } else {
    printf("karma started: channel=%u width=20 rate=%u bssid=%02x:%02x:%02x:%02x:%02x:%02x duration=%s; probe responder\n",
           channel, rate, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
           cfg->seconds ? "bounded" : "unlimited");
    fflush(stdout);
  }
  static struct KarmaState st;
  karmaStateInit(&st, cfg->maxSsids, cfg->rateLimitMs);
  uint8_t *rxBuf = NULL, raw[512], txBuf[4096];
  uint64_t start = monotonicMs(), nextBeacon = start;
  if (start == UINT64_MAX) result = LIBUSB_ERROR_IO;
  if (!result && cfg->beacon) nextBeacon = start + (cfg->beaconIntervalMs ? cfg->beaconIntervalMs : 200);
  while (!result && !interrupted) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (cfg->seconds && now - start >= (uint64_t)cfg->seconds * 1000u) break;
    if (cfg->beacon && now >= nextBeacon) {
      for (unsigned i = 0; i < st.ssidCount; i++) {
        struct KarmaSeenSsid *s = &st.ssids[i];
        if (!s->used) continue;
        uint16_t seq = (uint16_t)(st.seq++ & 0x0fffu);
        size_t n = karmaBuildBeacon(bssid, s->ssid, s->ssidLen, (uint8_t)channel,
                                    cfg->privacy, seq, raw);
        if (!n) continue;
        size_t txLen = injectionFrame(txBuf, raw, n, channel, width, rate, 0);
        if (!txLen) continue;
        result = transmitFrame(usb, 0x09, txBuf, txLen);
        if (result) break;
        st.beacons++;
      }
      if (result) break;
      nextBeacon = now + (cfg->beaconIntervalMs ? cfg->beaconIntervalMs : 200);
    }
    int waitMs = 50;
    if (cfg->beacon) {
      uint64_t due = nextBeacon > now ? nextBeacon - now : 0;
      if (due < (uint64_t)waitMs) waitMs = (int)due;
    }
    int received = 0;
    result = rxRead(usb, &rxBuf, &received, -1, -1, waitMs);
    if (result == LIBUSB_ERROR_TIMEOUT) { result = 0; continue; }
    if (result < 0) break;
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    for (size_t offset = 0; offset + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(rxBuf + offset, (size_t)received - offset, &rx)) { st.malformed++; break; }
      offset += rx.consumed;
      if (rx.c2h || rx.bad || rx.crcError) continue;
      struct KarmaProbeRequest req;
      // APP_FCS keeps the 4-byte FCS in rx.frame; parse only the raw MPDU body (no Radiotap strip).
      size_t frameLen = rx.length > 4 ? rx.length - 4 : 0;
      int parsed = karmaParseProbeRequestMpdu(rx.frame, frameLen, &req);
      if (parsed < 0) { st.malformed++; continue; }
      if (parsed == 0) continue;
      st.probes++;
      uint64_t nowMs = monotonicMs();
      if (nowMs == UINT64_MAX) nowMs = now;
      uint8_t ssid[32], ssidLen = 0;
      if (!karmaChooseSsid(&req, cfg->hasSsidOverride ? cfg->ssidOverride : NULL,
                           cfg->hasSsidOverride ? cfg->ssidOverrideLen : 0, ssid, &ssidLen)) {
        karmaEmitProbeEvent(&req, channel, rx.hasSignal, rx.signalDbm);
        continue;
      }
      karmaEmitProbeEvent(&req, channel, rx.hasSignal, rx.signalDbm);
      // Once the SSID table reaches --max-ssids, unknown SSIDs are dropped:
      // no reply, no rate entry and no beacon; tracked SSIDs keep answering.
      if (!karmaRecordSsid(&st, ssid, ssidLen, nowMs)) continue;
      if (!karmaRateAllowed(&st, req.requester, ssid, ssidLen, nowMs)) {
        st.rateLimited++;
        continue;
      }
      uint16_t seq = (uint16_t)(st.seq++ & 0x0fffu);
      struct KarmaProbeResponseSpec spec = {
        .ssidLen = ssidLen, .channel = (uint8_t)channel, .seq = seq,
        .privacy = cfg->privacy, .includeRsn = cfg->privacy, .includeTim = false
      };
      memcpy(spec.bssid, bssid, 6);
      memcpy(spec.requester, req.requester, 6);
      memcpy(spec.ssid, ssid, ssidLen);
      size_t n = karmaBuildProbeResponse(&spec, raw);
      if (!n) { st.malformed++; continue; }
      size_t txLen = injectionFrame(txBuf, raw, n, channel, width, rate, 0);
      if (!txLen) continue;
      result = transmitFrame(usb, 0x09, txBuf, txLen);
      if (result) break;
      st.replies++;
      karmaEmitReplyEvent(req.requester, bssid, ssid, ssidLen, channel, seq, n);
      if (jsonOutput) fflush(stdout);
    }
  }
  result = afterCleanup(result, rxStop());
  result = afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
  fprintf(stderr, "karma summary: probes=%llu replies=%llu beacons=%llu ssids=%u ssids_dropped=%llu rate_limited=%llu malformed=%llu\n",
          (unsigned long long)st.probes, (unsigned long long)st.replies,
          (unsigned long long)st.beacons, st.ssidCount,
          (unsigned long long)st.ssidsDropped,
          (unsigned long long)st.rateLimited, (unsigned long long)st.malformed);
  return result;
}

// ---------------------------------------------------------------------------
// Lookalike AP clone parsing (pure helpers).

static bool responderParseBssidArg(const char *text, uint8_t out[6]) {
  if (!text || strlen(text) != 17 || !out) return false;
  uint8_t mac[6];
  if (hwaddr_aton(text, mac)) return false;
  if (!unicastMac(mac)) return false;
  memcpy(out, mac, 6);
  return true;
}

static bool responderApBssidAllowed(const uint8_t bssid[6], const uint8_t own[6]) {
  return bssid && unicastMac(bssid) && (!own || memcmp(bssid, own, 6) != 0);
}

static bool responderIsApCommand(const char *cmd) {
  return cmd && (!strcmp(cmd, "ap-local") || !strcmp(cmd, "ap-test") ||
                 !strcmp(cmd, "ap-share-test") || !strcmp(cmd, "p2p-go"));
}

static int responderParseBeaconFrame(const uint8_t *frame, size_t size,
                                     struct ResponderCloneInfo *out) {
  if (!frame || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (size < 36) return -1;
  if ((frame[0] != 0x80 && frame[0] != 0x50) || (frame[1] & 0xc7) != 0 ||
      (frame[22] & 15) != 0) return 0;
  if (!unicastMac(frame + 16)) return -1;
  uint16_t capability = WPA_GET_LE16(frame + 34);
  bool hasSsid = false;
  size_t p = 36;
  while (p < size) {
    if (size - p < 2) return -1;
    unsigned id = frame[p], n = frame[p + 1];
    if (n > size - p - 2) return -1;
    const uint8_t *body = frame + p + 2;
    if (id == 0) {
      if (hasSsid || n > 32) return -1;
      hasSsid = true;
      out->ssidLen = (uint8_t)n;
      if (n) memcpy(out->ssid, body, n);
    } else if (id == 3) {
      if (n != 1 || !body[0] || (out->channel && out->channel != body[0])) return -1;
      out->channel = body[0];
    } else if (id == 45) {
      if (n != 26 || out->htCapLen) return -1;
      memcpy(out->htCap, frame + p, 28);
      out->htCapLen = 28;
    } else if (id == 61) {
      if (n != 22 || out->htOpLen || !body[0] || (out->channel && out->channel != body[0])) return -1;
      memcpy(out->htOp, frame + p, 24);
      out->htOpLen = 24;
      out->channel = body[0];
    } else if (id == 48) {
      if (n < 2 || out->rsnLen || n + 2 > sizeof(out->rsn)) return -1;
      memcpy(out->rsn, frame + p, n + 2);
      out->rsnLen = (uint16_t)(n + 2);
    } else if (id == 191) {
      if (n != 12 || out->vhtCapLen) return -1;
      memcpy(out->vhtCap, frame + p, 14);
      out->vhtCapLen = 14;
    } else if (id == 192) {
      if (n != 5 || out->vhtOpLen) return -1;
      memcpy(out->vhtOp, frame + p, 7);
      out->vhtOpLen = 7;
    } else if (id == 221) {
      if (n >= 4 && !memcmp(body, "\x00\x50\xf2\x01", 4)) {
        if (out->wpaIeLen || n + 2 > sizeof(out->wpaIe)) return -1;
        memcpy(out->wpaIe, frame + p, n + 2);
        out->wpaIeLen = (uint16_t)(n + 2);
      }
    }
    p += n + 2;
  }
  if (!hasSsid) return -1;
  memcpy(out->bssid, frame + 16, 6);
  out->capability = capability;
  out->privacy = (capability & 0x0010) != 0;
  out->valid = true;
  return 1;
}

static uint32_t responderPcapRead32(const uint8_t *p, bool bigEndian) {
  return bigEndian ? WPA_GET_BE32(p) : WPA_GET_LE32(p);
}

// Parse the first Beacon or Probe Response in a libpcap file. Supports both
// byte orders and nanosecond magics, DLT 127 (Radiotap) and DLT 105 (raw
// 802.11). Returns 1 when found, 0 when no beacon was present, -1 on malformed
// or unsupported input.
static int responderParseBeaconPcap(const uint8_t *data, size_t size,
                                    struct ResponderCloneInfo *out) {
  if (!data || !out || size < 24) return -1;
  memset(out, 0, sizeof(*out));
  bool bigEndian;
  if (!memcmp(data, "\xd4\xc3\xb2\xa1", 4) || !memcmp(data, "\x4d\x3c\xb2\xa1", 4)) bigEndian = false;
  else if (!memcmp(data, "\xa1\xb2\xc3\xd4", 4) || !memcmp(data, "\xa1\xb2\x3c\x4d", 4)) bigEndian = true;
  else return -1;
  uint32_t linktype = responderPcapRead32(data + 20, bigEndian);
  if (linktype != 127u && linktype != 105u) return -1;
  size_t offset = 24;
  bool sawMalformed = false;
  while (offset + 16 <= size) {
    uint32_t incl = responderPcapRead32(data + offset + 8, bigEndian);
    if (incl > size - offset - 16) return -1;
    const uint8_t *packet = data + offset + 16;
    const uint8_t *mpdu = packet;
    size_t mpduLen = incl;
    bool ok = true;
    if (linktype == 127u) {
      struct RadiotapTx rt;
      if (!parseRadiotapTx(packet, incl, &rt)) ok = false;
      else { mpdu = rt.mpdu; mpduLen = rt.length; }
    }
    if (ok) {
      struct ResponderCloneInfo ci;
      int parsed = responderParseBeaconFrame(mpdu, mpduLen, &ci);
      // Some raw 802.11 captures keep the 4-byte FCS without a Radiotap flag.
      if (parsed < 0 && mpduLen >= 40) parsed = responderParseBeaconFrame(mpdu, mpduLen - 4, &ci);
      if (parsed == 1) { *out = ci; return 1; }
      if (parsed < 0) sawMalformed = true;
    } else {
      sawMalformed = true;
    }
    offset += 16u + incl;
  }
  if (offset != size) return -1;
  return sawMalformed ? -1 : 0;
}

static int responderParseCloneBytes(const uint8_t *data, size_t size,
                                    struct ResponderCloneInfo *out) {
  int pcap = responderParseBeaconPcap(data, size, out);
  if (pcap == 1) return 1;
  int frame = responderParseBeaconFrame(data, size, out);
  if (frame != 1 && size >= 40) frame = responderParseBeaconFrame(data, size - 4, out);
  if (frame == 1) return 1;
  return (pcap < 0 || frame < 0) ? -1 : 0;
}

static bool responderParseHex(const char *hex, uint8_t *out, size_t capacity, size_t *outLen) {
  if (!hex || !out || !outLen) return false;
  if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
  size_t used = 0;
  int high = -1;
  for (; *hex; hex++) {
    unsigned char c = (unsigned char)*hex;
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ':' || c == '-' || c == '_') continue;
    int value;
    if (c >= '0' && c <= '9') value = c - '0';
    else if (c >= 'a' && c <= 'f') value = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') value = c - 'A' + 10;
    else return false;
    if (high < 0) high = value;
    else {
      if (used >= capacity) return false;
      out[used++] = (uint8_t)((high << 4) | value);
      high = -1;
    }
  }
  if (high >= 0 || used == 0) return false;
  *outLen = used;
  return true;
}

static int responderLoadClonePcap(const char *path, struct ResponderCloneInfo *out,
                                  char *err, size_t errCap) {
  if (!path || !*path || !out) {
    if (err && errCap) snprintf(err, errCap, "clone: missing PCAP path");
    return -1;
  }
  // O_NOFOLLOW refuses symlinks; O_NONBLOCK prevents FIFO open from blocking.
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (err && errCap) snprintf(err, errCap, "clone: cannot open %s: %s", path, strerror(errno));
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
    close(fd);
    if (err && errCap) snprintf(err, errCap, "clone: %s is not a regular file of 1..4 MiB", path);
    return -1;
  }
  uint8_t *buffer = malloc((size_t)st.st_size);
  if (!buffer) {
    close(fd);
    if (err && errCap) snprintf(err, errCap, "clone: out of memory reading %s", path);
    return -1;
  }
  size_t total = 0;
  while (total < (size_t)st.st_size) {
    ssize_t got = read(fd, buffer + total, (size_t)st.st_size - total);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) break;
    total += (size_t)got;
  }
  close(fd);
  int parsed = total == (size_t)st.st_size ? responderParseCloneBytes(buffer, total, out) : -1;
  free(buffer);
  if (parsed != 1) {
    if (err && errCap)
      snprintf(err, errCap, parsed == 0 ? "clone: no Beacon/Probe Response in %s" :
               "clone: malformed or unsupported PCAP/beacon in %s", path);
    return -1;
  }
  return 0;
}

static int responderCloneSecurityFromRsn(const uint8_t *rsn, uint16_t rsnLen) {
  if (!rsn || !rsnLen) return RESPONDER_SEC_OPEN;
  struct wpa_ie_data sec;
  if (wpa_parse_wpa_ie_rsn(rsn, rsnLen, &sec)) return -1; // Fail closed on malformed RSN.
  const uint32_t supported = WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_OWE;
  if (!sec.key_mgmt || (sec.key_mgmt & ~supported)) return -1; // Unknown/enterprise/FT-only AKM.
  if (sec.key_mgmt & WPA_KEY_MGMT_SAE)
    return (sec.key_mgmt & WPA_KEY_MGMT_PSK) ? RESPONDER_SEC_WPA2_WPA3 : RESPONDER_SEC_WPA3_SAE;
  if (sec.key_mgmt & WPA_KEY_MGMT_PSK) return RESPONDER_SEC_WPA2_PSK;
  if (sec.key_mgmt & WPA_KEY_MGMT_OWE) return RESPONDER_SEC_OWE;
  return -1;
}

static int responderCloneSecurity(const struct ResponderCloneInfo *info) {
  if (!info) return -1;
  if (info->wpaIeLen) return -1; // Legacy WPA1 IE is not cloneable by the WPA2/3/OWE AP modes.
  return responderCloneSecurityFromRsn(info->rsn, info->rsnLen);
}

static const char *responderCloneSecurityName(int security) {
  switch (security) {
  case RESPONDER_SEC_OPEN: return "Open";
  case RESPONDER_SEC_WPA2_PSK: return "WPA2-PSK";
  case RESPONDER_SEC_WPA3_SAE: return "WPA3-SAE";
  case RESPONDER_SEC_WPA2_WPA3: return "WPA2/WPA3";
  case RESPONDER_SEC_OWE: return "OWE";
  default: return "Unsupported";
  }
}

static void responderApplyCloneInfo(struct ApConfig *cfg, const struct ResponderCloneInfo *info,
                                    bool useSsid, bool useBssid, bool useSecurity) {
  if (!cfg || !info) return;
  cfg->cloneActive = true;
  cfg->cloneUseSsid = useSsid;
  cfg->cloneUseBssid = useBssid;
  cfg->cloneUseSecurity = useSecurity;
  memcpy(cfg->cloneSsid, info->ssid, info->ssidLen);
  cfg->cloneSsidLen = info->ssidLen;
  memcpy(cfg->cloneBssid, info->bssid, 6);
  cfg->cloneChannel = info->channel;
  cfg->cloneCapability = info->capability;
  cfg->clonePrivacy = info->privacy;
  cfg->cloneRsnLen = info->rsnLen;
  if (info->rsnLen) memcpy(cfg->cloneRsn, info->rsn, info->rsnLen);
  cfg->cloneWpaIeLen = info->wpaIeLen;
  if (info->wpaIeLen) memcpy(cfg->cloneWpaIe, info->wpaIe, info->wpaIeLen);
  cfg->cloneHtCapLen = info->htCapLen;
  if (info->htCapLen) {
    memcpy(cfg->cloneHtCap, info->htCap, info->htCapLen);
    if (info->htCapLen == sizeof(cfg->cloneHtCap)) {
      // Keep only capability bits the RTL8821A AP path can honor (no RX LDPC/TX STBC).
      cfg->cloneHtCap[2] &= 0x6e;
      cfg->cloneHtCap[3] = 0;
    }
  }
  cfg->cloneHtOpLen = info->htOpLen;
  if (info->htOpLen) memcpy(cfg->cloneHtOp, info->htOp, info->htOpLen);
  cfg->cloneVhtCapLen = info->vhtCapLen;
  if (info->vhtCapLen) {
    memcpy(cfg->cloneVhtCap, info->vhtCap, info->vhtCapLen);
    if (info->vhtCapLen == sizeof(cfg->cloneVhtCap)) {
      // Mask cloned VHT capabilities to RTL8821A's 1SS subset: SGI80 + max A-MPDU only,
      // and force the 1SS RX/TX MCS maps (no RX LDPC, TX STBC, beamforming or 160 MHz).
      uint32_t vcap = WPA_GET_LE32(cfg->cloneVhtCap + 2) & 0x01800020u;
      WPA_PUT_LE32(cfg->cloneVhtCap + 2, vcap);
      static const uint8_t oneSsmcs[8] = {0xfe, 0xff, 0xb1, 0x01, 0xfe, 0xff, 0xb1, 0x01};
      memcpy(cfg->cloneVhtCap + 6, oneSsmcs, sizeof(oneSsmcs));
    }
  }
  cfg->cloneVhtOpLen = info->vhtOpLen;
  if (info->vhtOpLen) memcpy(cfg->cloneVhtOp, info->vhtOp, info->vhtOpLen);
  if (useSecurity) {
    int security = responderCloneSecurity(info);
    if (security < 0) { cfg->cloneUseSecurity = false; return; }
    if (security == RESPONDER_SEC_OPEN) {
      cfg->clonePrivacy = false;
      cfg->cloneCapability &= (uint16_t)~0x0010u;
    } else {
      cfg->clonePrivacy = true;
      cfg->cloneCapability |= 0x0010u;
    }
  }
}

static int responderFormatSummary(char *out, size_t capacity, const uint8_t bssid[6],
                                  const uint8_t *ssid, uint8_t ssidLen, unsigned channel,
                                  const char *security) {
  if (!out || !capacity || !bssid || !security) return -1;
  char text[160];
  size_t pos = 0;
  for (unsigned i = 0; i < ssidLen && i < 32 && pos + 5 < sizeof(text); i++) {
    unsigned c = ssid[i];
    if (c >= 32 && c < 127 && c != '"' && c != '\\') text[pos++] = (char)c;
    else pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "\\x%02x", c);
  }
  text[pos] = 0;
  return snprintf(out, capacity,
                  "lookalike: bssid=%02x:%02x:%02x:%02x:%02x:%02x ssid=\"%s\" channel=%u security=%s",
                  bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
                  text, channel, security);
}

static int karmaSelftest(void) {
  // Probe Request parse: directed SSID, wildcard, embedded NUL, Radiotap, malformed IE.
  uint8_t probe[96] = {0};
  probe[0] = 0x40;
  memset(probe + 4, 0xff, 6);
  const uint8_t client[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  memcpy(probe + 10, client, 6);
  memset(probe + 16, 0xff, 6);
  WPA_PUT_LE16(probe + 22, (uint16_t)(0x2a5u << 4));
  size_t p = 24;
  probe[p++] = 0; probe[p++] = 7; memcpy(probe + p, "HomeNet", 7); p += 7;
  probe[p++] = 1; probe[p++] = 1; probe[p++] = 0x82;
  struct KarmaProbeRequest req;
  if (karmaParseProbeRequest(probe, p, &req) != 1 || !req.hasSsid || req.wildcard ||
      req.ssidLen != 7 || memcmp(req.ssid, "HomeNet", 7) || req.seq != 0x2a5 ||
      memcmp(req.requester, client, 6)) return 1;
  // Wildcard SSID (zero-length IE).
  uint8_t wild[40] = {0};
  wild[0] = 0x40; memset(wild + 4, 0xff, 6); memcpy(wild + 10, client, 6);
  memset(wild + 16, 0xff, 6); wild[24] = 0; wild[25] = 0;
  if (karmaParseProbeRequest(wild, 26, &req) != 1 || !req.wildcard || req.ssidLen != 0) return 1;
  // Hidden/binary SSID: preserve bytes including an embedded NUL.
  uint8_t binary[40] = {0};
  binary[0] = 0x40; memset(binary + 4, 0xff, 6); memcpy(binary + 10, client, 6);
  memset(binary + 16, 0xff, 6);
  binary[24] = 0; binary[25] = 3; binary[26] = 0; binary[27] = 'x'; binary[28] = 0xff;
  if (karmaParseProbeRequest(binary, 29, &req) != 1 || req.wildcard ||
      req.ssidLen != 3 || req.ssid[0] != 0 || req.ssid[1] != 'x' || req.ssid[2] != 0xff) return 1;
  // Raw Probe Request with first byte 0x40 and a plausible length in bytes 2..3
  // must never be treated as Radiotap.
  uint8_t rawWithLen[64] = {0};
  memcpy(rawWithLen, probe, p);
  rawWithLen[2] = 8; rawWithLen[3] = 0;
  if (karmaParseProbeRequest(rawWithLen, p, &req) != 1 || req.ssidLen != 7 ||
      memcmp(req.ssid, "HomeNet", 7) || req.wildcard) return 1;
  // Radiotap-wrapped Probe Request (minimal header) accepted by karmaParseProbeRequest(),
  // ignored by raw-MPDU karmaParseProbeRequestMpdu().
  uint8_t rtProbe[128] = {0};
  rtProbe[0] = 0; rtProbe[2] = 8; memcpy(rtProbe + 8, probe, p);
  if (karmaParseProbeRequest(rtProbe, 8 + p, &req) != 1 || req.ssidLen != 7) return 1;
  if (karmaParseProbeRequestMpdu(rtProbe, 8 + p, &req) != 0) return 1;
  // Radiotap-wrapped Probe Request with FLAGS+RATE+CHANNEL present fields.
  uint8_t rtFull[160] = {0};
  rtFull[0] = 0; rtFull[2] = 14;
  WPA_PUT_LE32(rtFull + 4, 0x0eu); // bits 1,2,3: FLAGS, RATE, CHANNEL
  rtFull[8] = 0;                   // FLAGS: no FCS
  rtFull[9] = 12;                  // RATE: 6 Mbps
  WPA_PUT_LE16(rtFull + 10, 2437); // CHANNEL frequency
  WPA_PUT_LE16(rtFull + 12, 0x00a0);
  memcpy(rtFull + 14, probe, p);
  if (karmaParseProbeRequest(rtFull, 14 + p, &req) != 1 || req.ssidLen != 7 ||
      memcmp(req.ssid, "HomeNet", 7) || req.seq != 0x2a5) return 1;
  // A version-0 buffer with invalid present extension (not a valid Radiotap
  // header) is left as a raw MPDU and rejected as a non-Probe frame.
  uint8_t badRt[64] = {0};
  badRt[0] = 0; badRt[2] = 8;
  WPA_PUT_LE32(badRt + 4, 0x80000000u);
  if (karmaParseProbeRequest(badRt, 40, &req) != 0) return 1;
  // Malformed IE length (claims 20 bytes, only 2 remain) is rejected.
  uint8_t bad[40] = {0};
  bad[0] = 0x40; memset(bad + 4, 0xff, 6); memcpy(bad + 10, client, 6);
  memset(bad + 16, 0xff, 6); bad[24] = 0; bad[25] = 20; bad[26] = 'A'; bad[27] = 'B';
  if (karmaParseProbeRequest(bad, 28, &req) != -1) return 1;
  // SSID longer than 32 is rejected; non-probe and truncated frames return 0.
  uint8_t longSsid[40] = {0};
  longSsid[0] = 0x40; memset(longSsid + 4, 0xff, 6); memcpy(longSsid + 10, client, 6);
  memset(longSsid + 16, 0xff, 6); longSsid[24] = 0; longSsid[25] = 33;
  if (karmaParseProbeRequest(longSsid, 26, &req) != -1) return 1;
  probe[0] = 0x80;
  if (karmaParseProbeRequest(probe, p, &req) != 0) return 1;
  if (karmaParseProbeRequest(probe, 12, &req) != 0) return 1;

  // Probe Response bytes: addresses, sequence, capability, canonical IE order.
  uint8_t response[512];
  const uint8_t bssid[6] = {0x02, 0x4b, 0x41, 0x52, 0x4d, 0x06};
  struct KarmaProbeResponseSpec spec = {.ssidLen = 7, .channel = 6, .seq = 0x123,
                                        .privacy = true, .includeRsn = true, .includeTim = true};
  memcpy(spec.bssid, bssid, 6);
  memcpy(spec.requester, client, 6);
  memcpy(spec.ssid, "HomeNet", 7);
  size_t n = karmaBuildProbeResponse(&spec, response);
  if (!n || response[0] != 0x50 || response[1] != 0 || memcmp(response + 4, client, 6) ||
      memcmp(response + 10, bssid, 6) || memcmp(response + 16, bssid, 6) ||
      WPA_GET_LE16(response + 22) != (uint16_t)(0x123u << 4) ||
      WPA_GET_LE16(response + 32) != 100 || WPA_GET_LE16(response + 34) != 0x0011) return 1;
  // Exact byte-for-byte IE stream in canonical ascending order:
  // SSID(0), Supported Rates(1), DS(3), TIM(5), RSN(48).
  static const uint8_t expectedIes[] = {
    0, 7, 'H', 'o', 'm', 'e', 'N', 'e', 't',
    1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108,
    3, 1, 6,
    5, 4, 0, 1, 0, 0,
    48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0
  };
  if (n != 36 + sizeof(expectedIes) || memcmp(response + 36, expectedIes, sizeof(expectedIes)))
    return 1;
  if (memcmp(response + 36 + 9 + 10 + 3, karmaTimIe, sizeof(karmaTimIe)) != 0)
    return 1;
  // Include-TIM-off variant omits only the TIM IE.
  struct KarmaProbeResponseSpec noTimSpec = spec;
  noTimSpec.includeTim = false;
  n = karmaBuildProbeResponse(&noTimSpec, response);
  static const uint8_t expectedNoTim[] = {
    0, 7, 'H', 'o', 'm', 'e', 'N', 'e', 't',
    1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108,
    3, 1, 6,
    48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0
  };
  if (n != 36 + sizeof(expectedNoTim) || memcmp(response + 36, expectedNoTim, sizeof(expectedNoTim)))
    return 1;
  // Open variant has no RSN and capability 0x0001.
  struct KarmaProbeResponseSpec openSpec = spec;
  openSpec.privacy = false; openSpec.includeRsn = false;
  n = karmaBuildProbeResponse(&openSpec, response);
  if (!n || WPA_GET_LE16(response + 34) != 0x0001) return 1;
  for (size_t off = 36; off < n; off += 2 + response[off + 1])
    if (response[off] == 48) return 1;
  if (n != 36 + 9 + 10 + 3 + 6) return 1;

  // --ssid override / wildcard policy.
  uint8_t chosen[32], chosenLen = 0;
  const uint8_t overrideSsid[] = "Override";
  probe[0] = 0x40;
  if (karmaParseProbeRequest(probe, p, &req) != 1) return 1;
  if (!karmaChooseSsid(&req, overrideSsid, 8, chosen, &chosenLen) || chosenLen != 8 ||
      memcmp(chosen, "Override", 8)) return 1;
  struct KarmaProbeRequest wildReq = req;
  wildReq.ssidLen = 0; wildReq.wildcard = true;
  if (karmaChooseSsid(&wildReq, NULL, 0, chosen, &chosenLen)) return 1;
  if (!karmaChooseSsid(&wildReq, overrideSsid, 8, chosen, &chosenLen) || chosenLen != 8) return 1;
  if (!karmaChooseSsid(&req, NULL, 0, chosen, &chosenLen) || chosenLen != 7 ||
      memcmp(chosen, "HomeNet", 7)) return 1;

  // Dedupe / max-ssids bound and per (client, SSID) rate limit.
  struct KarmaState st;
  karmaStateInit(&st, 2, 1000);
  if (!karmaRecordSsid(&st, (const uint8_t *)"A", 1, 100) ||
      !karmaRecordSsid(&st, (const uint8_t *)"B", 1, 100) ||
      karmaRecordSsid(&st, (const uint8_t *)"C", 1, 100) || st.ssidCount != 2 ||
      st.ssidsDropped != 1) return 1;
  if (!karmaRecordSsid(&st, (const uint8_t *)"A", 1, 200) || st.ssidCount != 2 ||
      st.ssidsDropped != 1) return 1;
  if (karmaRecordSsid(&st, (const uint8_t *)"D", 1, 200) || st.ssidCount != 2 ||
      st.ssidsDropped != 2) return 1;
  uint8_t otherClient[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x66};
  if (!karmaRateAllowed(&st, client, (const uint8_t *)"A", 1, 100)) return 1;
  if (karmaRateAllowed(&st, client, (const uint8_t *)"A", 1, 599)) return 1;
  if (!karmaRateAllowed(&st, client, (const uint8_t *)"A", 1, 1100)) return 1;
  if (!karmaRateAllowed(&st, otherClient, (const uint8_t *)"A", 1, 599)) return 1;
  if (!karmaRateAllowed(&st, client, (const uint8_t *)"B", 1, 599)) return 1;
  if (karmaRateAllowed(&st, otherClient, (const uint8_t *)"A", 1, 1100)) return 1;

  // Default synthetic BSSID is locally administered and channel-derived.
  uint8_t defBssid[6];
  karmaDefaultBssid(6, defBssid);
  if ((defBssid[0] & 0x03) != 0x02 || defBssid[5] != 6 || !unicastMac(defBssid)) return 1;
  // Beacon builder emits a valid beacon for a seen SSID.
  n = karmaBuildBeacon(defBssid, (const uint8_t *)"HomeNet", 7, 6, false, 9, response);
  if (!n || response[0] != 0x80 || memcmp(response + 10, defBssid, 6) ||
      WPA_GET_LE16(response + 22) != (uint16_t)(9u << 4) ||
      WPA_GET_LE16(response + 34) != 0x0001) return 1;
  puts("PASS: karma probe parser, canonical probe-response IEs, override, max-ssids drop and rate-limit state");
  return 0;
}

static int responderSelftest(void) {
  if (karmaSelftest()) return 1;
  // Synthetic Beacon MPDU with SSID, rates, DS, RSN, HT and VHT IEs.
  uint8_t beacon[256] = {0};
  const uint8_t bssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  beacon[0] = 0x80;
  memset(beacon + 4, 0xff, 6);
  memcpy(beacon + 10, bssid, 6);
  memcpy(beacon + 16, bssid, 6);
  WPA_PUT_LE16(beacon + 22, (uint16_t)(0x321u << 4));
  WPA_PUT_LE16(beacon + 32, 100);
  WPA_PUT_LE16(beacon + 34, 0x0411);
  size_t p = 36;
  beacon[p++] = 0; beacon[p++] = 8; memcpy(beacon + p, "CloneNet", 8); p += 8;
  static const uint8_t rates[8] = {0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108};
  beacon[p++] = 1; beacon[p++] = 8; memcpy(beacon + p, rates, 8); p += 8;
  beacon[p++] = 3; beacon[p++] = 1; beacon[p++] = 6;
  memcpy(beacon + p, karmaRsnIe, sizeof(karmaRsnIe)); p += sizeof(karmaRsnIe);
  uint8_t htCap[28] = {45, 26, 0x2c, 0x00, 0x1f, 0xff};
  memcpy(beacon + p, htCap, sizeof(htCap)); p += sizeof(htCap);
  uint8_t htOp[24] = {61, 22, 6, 0, 0, 0};
  memcpy(beacon + p, htOp, sizeof(htOp)); p += sizeof(htOp);
  uint8_t vhtCap[14] = {191, 12, 0x20, 0x00, 0x80, 0x01, 0xfe, 0xff, 0xb1, 0x01, 0xfe, 0xff, 0xb1, 0x01};
  memcpy(beacon + p, vhtCap, sizeof(vhtCap)); p += sizeof(vhtCap);
  uint8_t vhtOp[7] = {192, 5, 1, 36, 0, 0xfc, 0xff};
  memcpy(beacon + p, vhtOp, sizeof(vhtOp)); p += sizeof(vhtOp);

  // Build a little-endian DLT 127 PCAP with a FLAGS+FCS Radiotap header.
  uint8_t pcap[512] = {0};
  WPA_PUT_LE32(pcap, 0xa1b2c3d4u);
  WPA_PUT_LE16(pcap + 4, 2); WPA_PUT_LE16(pcap + 6, 4);
  WPA_PUT_LE32(pcap + 16, 65535); WPA_PUT_LE32(pcap + 20, 127);
  uint8_t rt[22] = {0};
  rt[2] = sizeof(rt);
  WPA_PUT_LE32(rt + 4, (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3)); // TSFT+FLAGS+RATE+CHANNEL
  rt[16] = 0x10; // FLAGS: FCS present
  rt[17] = 12;   // RATE: 6 Mbps
  WPA_PUT_LE16(rt + 18, 2437); // CHANNEL frequency
  size_t packetLen = sizeof(rt) + p + 4;
  WPA_PUT_LE32(pcap + 32, (uint32_t)packetLen);
  WPA_PUT_LE32(pcap + 36, (uint32_t)packetLen);
  memcpy(pcap + 40, rt, sizeof(rt));
  memcpy(pcap + 40 + sizeof(rt), beacon, p);
  size_t pcapLen = 40 + packetLen;
  struct ResponderCloneInfo info;
  if (responderParseBeaconPcap(pcap, pcapLen, &info) != 1 || !info.valid ||
      memcmp(info.bssid, bssid, 6) || info.ssidLen != 8 || memcmp(info.ssid, "CloneNet", 8) ||
      info.channel != 6 || info.capability != 0x0411 || !info.privacy ||
      info.rsnLen != sizeof(karmaRsnIe) || memcmp(info.rsn, karmaRsnIe, sizeof(karmaRsnIe)) ||
      info.htCapLen != 28 || info.htOpLen != 24 || info.vhtCapLen != 14 || info.vhtOpLen != 7) return 1;
  if (responderCloneSecurity(&info) != RESPONDER_SEC_WPA2_PSK) return 1;

  // PCAP file loader: regular heap-bounded file accepted; symlink, FIFO and
  // oversized files refused without blocking.
  {
    char tmpl[] = "/tmp/t2u-clone-pcap-XXXXXX";
    char err[160];
    int tfd = mkstemp(tmpl);
    if (tfd < 0) return 1;
    size_t wrote = 0;
    bool writeOk = true;
    while (wrote < pcapLen) {
      ssize_t w = write(tfd, pcap + wrote, pcapLen - wrote);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { writeOk = false; break; }
      wrote += (size_t)w;
    }
    if (close(tfd) || !writeOk) { unlink(tmpl); return 1; }
    bool ok = true;
    struct ResponderCloneInfo loaded;
    if (responderLoadClonePcap(tmpl, &loaded, err, sizeof(err)) != 0 ||
        !loaded.valid || loaded.ssidLen != 8 || memcmp(loaded.ssid, "CloneNet", 8)) ok = false;
    char linkPath[96];
    snprintf(linkPath, sizeof(linkPath), "%s.link", tmpl);
    if (ok && symlink(tmpl, linkPath) == 0) {
      if (responderLoadClonePcap(linkPath, &loaded, err, sizeof(err)) != -1) ok = false;
      unlink(linkPath);
    } else if (ok) {
      ok = false;
    }
    char fifoPath[96];
    snprintf(fifoPath, sizeof(fifoPath), "%s.fifo", tmpl);
    if (ok && mkfifo(fifoPath, 0600) == 0) {
      if (responderLoadClonePcap(fifoPath, &loaded, err, sizeof(err)) != -1) ok = false;
      unlink(fifoPath);
    } else if (ok) {
      ok = false;
    }
    if (ok) {
      tfd = open(tmpl, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
      if (tfd < 0 || ftruncate(tfd, 4 * 1024 * 1024 + 1)) {
        if (tfd >= 0) close(tfd);
        ok = false;
      } else if (close(tfd)) {
        ok = false;
      } else if (responderLoadClonePcap(tmpl, &loaded, err, sizeof(err)) != -1) {
        ok = false;
      }
    }
    unlink(tmpl);
    if (!ok) return 1;
  }

  // Big-endian DLT 105 raw 802.11 PCAP.
  uint8_t bePcap[512] = {0};
  WPA_PUT_BE32(bePcap, 0xa1b2c3d4u);
  WPA_PUT_BE16(bePcap + 4, 2); WPA_PUT_BE16(bePcap + 6, 4);
  WPA_PUT_BE32(bePcap + 16, 65535); WPA_PUT_BE32(bePcap + 20, 105);
  WPA_PUT_BE32(bePcap + 32, (uint32_t)p); WPA_PUT_BE32(bePcap + 36, (uint32_t)p);
  memcpy(bePcap + 40, beacon, p);
  struct ResponderCloneInfo infoBe;
  if (responderParseBeaconPcap(bePcap, 40 + p, &infoBe) != 1 ||
      memcmp(infoBe.bssid, bssid, 6) || infoBe.ssidLen != 8 || infoBe.channel != 6) return 1;
  // Raw frame clone path (--clone-hex).
  if (responderParseCloneBytes(beacon, p, &infoBe) != 1 || infoBe.ssidLen != 8) return 1;
  // Probe Response (FC 0x0050) is also a valid clone source.
  uint8_t probeResp[256];
  memcpy(probeResp, beacon, p);
  probeResp[0] = 0x50;
  if (responderParseBeaconFrame(probeResp, p, &infoBe) != 1 || infoBe.channel != 6) return 1;
  // Malformed/truncated PCAP and beacon lengths are rejected.
  if (responderParseBeaconPcap(pcap, pcapLen - 3, &info) != -1) return 1;
  uint8_t badMagic[64];
  memset(badMagic, 0, sizeof(badMagic));
  if (responderParseBeaconPcap(badMagic, sizeof(badMagic), &info) != -1) return 1;
  if (responderParseBeaconFrame(beacon, p - 2, &info) != -1) return 1;
  uint8_t badIe[256];
  memcpy(badIe, beacon, p);
  badIe[37] = 40; // SSID length larger than the 32-byte limit.
  if (responderParseBeaconFrame(badIe, p, &info) != -1) return 1;
  // The malformed probes above reset info; restore the valid parsed clone.
  if (responderParseBeaconPcap(pcap, pcapLen, &info) != 1) return 1;

  // Security mapping: SAE, PSK+SAE, OWE, no RSN -> open.
  struct ResponderCloneInfo secInfo = info;
  uint8_t rsnSae[22];
  memcpy(rsnSae, karmaRsnIe, sizeof(rsnSae)); rsnSae[19] = 8; // AKM 00:0f:ac:08 (SAE)
  memcpy(secInfo.rsn, rsnSae, sizeof(rsnSae)); secInfo.rsnLen = sizeof(rsnSae);
  if (responderCloneSecurity(&secInfo) != RESPONDER_SEC_WPA3_SAE) return 1;
  uint8_t rsnBoth[26] = {48, 24, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 2, 0,
                         0, 15, 172, 2, 0, 15, 172, 8, 0, 0};
  memcpy(secInfo.rsn, rsnBoth, sizeof(rsnBoth)); secInfo.rsnLen = sizeof(rsnBoth);
  if (responderCloneSecurity(&secInfo) != RESPONDER_SEC_WPA2_WPA3) return 1;
  uint8_t rsnOwe[22];
  memcpy(rsnOwe, karmaRsnIe, sizeof(rsnOwe)); rsnOwe[19] = 18; // OWE
  memcpy(secInfo.rsn, rsnOwe, sizeof(rsnOwe)); secInfo.rsnLen = sizeof(rsnOwe);
  if (responderCloneSecurity(&secInfo) != RESPONDER_SEC_OWE) return 1;
  secInfo.rsnLen = 0;
  if (responderCloneSecurity(&secInfo) != RESPONDER_SEC_OPEN) return 1;
  secInfo.rsnLen = 0; secInfo.wpaIeLen = 8;
  if (responderCloneSecurity(&secInfo) != -1) return 1; // Legacy WPA1 IE fails closed, never Open.
  secInfo.wpaIeLen = 0;

  // Clone mapping into ApConfig.
  struct ApConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  responderApplyCloneInfo(&cfg, &info, true, true, true);
  if (!cfg.cloneActive || !cfg.cloneUseSsid || !cfg.cloneUseBssid || !cfg.cloneUseSecurity ||
      memcmp(cfg.cloneBssid, bssid, 6) || cfg.cloneSsidLen != 8 ||
      memcmp(cfg.cloneSsid, "CloneNet", 8) || cfg.cloneChannel != 6 ||
      cfg.cloneRsnLen != sizeof(karmaRsnIe) || cfg.cloneHtCapLen != 28 ||
      cfg.cloneHtOpLen != 24 || cfg.cloneVhtCapLen != 14 || cfg.cloneVhtOpLen != 7 ||
      !cfg.clonePrivacy || !(cfg.cloneCapability & 0x0010)) return 1;
  struct ResponderCloneInfo openInfo = info;
  openInfo.rsnLen = 0; openInfo.privacy = false; openInfo.capability = 0x0401;
  memset(&cfg, 0, sizeof(cfg));
  responderApplyCloneInfo(&cfg, &openInfo, true, true, true);
  if (cfg.cloneRsnLen || cfg.clonePrivacy || (cfg.cloneCapability & 0x0010)) return 1;
  memset(&cfg, 0, sizeof(cfg));
  responderApplyCloneInfo(&cfg, &info, true, false, false);
  if (cfg.cloneUseBssid || cfg.cloneUseSecurity || !cfg.cloneUseSsid) return 1;

  // Cloned IEs appear in a real AP beacon body (capability, RSN, HT, VHT).
  struct ApConfig savedCfg = apCfg;
  memset(&apCfg, 0, sizeof(apCfg));
  apCfg.width = 20;
  responderApplyCloneInfo(&apCfg, &info, true, true, true);
  struct Beacon cloneBeacon = {.channel = 6, .capability = apCfg.cloneCapability,
                               .privacy = apCfg.clonePrivacy, .open = false, .rateCount = 8};
  memcpy(cloneBeacon.rates, rates, 8);
  memcpy(cloneBeacon.bssid, apCfg.cloneBssid, 6);
  memcpy(cloneBeacon.ssid, apCfg.cloneSsid, apCfg.cloneSsidLen);
  cloneBeacon.ssidLength = apCfg.cloneSsidLen;
  memcpy(cloneBeacon.rsn, apCfg.cloneRsn, apCfg.cloneRsnLen);
  cloneBeacon.rsnLength = apCfg.cloneRsnLen;
  uint8_t cloneFrame[512];
  static const uint8_t zero[3] = {0};
  size_t cloneLen = apBeaconTimExOpts(cloneFrame, &cloneBeacon, 0, zero, NULL, NULL, NULL);
  bool sawRsn = false, sawHtCap = false, sawHtOp = false, sawVhtCap = false, sawVhtOp = false;
  if (!cloneLen || WPA_GET_LE16(cloneFrame + 34) != apCfg.cloneCapability) {
    apCfg = savedCfg; return 1;
  }
  for (size_t off = 36; off + 2 <= cloneLen; off += 2 + cloneFrame[off + 1]) {
    unsigned id = cloneFrame[off], n = cloneFrame[off + 1];
    if (id == 48 && n + 2 == apCfg.cloneRsnLen && !memcmp(cloneFrame + off, apCfg.cloneRsn, n + 2)) sawRsn = true;
    else if (id == 45 && n + 2 == apCfg.cloneHtCapLen && !memcmp(cloneFrame + off, apCfg.cloneHtCap, n + 2)) sawHtCap = true;
    else if (id == 61 && n + 2 == apCfg.cloneHtOpLen && !memcmp(cloneFrame + off, apCfg.cloneHtOp, n + 2)) sawHtOp = true;
    else if (id == 191 && n + 2 == apCfg.cloneVhtCapLen && !memcmp(cloneFrame + off, apCfg.cloneVhtCap, n + 2)) sawVhtCap = true;
    else if (id == 192 && n + 2 == apCfg.cloneVhtOpLen && !memcmp(cloneFrame + off, apCfg.cloneVhtOp, n + 2)) sawVhtOp = true;
  }
  apCfg = savedCfg;
  if (!sawRsn || !sawHtCap || !sawHtOp || !sawVhtCap || !sawVhtOp) return 1;

  // --ap-bssid parsing/validation and own-MAC conflict check.
  uint8_t parsedBssid[6];
  if (!responderParseBssidArg("02:11:22:33:44:55", parsedBssid) ||
      parsedBssid[0] != 0x02 || parsedBssid[5] != 0x55) return 1;
  if (responderParseBssidArg("01:11:22:33:44:55", parsedBssid)) return 1; // multicast
  if (responderParseBssidArg("00:00:00:00:00:00", parsedBssid)) return 1; // zero
  if (responderParseBssidArg("02:11:22:33:44", parsedBssid)) return 1;
  if (responderParseBssidArg("02:11:22:33:44:zz", parsedBssid)) return 1;
  if (responderParseBssidArg(NULL, parsedBssid)) return 1;
  const uint8_t own[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x66};
  if (!responderApBssidAllowed(parsedBssid, own)) return 1;
  if (responderApBssidAllowed(own, own)) return 1;
  if (responderApBssidAllowed((const uint8_t[6]){0x01, 1, 2, 3, 4, 5}, own)) return 1;
  // Hex parser accepts separators and rejects odd/non-hex input.
  uint8_t hexOut[300];
  size_t hexLen = 0;
  if (!responderParseHex("80 00 00 00:ff", hexOut, sizeof(hexOut), &hexLen) ||
      hexLen != 5 || hexOut[0] != 0x80 || hexOut[4] != 0xff) return 1;
  if (responderParseHex("800", hexOut, sizeof(hexOut), &hexLen)) return 1;
  if (responderParseHex("zz", hexOut, sizeof(hexOut), &hexLen)) return 1;

  // Lookalike summary text.
  char summary[256];
  if (responderFormatSummary(summary, sizeof(summary), bssid, (const uint8_t *)"CloneNet", 8,
                             6, responderCloneSecurityName(RESPONDER_SEC_WPA2_PSK)) <= 0 ||
      !strstr(summary, "bssid=02:aa:bb:cc:dd:ee") ||
      !strstr(summary, "ssid=\"CloneNet\"") || !strstr(summary, "channel=6") ||
      !strstr(summary, "security=WPA2-PSK")) return 1;
  puts("PASS: responder PCAP/hex clone parser, security mapping, AP BSSID validation and summary");
  return 0;
}

#endif // T2U_RESPONDER_H
