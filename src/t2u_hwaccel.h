#if !defined(T2U_HWACCEL_RADIO) && !defined(T2U_HWACCEL_CORE_H)
#define T2U_HWACCEL_CORE_H

// Hardware AES/CCMP Security CAM offload, USB TX packet aggregation, and async TX ring
// for RTL8821AU/RTL8811AU (matching references/rtw88/{sec.c,sec.h,usb.c,rtw88xxa.c}).

struct HwCryptoConfig {
  bool enabled;
};
static struct HwCryptoConfig hwCryptoCfg;

// RTL8821AU HW CAM decrypts protected unicast management frames with a data-frame nonce,
// causing ICV_ERR and dropping SA Query/Deauth/ADDBA/CSA/BTM on PMF sessions.
static bool hwCryptoSessionAllowed(const struct WpaSession *w) {
  return w && !w->open && !w->wpa1 && !w->wep &&
         !w->pmfActive && !(w->ap && w->ap->selectedMfp);
}

enum {
  CAM_TYPE_AES = 4,
  TX_AGG_MAX_NUM = 6,
  TX_AGG_MAX_BYTES = 20480,
  TX_ASYNC_SLOTS = 8
};

struct TxAggBatch {
  uint8_t buf[TX_AGG_MAX_BYTES];
  size_t len;
  unsigned count;
};

static void txAggReset(struct TxAggBatch *b) {
  b->len = 0;
  b->count = 0;
}

// Pack up to 6 same-endpoint TX packets (40B desc + MPDU) into one <=20480B USB transfer,
// with 8-byte zero alignment before each subsequent sub-packet (rtw_usb_tx_agg_skb).
static bool txAggAppend(struct TxAggBatch *b, const uint8_t *pkt, size_t pktLen) {
  if (!b || !pkt || pktLen < 40 || pktLen > 4096 || b->count >= TX_AGG_MAX_NUM)
    return false;
  size_t pad = b->count ? ((8u - (b->len & 7u)) & 7u) : 0u;
  if (b->len + pad + pktLen > TX_AGG_MAX_BYTES) return false;
  if (pad) memset(b->buf + b->len, 0, pad);
  memcpy(b->buf + b->len + pad, pkt, pktLen);
  b->len += pad + pktLen;
  b->count++;
  return true;
}

// Finalize USB TX aggregate: set W7_DMA_TXAGG_NUM (byte 31) and recompute txChecksum
// on the FIRST descriptor only (sub-packet descriptors 2..N stay untouched).
static size_t txAggFinalize(struct TxAggBatch *b) {
  if (!b || !b->count || b->len < 40) return 0;
  if (b->count > 1) {
    b->buf[31] = (uint8_t)b->count;
    txChecksum(b->buf);
  }
  return b->len;
}

// Encode the 8x32-bit RTL8821A Security CAM entry words (references/rtw88/sec.c).
// Word 0 holds CAM_VALID (BIT 15), key_id, type=AES(4), group flag, and mac[0..1].
static void camBuildWords(const uint8_t mac[6], unsigned keyId, bool group,
                          const uint8_t key[16], uint32_t words[8]) {
  words[0] = (keyId & 3u) | ((uint32_t)CAM_TYPE_AES << 2) |
             (group ? (1u << 6) : 0u) | (1u << 15) |
             ((uint32_t)mac[0] << 16) | ((uint32_t)mac[1] << 24);
  words[1] = WPA_GET_LE32(mac + 2);
  for (unsigned i = 0; i < 4; i++) words[2 + i] = WPA_GET_LE32(key + i * 4);
  words[6] = 0;
  words[7] = 0;
}

// Validate IV, key slot, and 48-bit monotonic PN replay window for a hardware-decrypted
// CCMP data MPDU (RX descriptor SWDEC=0, ENC_TYPE=4, ICV_ERR=0).
// When appMic==false (RCR BIT_APP_MIC=0), hardware has already stripped the 8-byte MIC.
static size_t ccmpHwDecrypt(struct WpaSession *w, const uint8_t *frame, size_t length,
                            bool appMic, uint8_t plain[4096]) {
  if (!w || !frame || !plain || (frame[1] & 0x47) != 0x42) return 0;
  bool group = (frame[4] & 1) != 0;
  if ((!group && memcmp(frame + 4, w->own, 6)) || memcmp(frame + 10, w->ap->bssid, 6) ||
      (!group && !memcmp(frame + 16, w->own, 6)))
    return 0;
  size_t header = dataHeaderLength(frame, length);
  size_t trailer = appMic ? 20u : 12u; // 8B IV + [8B MIC] + 4B FCS
  if (!header || length <= header + trailer) return 0;
  const uint8_t *iv = frame + header;
  if (iv[2] || (iv[3] & 0x3f) != 0x20) return 0;
  unsigned keyId = iv[3] >> 6;
  if (!group && keyId != 0) return 0;
  unsigned slot = group ? keyId : 4u;
  if (!w->keySet[slot]) return 0;
  unsigned tid = frame[0] == 0x88 ? (frame[24] & 15u) : 16u;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  if (pn <= w->rxPn[slot][tid]) return 0;
  size_t size = length - header - trailer;
  if (!size || size > 4096) return 0;
  w->rxPn[slot][tid] = pn;
  if (!group) forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
  memcpy(plain, iv + 8, size);
  return size;
}

static int hwAccelSelftest(void) {
#define HW_CHECK(cond) do { if (!(cond)) { fprintf(stderr, "hwAccelSelftest failed: %s\n", #cond); return 1; } } while (0)
  // 1. Security CAM word layout for GTK (slot 1, group=1) and PTK (slot 4, group=0).
  const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  const uint8_t peer[6]  = {0x12,0x34,0x56,0x78,0x9a,0xbc};
  const uint8_t key[16]  = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
                            0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10};
  uint32_t wGtk[8], wPtk[8];
  camBuildWords(bcast, 1, true, key, wGtk);
  HW_CHECK(wGtk[0] == (1u | (4u << 2) | (1u << 6) | (1u << 15) | 0xffff0000u));
  HW_CHECK(wGtk[1] == 0xffffffffu && wGtk[2] == 0x04030201u && wGtk[5] == 0x100f0e0du);
  HW_CHECK(wGtk[6] == 0 && wGtk[7] == 0);
  camBuildWords(peer, 0, false, key, wPtk);
  HW_CHECK(wPtk[0] == ((4u << 2) | (1u << 15) | (0x12u << 16) | (0x34u << 24)));
  HW_CHECK(wPtk[1] == 0xbc9a7856u && wPtk[3] == 0x08070605u);

  // 2. HW TX offload descriptor (W1_SEC_TYPE=3, 8B IV, no 8B MIC) + HW RX PN replay gate.
  struct Beacon ap = {.channel=36, .bssid={0x12,0x34,0x56,0x78,0x9a,0xbc},
                      .ssid="hwcam", .ssidLength=5};
  struct WpaSession w = {.state=WPA_COMPLETED, .ap=&ap, .own={2,0,0,0,0,1},
                         .hwCryptoActive=true};
  memcpy(w.keys[4], key, 16); w.keySet[4] = true;
  memcpy(w.keys[1], key, 16); w.keySet[1] = true;
  uint8_t pkt[4096], plain[4096];
  const uint8_t data[12] = {0xaa,0xaa,3,0,0,0,0x08,0x00,0x45,0,0,1};
  size_t txLen = ccmpEncrypt(&w, peer, data, sizeof(data), 0, pkt);
  // 40B desc + 26B QoS hdr + 8B CCMP IV + 12B plaintext (NO 8B SW MIC!).
  HW_CHECK(txLen == 40 + 26 + 8 + sizeof(data));
  HW_CHECK(((WPA_GET_LE32(pkt + 4) >> 22) & 3u) == 3u); // TX_DESC_W1_SEC_TYPE == AES(3)
  HW_CHECK(!memcmp(pkt + 40 + 26 + 8, data, sizeof(data)));
  // EAPOL stays SW-encrypted even when hwCryptoActive is set (includes 8B MIC).
  const uint8_t eapol[16] = {0xaa,0xaa,3,0,0,0,0x88,0x8e,2,3,0,4,0,0,0,0};
  size_t eapolLen = ccmpEncrypt(&w, peer, eapol, sizeof(eapol), -1, pkt);
  HW_CHECK(eapolLen == 40 + 24 + 8 + sizeof(eapol) + 8);
  HW_CHECK(((WPA_GET_LE32(pkt + 4) >> 22) & 3u) == 0u);

  // Build synthetic HW-decrypted unicast QoS MPDU (MIC stripped, appMic=false).
  uint8_t rxFrame[128] = {0};
  rxFrame[0] = 0x88; rxFrame[1] = 0x42; // QoS Data, Protected, FromDS
  memcpy(rxFrame + 4, w.own, 6);
  memcpy(rxFrame + 10, ap.bssid, 6);
  memcpy(rxFrame + 16, peer, 6);
  rxFrame[24] = 0; // TID 0
  rxFrame[26] = 5; rxFrame[29] = 0x20; // PN=5, ExtIV=1, KeyID=0
  memcpy(rxFrame + 34, data, sizeof(data));
  size_t rxLen = 26 + 8 + sizeof(data) + 4; // +4B FCS
  HW_CHECK(ccmpHwDecrypt(&w, rxFrame, rxLen, false, plain) == sizeof(data));
  HW_CHECK(!memcmp(plain, data, sizeof(data)));
  // Replay with same PN=5 must be rejected.
  HW_CHECK(ccmpHwDecrypt(&w, rxFrame, rxLen, false, plain) == 0);
  // Higher PN=6 with appMic=true (+8B MIC) must trim MIC and pass.
  rxFrame[26] = 6;
  HW_CHECK(ccmpHwDecrypt(&w, rxFrame, rxLen + 8, true, plain) == sizeof(data));
  // Bad IV (ExtIV=0) rejected.
  rxFrame[26] = 7; rxFrame[29] = 0x00;
  HW_CHECK(ccmpHwDecrypt(&w, rxFrame, rxLen, false, plain) == 0);
  // Valid new-PTK HW frame clears previousPairwise.
  w.previousPairwise.valid = true;
  w.previousPairwise.key[0] = 0xaa;
  rxFrame[26] = 8; rxFrame[29] = 0x20;
  HW_CHECK(ccmpHwDecrypt(&w, rxFrame, rxLen, false, plain) == sizeof(data));
  HW_CHECK(!w.previousPairwise.valid && w.previousPairwise.key[0] == 0);
  // GTK keyId 0 accepted when slot 0 is set.
  memcpy(w.keys[0], key, 16); w.keySet[0] = true;
  uint8_t grpFrame[128] = {0};
  grpFrame[0] = 0x08; grpFrame[1] = 0x42;
  memcpy(grpFrame + 4, bcast, 6);
  memcpy(grpFrame + 10, ap.bssid, 6);
  memcpy(grpFrame + 16, peer, 6);
  grpFrame[24] = 3; grpFrame[27] = 0x20; // PN=3, ExtIV=1, KeyID=0
  memcpy(grpFrame + 32, data, sizeof(data));
  HW_CHECK(ccmpHwDecrypt(&w, grpFrame, 24 + 8 + sizeof(data) + 4, false, plain) == sizeof(data));
  HW_CHECK(w.rxPn[0][16] == 3);
  // PMF sessions refuse HW CAM offload.
  ap.selectedMfp = 1;
  HW_CHECK(!hwCryptoSessionAllowed(&w));
  ap.selectedMfp = 0; w.pmfActive = true;
  HW_CHECK(!hwCryptoSessionAllowed(&w));
  w.pmfActive = false;
  HW_CHECK(hwCryptoSessionAllowed(&w));

  // 3. USB TX packet aggregation packing, 8-byte alignment, checksum, and limits.
  struct TxAggBatch batch;
  txAggReset(&batch);
  uint8_t p1[100] = {0}, p2[103] = {0};
  txDescriptor(p1, 60, 36, 0);
  txDescriptor(p2, 63, 36, 0);
  uint16_t p1OrigSum = WPA_GET_LE16(p1 + 28), p2OrigSum = WPA_GET_LE16(p2 + 28);
  HW_CHECK(txAggAppend(&batch, p1, sizeof(p1)));
  HW_CHECK(txAggFinalize(&batch) == sizeof(p1));
  HW_CHECK(batch.buf[31] == 0 && WPA_GET_LE16(batch.buf + 28) == p1OrigSum);
  HW_CHECK(txAggAppend(&batch, p2, sizeof(p2)));
  // p1 is 100 bytes -> needs 4 zero pad bytes to reach 104 (8B aligned), then 103B p2 = 207B (no trailing pad).
  size_t total = txAggFinalize(&batch);
  HW_CHECK(total == 104 + 103);
  HW_CHECK(batch.buf[31] == 2);
  HW_CHECK(batch.buf[100] == 0 && batch.buf[101] == 0 && batch.buf[102] == 0 && batch.buf[103] == 0);
  HW_CHECK(WPA_GET_LE16(batch.buf + 28) != p1OrigSum); // First desc checksum updated for W7_DMA_TXAGG_NUM.
  HW_CHECK(WPA_GET_LE16(batch.buf + 104 + 28) == p2OrigSum); // Sub-packet 2 descriptor untouched.
  // Verify TX_AGG_MAX_NUM (6) cap.
  for (unsigned k = 2; k < TX_AGG_MAX_NUM; k++) HW_CHECK(txAggAppend(&batch, p1, sizeof(p1)));
  HW_CHECK(!txAggAppend(&batch, p1, sizeof(p1)));
  // 4. Six distinct MPDUs: the finalized OUT buffer walks back to every intact sub-packet.
  struct TxAggBatch full;
  txAggReset(&full);
  for (unsigned k = 0; k < TX_AGG_MAX_NUM; k++) {
    uint8_t pkt[40 + 69];
    memset(pkt, 0, sizeof(pkt));
    txDescriptor(pkt, 64 + k, 36, 0);
    memset(pkt + 40, (uint8_t)(0xa0 + k), 64 + k);
    HW_CHECK(txAggAppend(&full, pkt, 40 + 64 + k));
  }
  size_t fullLength = txAggFinalize(&full);
  HW_CHECK(full.buf[31] == TX_AGG_MAX_NUM);
  size_t offset = 0, lastEnd = 0;
  for (unsigned k = 0; k < TX_AGG_MAX_NUM; k++) {
    uint8_t *pkt = full.buf + offset;
    size_t pktLength = 40 + WPA_GET_LE16(pkt);
    HW_CHECK(pktLength == 104 + k && offset + pktLength <= fullLength);
    uint16_t sum = 0;
    for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(pkt + j);
    HW_CHECK(!sum);
    for (unsigned j = 0; j < 64 + k; j++) HW_CHECK(pkt[40 + j] == (uint8_t)(0xa0 + k));
    lastEnd = offset + pktLength;
    offset = (lastEnd + 7) & ~(size_t)7;
  }
  HW_CHECK(fullLength == lastEnd); // No trailing pad after the last sub-packet.
#undef HW_CHECK
  puts("PASS: HW AES Security CAM word encoding, TX/RX offload PN replay, and USB TX aggregation");
  return 0;
}

#endif // !T2U_HWACCEL_RADIO && !T2U_HWACCEL_CORE_H

#if defined(T2U_HWACCEL_RADIO) && !defined(T2U_HWACCEL_RADIO_H)
#define T2U_HWACCEL_RADIO_H

static int camPollReady(libusb_device_handle *usb) {
  for (unsigned i = 0; i < 20; i++) {
    uint32_t v = 0;
    TRY(readReg(usb, 0x0670, 4, &v));
    if (!(v & 0x80000000u)) return 0;
    usleep(500);
  }
  return LIBUSB_ERROR_TIMEOUT;
}

static int camClearAll(libusb_device_handle *usb) {
  if (!usb) return 0;
  TRY(writeReg(usb, 0x0670, 4, 0xc0000000u));
  return camPollReady(usb);
}

static int camWriteEntry(libusb_device_handle *usb, unsigned slot, const uint8_t mac[6],
                         unsigned keyId, bool group, const uint8_t key[16]) {
  if (!usb || slot >= 32 || !mac || !key) return LIBUSB_ERROR_INVALID_PARAM;
  uint32_t words[8];
  camBuildWords(mac, keyId, group, key, words);
  int res = 0;
  // Write words 7..0 so word 0 (with CAM_VALID BIT 15) commits last.
  for (int i = 7; i >= 0; i--) {
    res = writeReg(usb, 0x0674, 4, words[i]);
    if (res < 0) break;
    res = writeReg(usb, 0x0670, 4, 0x80010000u | ((uint32_t)slot << 3) | (uint32_t)i);
    if (res < 0) break;
    res = camPollReady(usb);
    if (res < 0) break;
  }
  forced_memzero(words, sizeof(words));
  return res;
}

__attribute__((unused))
static int camClearEntry(libusb_device_handle *usb, unsigned slot) {
  if (!usb || slot >= 32) return LIBUSB_ERROR_INVALID_PARAM;
  TRY(writeReg(usb, 0x0674, 4, 0));
  // Clear word 0 (CAM_VALID) first, then MAC (word 1) and 128-bit key (words 2..5).
  for (unsigned i = 0; i < 6; i++) {
    TRY(writeReg(usb, 0x0670, 4, 0x80010000u | ((uint32_t)slot << 3) | i));
    TRY(camPollReady(usb));
  }
  return 0;
}

static int camEnableEngine(libusb_device_handle *usb, bool enable) {
  if (!usb) return 0;
  // REG_SECCFG (0x0680): TX/RX DEC_EN (0x0c) + default-key search (0x00c3) = 0x00cf.
  return updateReg(usb, 0x0680, 2, 0x00cf, enable ? 0x00cf : 0x0000);
}

static int syncWpaCam(libusb_device_handle *usb, struct WpaSession *w) {
  static bool pmfNoticePrinted;
  if (!usb || !w || !w->ap || !hwCryptoCfg.enabled || w->open || w->wpa1 || w->wep) return 0;
  if (w->hwCryptoRetired) {
    // RX decrypt off; TXENC stays on so already queued frames still leave encrypted under the old key.
    if (w->hwRxOffPending) TRY(updateReg(usb, 0x680, 2, 0x08, 0));
    w->hwRxOffPending = false;
    return 0;
  }
  if (!hwCryptoSessionAllowed(w)) {
    if (w->hwCryptoActive || !w->hwCryptoClean) {
      TRY(camEnableEngine(usb, false));
      TRY(camClearAll(usb));
      w->hwCryptoActive = false;
      w->hwCryptoClean = true;
    }
    if (!pmfNoticePrinted) {
      pmfNoticePrinted = true;
      fputs("hw-crypto: disabled for PMF session (RTL8821AU CAM breaks unicast mgmt nonce); using SW CCMP\n", stderr);
    }
    return 0;
  }
  if (!w->camDirtyMask) return 0;
  static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  if (!w->hwCryptoActive) TRY(camClearAll(usb));
  for (unsigned slot = 0; slot <= 4; slot++) {
    if (!(w->camDirtyMask & (1u << slot))) continue;
    if (!w->keySet[slot]) continue;
    bool group = slot < 4;
    TRY(camWriteEntry(usb, slot, group ? bcast : w->ap->bssid,
                      group ? slot : 0u, group, w->keys[slot]));
    w->camDirtyMask &= (uint8_t)~(1u << slot);
  }
  TRY(camEnableEngine(usb, true));
  w->hwCryptoActive = true;
  w->hwCryptoClean = false;
  return 0;
}

static int txAggInit(libusb_device_handle *usb) {
  if (!usb) return 0;
  // 1-byte write to 0x208[7:4] avoids touching W1C BIT_BCN_VALID at 0x20a!
  TRY(updateReg(usb, 0x0208, 1, 0xf0, (uint32_t)TX_AGG_MAX_NUM << 4));
  return writeReg(usb, 0x0228, 1, (uint32_t)TX_AGG_MAX_NUM << 1);
}

// Asynchronous USB bulk OUT ring for pipelined aggregated TX bursts.
struct TxAsyncSlot {
  struct libusb_transfer *transfer;
  uint8_t data[TX_AGG_MAX_BYTES];
  bool busy;
  int status;
  uint64_t startedNs;
};
static struct TxAsyncSlot txAsyncRing[TX_ASYNC_SLOTS];
static bool txAsyncError;
static int txAsyncErrCode;

static void LIBUSB_CALL txAsyncDone(struct libusb_transfer *t) {
  struct TxAsyncSlot *slot = t->user_data;
  uint64_t spent = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - slot->startedNs;
  usbOut.frames++; usbOut.totalNs += spent;
  if (spent > usbOut.maxNs) usbOut.maxNs = spent;
  if (t->status != LIBUSB_TRANSFER_COMPLETED) {
    txAsyncError = true;
    txAsyncErrCode = (t->status == LIBUSB_TRANSFER_NO_DEVICE) ?
                     LIBUSB_ERROR_NO_DEVICE : LIBUSB_ERROR_IO;
  }
  slot->busy = false;
}

static void txAsyncReap(void) {
  if (!usbContext) return;
  struct timeval none = {0};
  (void)libusb_handle_events_timeout_completed(usbContext, &none, NULL);
}

static int txAsyncFlush(libusb_device_handle *usb) {
  if (!usbContext) return 0;
  uint64_t now = monotonicMs();
  uint64_t deadline = (now != UINT64_MAX && now <= UINT64_MAX - 2000u) ? now + 2000u : UINT64_MAX;
  for (;;) {
    bool any = false;
    for (unsigned i = 0; i < TX_ASYNC_SLOTS; i++)
      if (txAsyncRing[i].busy) { any = true; break; }
    if (!any) break;
    struct timeval wait = {.tv_usec = 10000};
    (void)libusb_handle_events_timeout_completed(usbContext, &wait, NULL);
    now = monotonicMs();
    if (now == UINT64_MAX || now >= deadline) {
      for (unsigned i = 0; i < TX_ASYNC_SLOTS; i++)
        if (txAsyncRing[i].busy && txAsyncRing[i].transfer)
          (void)libusb_cancel_transfer(txAsyncRing[i].transfer);
      uint64_t drainStart = monotonicMs();
      uint64_t drainDeadline = (drainStart != UINT64_MAX && drainStart <= UINT64_MAX - 200u) ?
                               drainStart + 200u : UINT64_MAX;
      for (;;) {
        bool stillBusy = false;
        for (unsigned i = 0; i < TX_ASYNC_SLOTS; i++)
          if (txAsyncRing[i].busy) { stillBusy = true; break; }
        if (!stillBusy) break;
        struct timeval drain = {.tv_usec = 20000};
        (void)libusb_handle_events_timeout_completed(usbContext, &drain, NULL);
        uint64_t cur = monotonicMs();
        if (cur == UINT64_MAX || cur >= drainDeadline) break;
      }
      break;
    }
  }
  int err = txAsyncError ? txAsyncErrCode : 0;
  txAsyncError = false; txAsyncErrCode = 0;
  return err < 0 ? rxFailure(usb, err) : 0;
}

static void txAsyncStop(libusb_device_handle *usb) {
  (void)txAsyncFlush(usb);
  for (unsigned i = 0; i < TX_ASYNC_SLOTS; i++) {
    if (txAsyncRing[i].busy) {
      fputs("warning: async TX transfer still busy after cancel; leaving slot allocated to avoid UAF\n", stderr);
      continue;
    }
    if (txAsyncRing[i].transfer) {
      libusb_free_transfer(txAsyncRing[i].transfer);
      txAsyncRing[i].transfer = NULL;
    }
    forced_memzero(txAsyncRing[i].data, sizeof(txAsyncRing[i].data));
  }
  txAsyncError = false; txAsyncErrCode = 0;
}

static int txAsyncSubmit(libusb_device_handle *usb, uint8_t endpoint,
                         const uint8_t *data, size_t length) {
  if (monitorOnly) return LIBUSB_ERROR_ACCESS;
  if ((endpoint != 0x05 && endpoint != 0x08 && endpoint != 0x09) ||
      length < 40 || length > TX_AGG_MAX_BYTES)
    return LIBUSB_ERROR_INVALID_PARAM;
  if (!usb || !usbContext) {
    // Offline mock harness intercepts libusb_bulk_transfer synchronously.
    uint8_t copy[TX_AGG_MAX_BYTES];
    memcpy(copy, data, length);
    return transmitFrame(usb, endpoint, copy, length);
  }
  txAsyncReap();
  if (txAsyncError) {
    int err = txAsyncErrCode;
    txAsyncError = false; txAsyncErrCode = 0;
    return rxFailure(usb, err);
  }
  struct TxAsyncSlot *slot = NULL;
  uint64_t deadline = 0;
  bool deadlineSet = false;
  while (!slot) {
    for (unsigned i = 0; i < TX_ASYNC_SLOTS; i++) {
      if (!txAsyncRing[i].busy) { slot = &txAsyncRing[i]; break; }
    }
    if (!slot) {
      if (!deadlineSet) {
        uint64_t start = monotonicMs();
        if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
        deadline = (start <= UINT64_MAX - 1000u) ? start + 1000u : UINT64_MAX;
        deadlineSet = true;
      }
      struct timeval wait = {.tv_usec = 2000};
      (void)libusb_handle_events_timeout_completed(usbContext, &wait, NULL);
      if (txAsyncError) {
        int err = txAsyncErrCode;
        txAsyncError = false; txAsyncErrCode = 0;
        return rxFailure(usb, err);
      }
      uint64_t cur = monotonicMs();
      if (cur == UINT64_MAX || cur >= deadline) return LIBUSB_ERROR_TIMEOUT;
    }
  }
  if (!slot->transfer) {
    slot->transfer = libusb_alloc_transfer(0);
    if (!slot->transfer) return LIBUSB_ERROR_NO_MEM;
  }
  memcpy(slot->data, data, length);
  libusb_fill_bulk_transfer(slot->transfer, usb, endpoint, slot->data, (int)length,
                            txAsyncDone, slot, 1000);
  if (length % 512 == 0) slot->transfer->flags = LIBUSB_TRANSFER_ADD_ZERO_PACKET;
  else slot->transfer->flags = 0;
  slot->busy = true;
  slot->startedNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  int res = libusb_submit_transfer(slot->transfer);
  if (res < 0) {
    slot->busy = false;
    return rxFailure(usb, res);
  }
  return 0;
}

#endif // T2U_HWACCEL_RADIO && !T2U_HWACCEL_RADIO_H
