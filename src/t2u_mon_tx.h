// Simultaneous monitor RX + raw/Radiotap-in PCAP TX + live channel hopping.
// Included by src/t2u.c after core radio/monitor/injection helpers are declared.
#ifndef T2U_MON_TX_H
#define T2U_MON_TX_H

struct HopList {
  uint8_t channels[COUNT(channels)];
  unsigned count;
  unsigned intervalMs;
};

struct MonTxConfig {
  bool active;
  bool ack;
  bool hasDefaultRate;
  unsigned defaultRate;
  unsigned width;
  int secondaryDir; // 0=auto, +1=HT40+, -1=HT40-
  unsigned seconds;
  const char *outPath;
  const char *filter;
  const char *txPath;
  struct HopList hop;
};

struct RadiotapTx {
  const uint8_t *mpdu;
  size_t length;
  bool hasRate;
  unsigned rate;
  bool hasWidth;
  unsigned width;
  bool shortGi;
  bool noAck;
};

// Parse Radiotap header on a DLT_IEEE802_11_RADIO packet to extract the raw MPDU
// (stripping trailing 4-byte FCS if Radiotap FLAGS bit 0x10 is set) and optional
// TX rate / MCS / VHT / bandwidth / SGI / NOACK directives.
static bool parseRadiotapTx(const uint8_t *packet, size_t caplen, struct RadiotapTx *out) {
  memset(out, 0, sizeof(*out));
  if (!packet || caplen < 8 || packet[0] != 0) return false;
  size_t rtLen = WPA_GET_LE16(packet + 2);
  if (rtLen < 8 || rtLen > caplen) return false;
  uint32_t present = WPA_GET_LE32(packet + 4);
  size_t pos = 8;
  uint32_t cur = present;
  unsigned extCount = 0;
  while (cur & 0x80000000u) {
    if (pos + 4 > rtLen || extCount >= 8) return false;
    cur = WPA_GET_LE32(packet + pos);
    pos += 4;
    extCount++;
  }
  // Standard Radiotap field sizes and alignments for bits 0..21.
  static const struct { uint8_t align, size; } fields[22] = {
    [0]={8,8},  // TSFT
    [1]={1,1},  // FLAGS
    [2]={1,1},  // RATE
    [3]={2,4},  // CHANNEL
    [4]={2,2},  // FHSS
    [5]={1,1},  // DBM_ANTSIGNAL
    [6]={1,1},  // DBM_ANTNOISE
    [7]={2,2},  // LOCK_QUALITY
    [8]={2,2},  // TX_ATTENUATION
    [9]={2,2},  // DB_TX_ATTENUATION
    [10]={1,1}, // DBM_TX_POWER
    [11]={1,1}, // ANTENNA
    [12]={1,1}, // DB_ANTSIGNAL
    [13]={1,1}, // DB_ANTNOISE
    [14]={2,2}, // RX_FLAGS
    [15]={2,2}, // TX_FLAGS
    [16]={1,1}, // RTS_RETRIES
    [17]={1,1}, // DATA_RETRIES
    [18]={4,8}, // XCHANNEL
    [19]={1,3}, // MCS
    [20]={4,8}, // A-MPDU status
    [21]={2,12} // VHT
  };
  bool hasFcs = false;
  for (unsigned bit = 0; bit < 22; bit++) {
    if (!(present & (1u << bit))) continue;
    size_t align = fields[bit].align, sz = fields[bit].size;
    pos = (pos + align - 1) & ~(align - 1);
    if (pos + sz > rtLen) return false;
    if (bit == 1) {
      hasFcs = (packet[pos] & 0x10) != 0;
    } else if (bit == 2) {
      static const uint8_t legacyRates[] = {2,4,11,22,12,18,24,36,48,72,96,108};
      for (unsigned r = 0; r < COUNT(legacyRates); r++) {
        if (packet[pos] == legacyRates[r]) { out->hasRate = true; out->rate = r; break; }
      }
    } else if (bit == 15) {
      if (WPA_GET_LE16(packet + pos) & 0x0008u) out->noAck = true;
    } else if (bit == 19) {
      uint8_t known = packet[pos], flags = packet[pos + 1], mcs = packet[pos + 2];
      if ((known & 2) && mcs <= 7) { out->hasRate = true; out->rate = 12u + mcs; }
      if (known & 1) {
        if ((flags & 3) == 1) { out->hasWidth = true; out->width = 40; }
        else if ((flags & 3) == 0) { out->hasWidth = true; out->width = 20; }
      }
      if ((known & 4) && (flags & 4)) out->shortGi = true;
    } else if (bit == 21) {
      uint16_t known = WPA_GET_LE16(packet + pos);
      uint8_t flags = packet[pos + 2], bw = packet[pos + 3], mcsNss = packet[pos + 4];
      unsigned nss = mcsNss & 0x0f, mcs = (mcsNss >> 4) & 0x0f;
      if (nss == 1 && mcs <= 9) { out->hasRate = true; out->rate = 44u + mcs; }
      if (known & 0x0040u) {
        if (bw == 0) { out->hasWidth = true; out->width = 20; }
        else if (bw == 1) { out->hasWidth = true; out->width = 40; }
        else if (bw == 4) { out->hasWidth = true; out->width = 80; }
      }
      if ((known & 0x0004u) && (flags & 0x04u)) out->shortGi = true;
    }
    pos += sz;
  }
  size_t mpduLen = caplen - rtLen;
  if (hasFcs) {
    if (mpduLen < 14) return false;
    mpduLen -= 4;
  }
  if (mpduLen < 10 || mpduLen > 4056) return false;
  out->mpdu = packet + rtLen;
  out->length = mpduLen;
  return true;
}

static uint32_t pcapRead32(const uint8_t p[4], bool swapped) {
  return swapped ? WPA_GET_BE32(p) : WPA_GET_LE32(p);
}

struct PcapTxReader {
  int fd;
  bool headerDone, swapped, eof, error;
  uint32_t linktype;
  uint8_t buf[8192];
  size_t used;
};

static int pcapTxOpen(struct PcapTxReader *r, const char *path) {
  memset(r, 0, sizeof(*r));
  r->fd = -1;
  if (!path) return 0;
  int fd;
  if (!strcmp(path, "-")) {
    fd = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
  } else {
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  }
  if (fd < 0) { perror("tx pcap open"); return -1; }
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) { close(fd); return -1; }
  r->fd = fd;
  return 0;
}

static void pcapTxClose(struct PcapTxReader *r) {
  if (r->fd >= 0) close(r->fd);
  r->fd = -1;
}

// Fill internal nonblocking buffer; returns 1 when a complete packet is ready in
// out[0..*outLen], 0 when waiting for more data, -1 on EOF or fatal format error.
static int pcapTxNext(struct PcapTxReader *r, uint8_t out[4200], size_t *outLen) {
  if (r->fd < 0 || r->eof || r->error) return -1;
  for (;;) {
    if (!r->headerDone && r->used >= 24) {
      uint32_t magic = WPA_GET_LE32(r->buf);
      if (magic == 0xa1b2c3d4u || magic == 0xa1b23c4du) r->swapped = false;
      else if (magic == 0xd4c3b2a1u || magic == 0x4d3cb2a1u) r->swapped = true;
      else { r->error = true; return -1; }
      r->linktype = pcapRead32(r->buf + 20, r->swapped);
      if (r->linktype != DLT_IEEE802_11_RADIO && r->linktype != DLT_IEEE802_11) {
        r->error = true; return -1;
      }
      memmove(r->buf, r->buf + 24, r->used - 24);
      r->used -= 24;
      r->headerDone = true;
    }
    if (r->headerDone && r->used >= 16) {
      uint32_t incl = pcapRead32(r->buf + 8, r->swapped);
      if (incl > 4200) { r->error = true; return -1; }
      if (r->used >= 16u + incl) {
        memcpy(out, r->buf + 16, incl);
        *outLen = incl;
        size_t consumed = 16u + incl;
        memmove(r->buf, r->buf + consumed, r->used - consumed);
        r->used -= consumed;
        return 1;
      }
    }
    if (r->used == sizeof(r->buf)) { r->error = true; return -1; }
    ssize_t got = read(r->fd, r->buf + r->used, sizeof(r->buf) - r->used);
    if (got > 0) { r->used += (size_t)got; continue; }
    if (got == 0) {
      r->eof = true;
      if (r->used > 0) r->error = true;
      return -1;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    r->error = true;
    return -1;
  }
}

static bool parseWidthSpec(const char *spec, unsigned *width, int *secondaryDir) {
  if (!spec || !*spec) return false;
  if (!strcmp(spec, "20")) { *width = 20; *secondaryDir = 0; return true; }
  if (!strcmp(spec, "40")) { *width = 40; *secondaryDir = 0; return true; }
  if (!strcmp(spec, "40+")) { *width = 40; *secondaryDir = 1; return true; }
  if (!strcmp(spec, "40-")) { *width = 40; *secondaryDir = -1; return true; }
  if (!strcmp(spec, "80")) { *width = 80; *secondaryDir = 0; return true; }
  return false;
}

static bool parseChannelSpec(const char *spec, unsigned width, int secondaryDir, struct HopList *hop) {
  if (!spec || !*spec || !hop) return false;
  hop->count = 0;
  if (!strcmp(spec, "2g") || !strcmp(spec, "5g") || !strcmp(spec, "all")) {
    bool want2 = !strcmp(spec, "2g") || !strcmp(spec, "all");
    bool want5 = !strcmp(spec, "5g") || !strcmp(spec, "all");
    for (unsigned i = 0; i < COUNT(channels); i++) {
      unsigned ch = channels[i], center, sub;
      if ((ch <= 14 && !want2) || (ch > 14 && !want5)) continue;
      if (!capturePlanEx(ch, width, secondaryDir, &center, &sub)) continue;
      hop->channels[hop->count++] = (uint8_t)ch;
    }
    return hop->count > 0;
  }
  const char *p = spec;
  while (*p) {
    char *end = NULL;
    unsigned long ch = strtoul(p, &end, 10);
    if (end == p || (*end && *end != ',') || ch > 255) return false;
    unsigned center, sub;
    if (!capturePlanEx((unsigned)ch, width, secondaryDir, &center, &sub)) return false;
    bool dup = false;
    for (unsigned i = 0; i < hop->count; i++) if (hop->channels[i] == ch) dup = true;
    if (!dup) {
      if (hop->count >= COUNT(hop->channels)) return false;
      hop->channels[hop->count++] = (uint8_t)ch;
    }
    if (!*end) break;
    p = end + 1;
    if (!*p) return false;
  }
  return hop->count > 0;
}

// Program TX power registers for the active channel & width (DFS needs --force-dfs-tx).
static int programChannelTxPower(libusb_device_handle *usb, const uint8_t efuse[512],
                                 unsigned channel, unsigned width, int secondaryDir) {
  unsigned center, subchannel;
  if (!managedChannel(channel) || !capturePlanEx(channel, width, secondaryDir, &center, &subchannel))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  unsigned htPowerCh = (width == 40 && band24(channel)) ? center : channel;
  int cck = band24(channel) ? txPower(efuse, channel, POWER_CCK) : 0;
  int ofdm = txPower(efuse, channel, POWER_OFDM);
  int ht = txPower(efuse, htPowerCh, width >= 40 ? POWER_HT40 : POWER_HT20);
  int vht = width == 80 ? txPower(efuse, channel, POWER_VHT80) : ht;
  if (cck < 0 || ofdm < 0 || ht < 0 || vht < 0) {
    fputs("programChannelTxPower: no valid TX power index for channel/width; refusing transmit\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  if (width == 80 && ht > vht) ht = vht;
  struct Beacon profile = {.channel=(uint8_t)channel, .ht40=width >= 40,
                           .vht=width >= 40 && !band24(channel), .vht80=width == 80};
  if (width == 40 && band24(channel)) profile.htOperation[1] = subchannel == 2 ? 5 : 7;
  uint32_t readback;
  for (unsigned rate = 0; band24(channel) && rate < 4; rate++) {
    uint32_t idx = (uint32_t)ratePower(&profile, rate, cck);
    TRY(writeReg(usb, 0xc20 + rate, 1, idx));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  if (!band24(channel)) TRY(writeReg(usb, 0xc20, 4, 0));
  for (unsigned rate = 4; rate < 12; rate++) {
    uint32_t idx = (uint32_t)ratePower(&profile, rate, ofdm);
    TRY(writeReg(usb, 0xc20 + rate, 1, idx));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  for (unsigned mcs = 0; mcs < 8; mcs++) {
    uint32_t idx = (uint32_t)ratePower(&profile, 12 + mcs, ht);
    TRY(writeReg(usb, 0xc2c + mcs, 1, idx));
    TRY(readReg(usb, 0xc2c + mcs, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  for (unsigned mcs = 0; !band24(channel) && mcs < 10; mcs++) {
    uint32_t idx = (uint32_t)ratePower(&profile, 44 + mcs, vht);
    TRY(writeReg(usb, 0xc3c + mcs, 1, idx));
    TRY(readReg(usb, 0xc3c + mcs, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  return 0;
}

// Simultaneous monitor RX + Radiotap/raw PCAP TX + live channel hopping.
// Uses async RX ring (EP 0x84) + direct bulk OUT (EP 0x09) so TX never conflicts
// with EP 0x84, and enforces DFS receive-only pause (0x522=0xff) on every hop.
static int monitorInjectRadio(libusb_device_handle *usb, const uint8_t efuse[512],
                              struct Monitor *m, const struct MonTxConfig *cfg) {
  if (!cfg || !cfg->hop.count) return LIBUSB_ERROR_INVALID_PARAM;
  struct PcapTxReader txReader = {.fd = -1};
  if (cfg->txPath && pcapTxOpen(&txReader, cfg->txPath)) return SESSION_SETUP_FAILED;
  bool calibratedBand[2] = {false, false};
  unsigned hopIndex = 0;
  unsigned channel = cfg->hop.channels[0];
  bool txPermitted = false;
  uint8_t own[6];
  memcpy(own, activeOwnMac(efuse), 6);
  // Configure raw promiscuous RX + TX engine once.
  int result = writeReg(usb, 0x522, 1, 0xff);
  if (!result) result = updateReg(usb, 0x100, 4, 0x30040, 0x40);
  if (!result) result = updateReg(usb, 0x680, 2, 0x0c, 0);
  if (!result) result = writeReg(usb, 0x610, 4, WPA_GET_LE32(own));
  if (!result) result = writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4));
  if (!result) result = writeReg(usb, 0x608, 4, 0x90003b2f); // Already promiscuous RX for spoofed TA/BSSID.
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
  if (!result && cfg->ack) result = updateReg(usb, 0x421, 1, 0x1f, 0x1f);
  if (!result) result = writeReg(usb, 0x460, 4, 0x03087777);
  if (!result) result = writeReg(usb, 0x458, 4, 0xffffffff);
  if (!result) result = updateReg(usb, 0x4c7, 1, 0x80, 0x80);
  if (!result) result = writeReg(usb, 0x4ca, 2, 0x1f1f);
  if (!result) result = writeReg(usb, 0x4cc, 4, 0x0201ffff);
  if (!result) result = writeReg(usb, 0x512, 1, 0);
  if (!result) result = aggregateRx(usb);

  // Tune helper for initial channel and hops.
  #define TUNE_MON_TX_CHANNEL(ch) do { \
    unsigned _center, _sub; \
    result = writeReg(usb, 0x522, 1, 0xff); \
    if (!result && !capturePlanEx((ch), cfg->width, cfg->secondaryDir, &_center, &_sub)) \
      result = LIBUSB_ERROR_INVALID_PARAM; \
    if (!result) result = setRadioChannelDir(usb, efuse, (ch), cfg->width, cfg->secondaryDir, &m->l1Threshold); \
    if (!result) { m->channel = (ch); m->center = _center; m->subchannel = _sub; m->width = cfg->width; } \
    txPermitted = false; \
    if (!result && managedChannel((ch))) { \
      unsigned _band = band24((ch)) ? 0u : 1u; \
      result = programChannelTxPower(usb, efuse, (ch), cfg->width, cfg->secondaryDir); \
      if (!result && !calibratedBand[_band]) { \
        result = calibrateChannelRadio(usb, _center, cfg->width); \
        if (!result) calibratedBand[_band] = true; \
      } \
      if (!result) forceDfsTxNotice((ch)); \
      if (!result) result = writeReg(usb, 0x51b, 1, band24((ch)) ? 20 : 9); \
      if (!result) result = updateReg(usb, 0x440, 4, 0xfffff, band24((ch)) ? 0x15f : 0x150); \
      if (!result) result = writeReg(usb, 0x522, 1, 0x6f); \
      if (!result) txPermitted = true; \
    } \
  } while (0)

  if (!result) TUNE_MON_TX_CHANNEL(channel);
  if (!result) {
    printf("monitor-inject started: channels=%u initial=%u width=%uMHz hop=%ums tx=%s duration=%s\n",
           cfg->hop.count, channel, cfg->width, cfg->hop.intervalMs,
           cfg->txPath ? cfg->txPath : "none", cfg->seconds ? "bounded" : "unlimited");
    result = rxStart(usb);
  }
  uint64_t start = monotonicMs(), lastHop = start;
  if (start == UINT64_MAX && !result) result = LIBUSB_ERROR_IO;
  uint8_t *rxBuf = NULL, pcapPkt[4200], txBuf[4096];
  uint64_t rxFrames = 0, malformed = 0, txSent = 0, txSkippedDfs = 0, txSkippedBad = 0;
  uint64_t txAcked = 0, txNoAck = 0, hops = 0;
  uint64_t pendingTokens = 0;
  unsigned tokenSerial = 0;
  while (result == 0) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (interrupted || (cfg->seconds && now - start >= (uint64_t)cfg->seconds * 1000)) break;
    if (m->dumper && captureHealth(m)) { result = LIBUSB_ERROR_IO; break; }
    // Live channel hopping across the configured channel list.
    if (cfg->hop.count > 1 && cfg->hop.intervalMs && now - lastHop >= cfg->hop.intervalMs) {
      hopIndex = (hopIndex + 1) % cfg->hop.count;
      channel = cfg->hop.channels[hopIndex];
      TUNE_MON_TX_CHANNEL(channel);
      if (result) break;
      hops++;
      lastHop = monotonicMs();
    }
    // Drain up to 4 TX packets from PCAP/stdin before checking RX so RX never starves.
    for (unsigned burst = 0; txReader.fd >= 0 && !txReader.eof && burst < 4 && !rxPending(); burst++) {
      size_t pktLen = 0;
      int got = pcapTxNext(&txReader, pcapPkt, &pktLen);
      if (got == 0) break;
      if (got < 0) {
        if (txReader.error) result = LIBUSB_ERROR_IO;
        break;
      }
      if (!txPermitted) { txSkippedDfs++; continue; }
      struct RadiotapTx rt;
      const uint8_t *mpdu = pcapPkt;
      size_t mpduLen = pktLen;
      unsigned rate = cfg->hasDefaultRate ? cfg->defaultRate : (band24(channel) ? 0u : 4u);
      unsigned width = cfg->width;
      bool shortGi = false, noAck = false;
      if (txReader.linktype == DLT_IEEE802_11_RADIO) {
        if (!parseRadiotapTx(pcapPkt, pktLen, &rt)) { txSkippedBad++; continue; }
        mpdu = rt.mpdu; mpduLen = rt.length;
        if (rt.hasRate) rate = rt.rate;
        if (rt.hasWidth && rt.width <= cfg->width) width = rt.width;
        shortGi = rt.shortGi;
        noAck = rt.noAck;
      } else if (mpduLen < 10 || mpduLen > 4056) {
        txSkippedBad++; continue;
      }
      if (!validInjectionRate(channel, width, rate)) {
        rate = band24(channel) ? 0u : 4u;
        width = 20;
      }
      bool wantAck = cfg->ack && !noAck && !(mpdu[4] & 1) && ((mpdu[0] >> 2) & 3) != 1;
      uint8_t token = 0;
      if (wantAck) {
        token = (uint8_t)(((tokenSerial++ % 63) + 1) << 2);
        pendingTokens |= UINT64_C(1) << (token >> 2);
      }
      size_t txLen = injectionFrame(txBuf, mpdu, mpduLen, channel, width, rate, token);
      if (!txLen) { txSkippedBad++; continue; }
      if (shortGi && rate >= 12) {
        WPA_PUT_LE32(txBuf + 20, WPA_GET_LE32(txBuf + 20) | (1u << 4));
        txChecksum(txBuf);
      }
      result = transmitFrame(usb, 0x09, txBuf, txLen);
      if (result) break;
      txSent++;
    }
    if (result) break;
    int waitMs = 50;
    if (cfg->hop.count > 1 && cfg->hop.intervalMs) {
      uint64_t spent = now - lastHop;
      if (spent < cfg->hop.intervalMs && cfg->hop.intervalMs - spent < (uint64_t)waitMs)
        waitMs = (int)(cfg->hop.intervalMs - spent);
    }
    int received = 0;
    int hostFd = (txReader.fd >= 0 && !txReader.eof) ? txReader.fd : -1;
    result = rxRead(usb, &rxBuf, &received, hostFd, -1, waitMs);
    if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) break;
    result = 0;
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    for (size_t offset = 0; offset + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(rxBuf + offset, (size_t)received - offset, &rx)) { malformed++; break; }
      offset += rx.consumed;
      if (rx.c2h) {
        if (rx.length >= 9 && rx.frame[0] == 3) {
          uint8_t tok = rx.frame[8] & 0xfc;
          uint64_t bit = UINT64_C(1) << (tok >> 2);
          if (tok && (pendingTokens & bit)) {
            int st = decodeTxReport(&rx, tok);
            if (st == 1) { pendingTokens &= ~bit; txAcked++; }
            else if (st == -1) { pendingTokens &= ~bit; txNoAck++; }
          }
        }
        continue;
      }
      rxFrames++;
      if (m->dumper && captureRecord(m, &rx)) { result = LIBUSB_ERROR_IO; break; }
    }
  }
  #undef TUNE_MON_TX_CHANNEL
  result = afterCleanup(result, rxStop());
  result = afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
  pcapTxClose(&txReader);
  if (result == 0 && interrupted && cfg->seconds) result = LIBUSB_ERROR_INTERRUPTED;
  printf("monitor-inject summary: rx=%llu saved=%llu malformed=%llu hops=%llu tx_sent=%llu "
         "tx_acked=%llu tx_noack=%llu tx_skipped_dfs=%llu tx_skipped_bad=%llu\n",
         (unsigned long long)rxFrames, (unsigned long long)m->saved,
         (unsigned long long)malformed, (unsigned long long)hops,
         (unsigned long long)txSent, (unsigned long long)txAcked,
         (unsigned long long)txNoAck, (unsigned long long)txSkippedDfs,
         (unsigned long long)txSkippedBad);
  return result;
}

static int monTxSelftest(void) {
  // 1. Radiotap TX parser: legacy + FCS strip + TX_FLAGS NOACK.
  uint8_t rtLegacy[64] = {0};
  rtLegacy[2] = 18; // it_len = 18
  // present: FLAGS(1) + RATE(2) + TX_FLAGS(15)
  WPA_PUT_LE32(rtLegacy + 4, (1u << 1) | (1u << 2) | (1u << 15));
  rtLegacy[8] = 0x10; // F_FCS present
  rtLegacy[9] = 24;   // 12 Mbps -> descriptor rate 6
  WPA_PUT_LE16(rtLegacy + 10, 0x0008); // TX_NOACK
  rtLegacy[18] = 0x80; // Beacon
  size_t totalLegacy = 18 + 30 + 4; // 30B MPDU + 4B FCS
  struct RadiotapTx parsed;
  if (!parseRadiotapTx(rtLegacy, totalLegacy, &parsed) ||
      parsed.length != 30 || parsed.mpdu != rtLegacy + 18 ||
      !parsed.hasRate || parsed.rate != 6 || !parsed.noAck) return 1;
  // 2. Radiotap TX parser: HT MCS 5, 40 MHz, SGI, no FCS.
  uint8_t rtHt[64] = {0};
  rtHt[2] = 11;
  WPA_PUT_LE32(rtHt + 4, 1u << 19); // MCS
  rtHt[8] = 0x07; // BW + MCS + GI known
  rtHt[9] = 0x05; // BW=40 (1) | SGI (4)
  rtHt[10] = 5;   // MCS5
  rtHt[11] = 0x08;
  if (!parseRadiotapTx(rtHt, 11 + 24, &parsed) || parsed.length != 24 ||
      !parsed.hasRate || parsed.rate != 17 || !parsed.hasWidth || parsed.width != 40 ||
      !parsed.shortGi || parsed.noAck) return 1;
  // 3. Radiotap TX parser: VHT 1SS MCS 8, 80 MHz, SGI + extension bitmap.
  uint8_t rtVht[64] = {0};
  rtVht[2] = 24; // 8 + 4(ext) + 12(VHT)
  WPA_PUT_LE32(rtVht + 4, (1u << 21) | 0x80000000u);
  WPA_PUT_LE32(rtVht + 8, 0); // ext present = 0
  WPA_PUT_LE16(rtVht + 12, 0x0044); // GI + BW known
  rtVht[14] = 0x04; // SGI
  rtVht[15] = 4;    // 80 MHz
  rtVht[16] = (8 << 4) | 1; // MCS8, 1SS
  rtVht[24] = 0x08;
  if (!parseRadiotapTx(rtVht, 24 + 24, &parsed) || parsed.length != 24 ||
      !parsed.hasRate || parsed.rate != 52 || !parsed.hasWidth || parsed.width != 80 ||
      !parsed.shortGi) return 1;
  // 4. Reject malformed/truncated Radiotap.
  if (parseRadiotapTx(rtVht, 23, &parsed) || parseRadiotapTx(rtVht, 24 + 9, &parsed)) return 1;
  rtVht[0] = 1; // bad version
  if (parseRadiotapTx(rtVht, 24 + 24, &parsed)) return 1;
  // 5. Channel spec & width spec parsing (2.4 GHz 40+/40-, 2g, 5g, all).
  unsigned w = 0; int dir = 0;
  if (!parseWidthSpec("40+", &w, &dir) || w != 40 || dir != 1) return 1;
  if (!parseWidthSpec("40-", &w, &dir) || w != 40 || dir != -1) return 1;
  if (parseWidthSpec("160", &w, &dir)) return 1;
  if (parseWidthSpec("5", &w, &dir) || parseWidthSpec("10", &w, &dir)) return 1; // 8821A has no narrowband BB setup.
  struct HopList hop;
  if (!parseChannelSpec("1,6,11", 20, 0, &hop) || hop.count != 3 ||
      hop.channels[0] != 1 || hop.channels[1] != 6 || hop.channels[2] != 11) return 1;
  if (!parseChannelSpec("1,9", 40, 1, &hop) || hop.count != 2) return 1;
  if (parseChannelSpec("10", 40, 1, &hop)) return 1; // ch 10 cannot do HT40+
  if (!parseChannelSpec("5,13", 40, -1, &hop) || hop.count != 2) return 1;
  if (parseChannelSpec("4", 40, -1, &hop)) return 1; // ch 4 cannot do HT40-
  if (!parseChannelSpec("2g", 40, 0, &hop) || hop.count != 13) return 1;
  if (!parseChannelSpec("all", 20, 0, &hop) || hop.count != COUNT(channels)) return 1;
  // 6. PcapTxReader round-trip via pipe (both LE and swapped BE magic).
  for (unsigned sw = 0; sw < 2; sw++) {
    int fds[2];
    if (pipe(fds)) return 1;
    uint8_t hdr[24] = {0}, phdr[16] = {0};
    if (!sw) {
      WPA_PUT_LE32(hdr, 0xa1b2c3d4u); WPA_PUT_LE16(hdr + 4, 2); WPA_PUT_LE16(hdr + 6, 4);
      WPA_PUT_LE32(hdr + 16, 65535); WPA_PUT_LE32(hdr + 20, DLT_IEEE802_11_RADIO);
      WPA_PUT_LE32(phdr + 8, (uint32_t)(11 + 24)); WPA_PUT_LE32(phdr + 12, (uint32_t)(11 + 24));
    } else {
      WPA_PUT_BE32(hdr, 0xa1b2c3d4u); WPA_PUT_BE16(hdr + 4, 2); WPA_PUT_BE16(hdr + 6, 4);
      WPA_PUT_BE32(hdr + 16, 65535); WPA_PUT_BE32(hdr + 20, DLT_IEEE802_11_RADIO);
      WPA_PUT_BE32(phdr + 8, (uint32_t)(11 + 24)); WPA_PUT_BE32(phdr + 12, (uint32_t)(11 + 24));
    }
    if (write(fds[1], hdr, 24) != 24 || write(fds[1], phdr, 16) != 16 ||
        write(fds[1], rtHt, 11 + 24) != 11 + 24) {
      close(fds[0]); close(fds[1]); return 1;
    }
    close(fds[1]);
    struct PcapTxReader r = {.fd = fds[0]};
    int fl = fcntl(fds[0], F_GETFL);
    if (fl < 0 || fcntl(fds[0], F_SETFL, fl | O_NONBLOCK)) { close(fds[0]); return 1; }
    uint8_t out[4200]; size_t outLen = 0;
    int got = pcapTxNext(&r, out, &outLen);
    int eof = pcapTxNext(&r, out, &outLen);
    pcapTxClose(&r);
    if (got != 1 || outLen != 11 + 24 || memcmp(out, rtHt, outLen) || eof != -1 || !r.eof || r.error) return 1;
  }
  // Truncated trailing bytes at EOF must set r.error.
  {
    int fds[2];
    if (pipe(fds)) return 1;
    uint8_t hdr[24] = {0};
    WPA_PUT_LE32(hdr, 0xa1b2c3d4u); WPA_PUT_LE16(hdr + 4, 2); WPA_PUT_LE16(hdr + 6, 4);
    WPA_PUT_LE32(hdr + 16, 65535); WPA_PUT_LE32(hdr + 20, DLT_IEEE802_11_RADIO);
    if (write(fds[1], hdr, 24) != 24 || write(fds[1], "short", 5) != 5) {
      close(fds[0]); close(fds[1]); return 1;
    }
    close(fds[1]);
    struct PcapTxReader r = {.fd = fds[0]};
    int fl = fcntl(fds[0], F_GETFL);
    if (fl < 0 || fcntl(fds[0], F_SETFL, fl | O_NONBLOCK)) { close(fds[0]); return 1; }
    uint8_t out[4200]; size_t outLen = 0;
    int eof = pcapTxNext(&r, out, &outLen);
    pcapTxClose(&r);
    if (eof != -1 || !r.eof || !r.error) return 1;
  }
  puts("PASS: Radiotap-in TX parser, 2.4G 40+/40- channel-spec lists and streaming PCAP reader");
  return 0;
}

#endif // T2U_MON_TX_H
