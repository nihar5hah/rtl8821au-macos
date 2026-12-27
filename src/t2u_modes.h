#if !defined(T2U_MODES_RADIO) && !defined(T2U_MODES_CORE_H)
#define T2U_MODES_CORE_H

// IBSS (Ad-Hoc) and Wi-Fi Direct (P2P discovery + Group Owner) support for RTL8811AU.

static struct {
  bool ibss, p2pScan, p2pGo;
  unsigned seconds;
} modesCfg;

static uint8_t apP2pIe[128];
static size_t apP2pIeLen;

// Build an IEEE 802.11 IBSS (Ad-Hoc) Beacon (cap=0x0002, IBSS Param Set IE 6 ATIM=0).
static size_t ibssBeacon(uint8_t buffer[512], const struct Beacon *ap, const uint8_t ownMac[6]) {
  if (!buffer || !ap || !ownMac || !ap->ssidLength || ap->ssidLength > 32 || !managedChannel(ap->channel))
    return 0;
  memset(buffer, 0, 512);
  buffer[0] = 0x80; // Beacon
  memset(buffer + 4, 0xff, 6);
  memcpy(buffer + 10, ownMac, 6);
  memcpy(buffer + 16, ap->bssid, 6);
  WPA_PUT_LE16(buffer + 32, 100);    // Beacon interval = 100 TU
  WPA_PUT_LE16(buffer + 34, 0x0002); // Capability: IBSS=1, ESS=0, Privacy=0
  size_t pos = 36;
  buffer[pos++] = 0; buffer[pos++] = ap->ssidLength;
  memcpy(buffer + pos, ap->ssid, ap->ssidLength); pos += ap->ssidLength;
  if (band24(ap->channel)) {
    static const uint8_t rates2g[8] = {0x82,0x84,0x8b,0x96,0x0c,0x12,0x18,0x24};
    static const uint8_t ext2g[4]   = {0x30,0x48,0x60,0x6c};
    buffer[pos++] = 1; buffer[pos++] = 8; memcpy(buffer + pos, rates2g, 8); pos += 8;
    buffer[pos++] = 3; buffer[pos++] = 1; buffer[pos++] = ap->channel; // DS Param
    buffer[pos++] = 6; buffer[pos++] = 2; buffer[pos++] = 0; buffer[pos++] = 0; // IBSS Param Set (ATIM=0)
    buffer[pos++] = 50; buffer[pos++] = 4; memcpy(buffer + pos, ext2g, 4); pos += 4;
  } else {
    static const uint8_t rates5g[8] = {0x8c,0x12,0x98,0x24,0xb0,0x48,0x60,0x6c};
    buffer[pos++] = 1; buffer[pos++] = 8; memcpy(buffer + pos, rates5g, 8); pos += 8;
    buffer[pos++] = 6; buffer[pos++] = 2; buffer[pos++] = 0; buffer[pos++] = 0; // IBSS Param Set (ATIM=0)
  }
  return pos <= 460 ? pos : 0;
}

// Build an IBSS peer-to-peer data frame (ToDS=0, FromDS=0, A1=dest, A2=own, A3=bssid).
static size_t ibssDataFrame(uint8_t buffer[4096], const uint8_t own[6], const uint8_t bssid[6],
                            const uint8_t dest[6], unsigned channel,
                            const uint8_t *snapPayload, size_t len) {
  if (!buffer || !own || !bssid || !dest || !snapPayload || !len || len > 1600) return 0;
  memset(buffer, 0, 64);
  uint8_t *frame = buffer + 40;
  frame[0] = 0x08; frame[1] = 0x00; // Data, ToDS=0, FromDS=0, plaintext
  memcpy(frame + 4, dest, 6);
  memcpy(frame + 10, own, 6);
  memcpy(frame + 16, bssid, 6);
  memcpy(frame + 24, snapPayload, len);
  txDescriptor(buffer, 24 + len, channel, 0);
  if (is_multicast_ether_addr(dest))
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) | (1u << 24));
  txChecksum(buffer);
  return 40 + 24 + len;
}

// Parse an inbound IBSS data frame (retains 4-byte FCS).
static bool ibssUnpackData(const uint8_t *frame, size_t len, const uint8_t own[6],
                           const uint8_t bssid[6], uint8_t srcOut[6],
                           const uint8_t **payloadOut, size_t *payloadLenOut) {
  if (!frame || len < 36 || (frame[0] != 0x08 && frame[0] != 0x88)) return false;
  if ((frame[1] & 0x47) != 0 || (frame[22] & 0x0f) != 0) return false; // ToDS=0, FromDS=0, unfragmented, unprotected
  if (frame[0] == 0x88 && ((frame[1] & 0x80) != 0 || (frame[24] & 0x80) != 0)) return false; // Reject QoS+HTC and A-MSDU
  if (memcmp(frame + 16, bssid, 6)) return false;
  if (!is_multicast_ether_addr(frame + 4) && memcmp(frame + 4, own, 6)) return false;
  if (!memcmp(frame + 10, own, 6) || !unicastMac(frame + 10)) return false;
  size_t hdr = frame[0] == 0x88 ? 26 : 24;
  if (len <= hdr + 4) return false;
  if (srcOut) memcpy(srcOut, frame + 10, 6);
  if (payloadOut) *payloadOut = frame + hdr;
  if (payloadLenOut) *payloadLenOut = len - hdr - 4;
  return true;
}

// Build a WFA Wi-Fi Direct P2P Vendor-Specific IE (OUI 50:6f:9a, Type 09).
static size_t p2pBuildIe(uint8_t out[128], const uint8_t devAddr[6],
                         const char *devName, unsigned listenCh, bool isGo) {
  if (!out || !devAddr || !devName) return 0;
  size_t nameLen = strlen(devName);
  if (nameLen > 32) nameLen = 32;
  size_t pos = 0;
  out[pos++] = 221; // WLAN_EID_VENDOR_SPECIFIC
  out[pos++] = 0;   // length filled below
  out[pos++] = 0x50; out[pos++] = 0x6f; out[pos++] = 0x9a; out[pos++] = 0x09;
  // Attr 2: P2P Capability (2B)
  out[pos++] = 2; WPA_PUT_LE16(out + pos, 2); pos += 2;
  out[pos++] = 0x25; // Service discovery + client discoverability + concurrent
  out[pos++] = isGo ? 0x09 : 0x00; // Group Owner + Intra-BSS distribution
  // Attr 3: P2P Device ID (6B)
  out[pos++] = 3; WPA_PUT_LE16(out + pos, 6); pos += 2;
  memcpy(out + pos, devAddr, 6); pos += 6;
  // Attr 6: Listen Channel (5B)
  out[pos++] = 6; WPA_PUT_LE16(out + pos, 5); pos += 2;
  out[pos++] = 'X'; out[pos++] = 'X'; out[pos++] = 0x04;
  out[pos++] = band24(listenCh) ? 81 : 115;
  out[pos++] = (uint8_t)listenCh;
  // Attr 13: P2P Device Info (6B addr + 2B cfgMethods + 8B primaryType + 1B secCount + 4B WPS name hdr + name)
  size_t infoLen = 6 + 2 + 8 + 1 + 4 + nameLen;
  if (pos + 3 + infoLen > 128) return 0;
  out[pos++] = 13; WPA_PUT_LE16(out + pos, (uint16_t)infoLen); pos += 2;
  memcpy(out + pos, devAddr, 6); pos += 6;
  WPA_PUT_BE16(out + pos, 0x0188); pos += 2; // Display + PBC
  static const uint8_t pcType[8] = {0x00,0x01,0x00,0x50,0xf2,0x04,0x00,0x01};
  memcpy(out + pos, pcType, 8); pos += 8;
  out[pos++] = 0; // 0 secondary device types
  WPA_PUT_BE16(out + pos, 0x1011); pos += 2; // WPS Device Name
  WPA_PUT_BE16(out + pos, (uint16_t)nameLen); pos += 2;
  memcpy(out + pos, devName, nameLen); pos += nameLen;
  out[1] = (uint8_t)(pos - 2);
  return pos;
}

// Scan 802.11 IEs for a WFA P2P IE (50:6f:9a:09) and extract peer identity/role.
static bool p2pParseIe(const uint8_t *ies, size_t iesLen,
                       uint8_t devAddrOut[6], char devNameOut[33], bool *isGoOut) {
  if (!ies || iesLen < 6) return false;
  bool found = false;
  if (devAddrOut) memset(devAddrOut, 0, 6);
  if (devNameOut) devNameOut[0] = 0;
  if (isGoOut) *isGoOut = false;
  for (size_t off = 0; off + 2 <= iesLen; ) {
    uint8_t eid = ies[off], elen = ies[off + 1];
    if (off + 2 + elen > iesLen) break;
    if (eid == 221 && elen >= 4 && ies[off + 2] == 0x50 && ies[off + 3] == 0x6f &&
        ies[off + 4] == 0x9a && ies[off + 5] == 0x09) {
      found = true;
      const uint8_t *p = ies + off + 6;
      size_t rem = elen - 4, aoff = 0;
      while (aoff + 3 <= rem) {
        uint8_t attr = p[aoff];
        uint16_t alen = WPA_GET_LE16(p + aoff + 1);
        if (aoff + 3 + alen > rem) break;
        const uint8_t *val = p + aoff + 3;
        if (attr == 2 && alen >= 2 && isGoOut) *isGoOut = (val[1] & 1) != 0;
        else if (attr == 3 && alen == 6 && devAddrOut) memcpy(devAddrOut, val, 6);
        else if (attr == 13 && alen >= 21) {
          if (devAddrOut) memcpy(devAddrOut, val, 6);
          unsigned secCnt = val[16];
          size_t nameOff = 17u + (size_t)secCnt * 8u;
          if (nameOff + 4 <= alen && WPA_GET_BE16(val + nameOff) == 0x1011) {
            uint16_t nlen = WPA_GET_BE16(val + nameOff + 2);
            if (nameOff + 4 + nlen <= alen && devNameOut) {
              size_t copy = nlen > 32 ? 32 : nlen;
              memcpy(devNameOut, val + nameOff + 4, copy);
              devNameOut[copy] = 0;
            }
          }
        }
        aoff += 3 + alen;
      }
    }
    off += 2 + elen;
  }
  return found;
}

static size_t p2pProbeRequest(uint8_t buffer[512], const uint8_t own[6], unsigned channel) {
  memset(buffer, 0, 512);
  uint8_t *frame = buffer + 40;
  frame[0] = 0x40; // Probe Request
  memset(frame + 4, 0xff, 6);
  memcpy(frame + 10, own, 6);
  memset(frame + 16, 0xff, 6);
  size_t pos = 24;
  frame[pos++] = 0; frame[pos++] = 7;
  memcpy(frame + pos, "DIRECT-", 7); pos += 7;
  // WFA P2P requires OFDM rates only (no 11b CCK rates).
  static const uint8_t ofdmRates[8] = {0x8c,0x12,0x98,0x24,0xb0,0x48,0x60,0x6c};
  frame[pos++] = 1; frame[pos++] = 8; memcpy(frame + pos, ofdmRates, 8); pos += 8;
  uint8_t p2pIe[128];
  size_t p2pLen = p2pBuildIe(p2pIe, own, "t2u-p2p", channel, false);
  if (!p2pLen || pos + p2pLen > 460) return 0;
  memcpy(frame + pos, p2pIe, p2pLen); pos += p2pLen;
  txDescriptor(buffer, pos, channel, 18); // MGMT queue, OFDM 6M
  WPA_PUT_LE32(buffer + 16, 0x1f00 | 4u); // 6 Mbps OFDM
  txChecksum(buffer);
  return 40 + pos;
}

static bool p2pBuildSsid(const uint8_t own[6], const char *suffix, char out[33]) {
  if (!own || !suffix || !*suffix) return false;
  static const char hex[] = "0123456789ABCDEF";
  char tag[3] = {hex[own[4] >> 4], hex[own[5] & 15], 0};
  int n = snprintf(out, 33, "DIRECT-%s-%s", tag, suffix);
  return n >= 11 && n <= 32;
}

static int modesSelftest(void) {
#define M_CHECK(c) do { if (!(c)) { fprintf(stderr, "modesSelftest failed: %s\n", #c); return 1; } } while (0)
  const uint8_t own[6] = {0x30,0xde,0x4b,0xa9,0x48,0x9f};
  const uint8_t bssid[6] = {0x02,0xde,0x4b,0xaa,0xbb,0xcc};
  const uint8_t peer[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
  struct Beacon ib = {.channel=6, .ssid="AdHocTest", .ssidLength=9};
  memcpy(ib.bssid, bssid, 6);
  uint8_t bcn[512];
  size_t bLen = ibssBeacon(bcn, &ib, own);
  M_CHECK(bLen > 36 && WPA_GET_LE16(bcn + 34) == 0x0002);
  bool foundAtim = false;
  for (size_t o = 36; o + 2 <= bLen; o += 2 + bcn[o + 1])
    if (bcn[o] == 6 && bcn[o + 1] == 2 && bcn[o + 2] == 0 && bcn[o + 3] == 0) foundAtim = true;
  M_CHECK(foundAtim);

  // IBSS peer-to-peer ToDS=0/FromDS=0 data round-trip.
  uint8_t tx[4096], src[6];
  const uint8_t snap[16] = {0xaa,0xaa,3,0,0,0,0x08,0x06,0,1,8,0,6,4,0,1};
  size_t dLen = ibssDataFrame(tx, peer, bssid, own, 6, snap, sizeof(snap));
  M_CHECK(dLen == 40 + 24 + sizeof(snap) && tx[40] == 0x08 && tx[41] == 0x00);
  const uint8_t *pay = NULL; size_t payLen = 0;
  // Pass MPDU + 4B synthetic FCS.
  M_CHECK(ibssUnpackData(tx + 40, dLen - 40 + 4, own, bssid, src, &pay, &payLen));
  M_CHECK(payLen == sizeof(snap) && !memcmp(pay, snap, sizeof(snap)) && !memcmp(src, peer, 6));
  // Wrong BSSID rejected.
  tx[40 + 16] ^= 1;
  M_CHECK(!ibssUnpackData(tx + 40, dLen - 40 + 4, own, bssid, src, &pay, &payLen));
  tx[40 + 16] ^= 1;
  // Fragmented, QoS+HTC, and A-MSDU frames rejected.
  tx[40 + 1] |= 0x04;
  M_CHECK(!ibssUnpackData(tx + 40, dLen - 40 + 4, own, bssid, src, &pay, &payLen));
  tx[40 + 1] &= (uint8_t)~0x04;
  tx[40 + 22] |= 0x01;
  M_CHECK(!ibssUnpackData(tx + 40, dLen - 40 + 4, own, bssid, src, &pay, &payLen));
  tx[40 + 22] &= 0xf0;
  uint8_t qosFrame[64] = {0};
  qosFrame[0] = 0x88;
  memcpy(qosFrame + 4, own, 6);
  memcpy(qosFrame + 10, peer, 6);
  memcpy(qosFrame + 16, bssid, 6);
  qosFrame[24] = 0x80; // A-MSDU present
  M_CHECK(!ibssUnpackData(qosFrame, 48, own, bssid, src, &pay, &payLen));
  qosFrame[24] = 0x00;
  qosFrame[1] = 0x80; // QoS+HTC
  M_CHECK(!ibssUnpackData(qosFrame, 48, own, bssid, src, &pay, &payLen));

  // Wi-Fi Direct P2P IE build & parse round-trip + Probe Request + GO SSID.
  uint8_t p2pIe[128], parsedAddr[6];
  char parsedName[33];
  bool isGo = false;
  size_t ieLen = p2pBuildIe(p2pIe, own, "MacT2U", 6, true);
  M_CHECK(ieLen > 30 && p2pParseIe(p2pIe, ieLen, parsedAddr, parsedName, &isGo));
  M_CHECK(isGo && !memcmp(parsedAddr, own, 6) && !strcmp(parsedName, "MacT2U"));
  uint8_t probe[512];
  size_t pLen = p2pProbeRequest(probe, own, 1);
  M_CHECK(pLen > 70 && probe[40] == 0x40);
  M_CHECK(p2pParseIe(probe + 64, pLen - 64, parsedAddr, parsedName, &isGo) && !isGo && !strcmp(parsedName, "t2u-p2p"));
  char goSsid[33];
  M_CHECK(p2pBuildSsid(own, "TestGO", goSsid) && !strncmp(goSsid, "DIRECT-", 7) && strstr(goSsid, "TestGO"));
#undef M_CHECK
  puts("PASS: IBSS beacon/data framing and Wi-Fi Direct P2P IE/ProbeReq/GO-SSID checks");
  return 0;
}

#endif // !T2U_MODES_RADIO && !T2U_MODES_CORE_H

#if defined(T2U_MODES_RADIO) && !defined(T2U_MODES_RADIO_H)
#define T2U_MODES_RADIO_H

static int modesWriteMac(libusb_device_handle *usb, uint16_t reg, const uint8_t mac[6]) {
  TRY(writeReg(usb, reg, 4, WPA_GET_LE32(mac)));
  return writeReg(usb, (uint16_t)(reg + 4), 2, WPA_GET_LE16(mac + 4));
}

static int ibssRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                         const char *ssid, unsigned channel, unsigned seconds) {
  if (!ssid || !*ssid || strlen(ssid) > 32 || !managedChannel(channel))
    return LIBUSB_ERROR_INVALID_PARAM;
  struct Beacon ap = {.channel=(uint8_t)channel, .ssidLength=(uint8_t)strlen(ssid)};
  memcpy(ap.ssid, ssid, ap.ssidLength);
  uint8_t ownMac[6];
  memcpy(ownMac, activeOwnMac(efuse), 6);
  // Locally-administered IBSS BSSID derived from adapter MAC + random bytes.
  if (os_get_random(ap.bssid, 6)) return LIBUSB_ERROR_OTHER;
  ap.bssid[0] = (uint8_t)((ap.bssid[0] | 0x02) & ~0x01);
  unsigned l1 = 0;
  TRY(setRadioChannel(usb, efuse, channel, 20, &l1));
  TRY(calibrateChannelRadio(usb, channel, 20));
  forceDfsTxNotice(channel);
  TRY(programChannelTxPower(usb, efuse, channel, 20, 0));
  // Upload IBSS beacon to reserved page.
  uint8_t bcnBuf[552];
  size_t bcnLen = ibssBeacon(bcnBuf + 40, &ap, ownMac);
  if (!bcnLen) return LIBUSB_ERROR_INVALID_PARAM;
  memset(bcnBuf, 0, 40);
  WPA_PUT_LE32(bcnBuf, (uint32_t)bcnLen | (40u << 16) | (1u << 26) | (1u << 27));
  WPA_PUT_LE32(bcnBuf + 4, 16u << 8); // QSEL_BEACON
  WPA_PUT_LE32(bcnBuf + 12, (1u << 8) | (1u << 15) | (1u << 16));
  WPA_PUT_LE32(bcnBuf + 16, band24(channel) ? 0u : 4u);
  txChecksum(bcnBuf);
  TRY(writeReg(usb, 0x522, 1, 0xff));
  TRY(updateReg(usb, 0x550, 1, 0x08, 0));
  TRY(writeReg(usb, 0x20a, 1, 1));
  TRY(transmitFrame(usb, 0x09, bcnBuf, 40 + bcnLen));
  bool valid = false;
  for (unsigned i = 0; i < 20; i++) {
    uint32_t v = 0; TRY(readReg(usb, 0x20a, 1, &v));
    if (v & 1) { valid = true; break; }
    usleep(5000);
  }
  if (!valid) return LIBUSB_ERROR_IO;
  // Program IBSS MAC identity, net_type=1 (Ad-Hoc), TSF merge enabled, ATIM=0.
  TRY(modesWriteMac(usb, 0x610, ownMac));
  TRY(modesWriteMac(usb, 0x618, ap.bssid));
  TRY(updateReg(usb, 0x102, 1, 3, 1)); // NET_TYPE_ADHOC = 1
  TRY(writeReg(usb, 0x554, 2, 100));   // Beacon interval = 100 TU
  TRY(writeReg(usb, 0x55a, 2, 0));     // ATIM window = 0
  TRY(writeReg(usb, 0x6a0, 2, 0xffff)); // Accept mgmt (beacons + probe req)
  TRY(writeReg(usb, 0x6a4, 2, 0xffff)); // Accept data
  // RCR: accept unicast+multicast+broadcast+mgmt+data, NO CBSSID_DATA (multi-peer IBSS).
  TRY(writeReg(usb, 0x608, 4, 0x9000380e));
  TRY(writeReg(usb, 0x522, 1, 0x00));
  TRY(writeReg(usb, 0x550, 1, 0x08));  // EN_BCN_FUNCTION (TSF merge active)
  printf("IBSS (Ad-Hoc) started: ssid=\"%s\" channel=%u bssid=%02x:%02x:%02x:%02x:%02x:%02x ip=192.168.78.1\n",
         ssid, channel, ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4], ap.bssid[5]);
  int result = rxStart(usb);
  if (result < 0) goto cleanup;
  uint64_t startMs = monotonicMs();
  unsigned probes = 0, dataRx = 0, replies = 0;
  uint32_t localIp = 0xc0a84e01u; // 192.168.78.1
  while (!interrupted) {
    uint64_t now = monotonicMs();
    if (seconds && now != UINT64_MAX && now - startMs >= (uint64_t)seconds * 1000) break;
    uint8_t *buf = NULL; int recvd = 0;
    int r = rxRead(usb, &buf, &recvd, -1, -1, 100);
    if (r == LIBUSB_ERROR_TIMEOUT) continue;
    if (r < 0) { result = r; break; }
    for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
      struct RxRecord rx;
      if (decodeRx(buf + off, (size_t)recvd - off, &rx)) break;
      off += rx.consumed;
      if (rx.bad || rx.c2h) continue;
      // Respond to matching/wildcard Probe Requests.
      if (rx.length >= 30 && rx.frame[0] == 0x40 && unicastMac(rx.frame + 10)) {
        struct ieee802_11_elems el;
        if (ieee802_11_parse_elems(rx.frame + 24, rx.length - 28, &el, 0) != ParseFailed &&
            (!el.ssid_len || (el.ssid_len == ap.ssidLength && !memcmp(el.ssid, ap.ssid, ap.ssidLength)))) {
          uint8_t pr[552];
          size_t plen = ibssBeacon(pr + 40, &ap, ownMac);
          if (plen) {
            pr[40] = 0x50; // Probe Response
            memcpy(pr + 44, rx.frame + 10, 6);
            txDescriptor(pr, plen, channel, 18);
            if (!transmitFrame(usb, 0x09, pr, 40 + plen)) probes++;
          }
        }
        continue;
      }
      // Handle IBSS peer-to-peer ARP & ICMP Echo for 192.168.78.1.
      uint8_t peerMac[6]; const uint8_t *pay = NULL; size_t payLen = 0;
      if (ibssUnpackData(rx.frame, rx.length, ownMac, ap.bssid, peerMac, &pay, &payLen)) {
        dataRx++;
        uint8_t replySnap[1508]; size_t rLen = 0;
        if (validArp(pay, payLen, peerMac) &&
            WPA_GET_BE16(pay + 14) == 1 && WPA_GET_BE32(pay + 32) == localIp) {
          uint32_t senderIp = WPA_GET_BE32(pay + 22);
          arpPacket(replySnap, 2, ownMac, localIp, peerMac, senderIp);
          rLen = 36;
        } else if (payLen >= 36 && !memcmp(pay, "\xaa\xaa\x03\0\0\0\x08\x00", 8) &&
                   pay[8] == 0x45 && pay[17] == 1 && WPA_GET_BE32(pay + 24) == localIp &&
                   pay[28] == 8 && pay[29] == 0 && payLen <= sizeof(replySnap)) {
          uint16_t totalLen = WPA_GET_BE16(pay + 10);
          size_t icmpLen = totalLen >= 28 ? (size_t)(totalLen - 20) : 0;
          if (totalLen >= 28 && (size_t)totalLen <= payLen - 8 &&
              (WPA_GET_BE16(pay + 14) & 0x3fffu) == 0 &&
              internetChecksum(pay + 8, 20, 0) == 0 &&
              internetChecksum(pay + 28, icmpLen, 0) == 0) {
            size_t copyLen = 8u + totalLen;
            memcpy(replySnap, pay, copyLen);
            memcpy(replySnap + 20, pay + 24, 4);
            memcpy(replySnap + 24, pay + 20, 4);
            replySnap[18] = 0; replySnap[19] = 0;
            uint16_t ipSum = internetChecksum(replySnap + 8, 20, 0);
            WPA_PUT_BE16(replySnap + 18, ipSum);
            replySnap[28] = 0; // ICMP Echo Reply
            replySnap[30] = 0; replySnap[31] = 0;
            uint16_t icSum = internetChecksum(replySnap + 28, icmpLen, 0);
            WPA_PUT_BE16(replySnap + 30, icSum);
            rLen = copyLen;
          }
        }
        if (rLen) {
          uint8_t tx[4096];
          size_t txLen = ibssDataFrame(tx, ownMac, ap.bssid, peerMac, channel, replySnap, rLen);
          if (txLen && !transmitFrame(usb, 0x08, tx, txLen)) replies++;
        }
      }
    }
  }
  result = afterCleanup(result, rxStop());
  printf("IBSS summary: probe_replies=%u data_rx=%u arp_icmp_replies=%u\n", probes, dataRx, replies);
cleanup:
  (void)writeReg(usb, 0x550, 1, 0x10);
  (void)writeReg(usb, 0x522, 1, 0xff);
  (void)updateReg(usb, 0x102, 1, 3, 0);
  return result;
}

static int p2pScanRadio(libusb_device_handle *usb, const uint8_t efuse[512], unsigned seconds) {
  if (!seconds) seconds = 6;
  static const unsigned social[3] = {1, 6, 11};
  const uint8_t *own = activeOwnMac(efuse);
  TRY(modesWriteMac(usb, 0x610, own));
  TRY(writeReg(usb, 0x6a0, 2, 0xffff)); // Accept beacons, probe resp, action
  TRY(writeReg(usb, 0x608, 4, 0x9000200e));
  TRY(writeReg(usb, 0x522, 1, 0x00));
  struct { uint8_t mac[6]; unsigned ch; int sig; bool isGo; char name[33]; } peers[32];
  unsigned peerCount = 0;
  printf("Wi-Fi Direct P2P scan on social channels 1, 6, 11 for %us...\n", seconds);
  int result = rxStart(usb);
  if (result < 0) goto done;
  uint64_t startMs = monotonicMs();
  unsigned idx = 0;
  while (!interrupted) {
    uint64_t now = monotonicMs();
    if (now != UINT64_MAX && now - startMs >= (uint64_t)seconds * 1000) break;
    unsigned ch = social[idx++ % 3];
    unsigned l1 = 0;
    result = setRadioChannel(usb, efuse, ch, 20, &l1);
    if (result < 0) goto stopRx;
    result = programChannelTxPower(usb, efuse, ch, 20, 0);
    if (result < 0) goto stopRx;
    uint8_t probe[512];
    size_t pLen = p2pProbeRequest(probe, own, ch);
    if (pLen) (void)transmitFrame(usb, 0x09, probe, pLen);
    uint64_t dwellEnd = monotonicMs() + 300;
    while (!interrupted && monotonicMs() < dwellEnd) {
      uint8_t *buf = NULL; int recvd = 0;
      int r = rxRead(usb, &buf, &recvd, -1, -1, 50);
      if (r == LIBUSB_ERROR_TIMEOUT) continue;
      if (r < 0) { result = r; goto stopRx; }
      for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
        struct RxRecord rx;
        if (decodeRx(buf + off, (size_t)recvd - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h || rx.length < 40) continue;
        uint8_t st = rx.frame[0];
        const uint8_t *ies = NULL; size_t iesLen = 0;
        if (st == 0x80 || st == 0x50) { ies = rx.frame + 36; iesLen = rx.length - 40; }
        else if (st == 0xd0 && rx.frame[24] == 4 && rx.length > 36) {
          ies = rx.frame + 32; iesLen = rx.length - 36;
        }
        if (!ies) continue;
        uint8_t devAddr[6]; char devName[33]; bool isGo = false;
        if (!p2pParseIe(ies, iesLen, devAddr, devName, &isGo)) continue;
        const uint8_t *id = unicastMac(devAddr) ? devAddr : rx.frame + 10;
        bool seen = false;
        for (unsigned j = 0; j < peerCount; j++)
          if (!memcmp(peers[j].mac, id, 6)) { seen = true; break; }
        if (!seen && peerCount < COUNT(peers)) {
          memcpy(peers[peerCount].mac, id, 6);
          peers[peerCount].ch = ch;
          peers[peerCount].sig = rx.hasSignal ? rx.signalDbm : 0;
          peers[peerCount].isGo = isGo;
          snprintf(peers[peerCount].name, sizeof(peers[peerCount].name), "%s",
                   devName[0] ? devName : "(unnamed)");
          printf("P2P peer: mac=%02x:%02x:%02x:%02x:%02x:%02x ch=%u rssi=%ddBm role=%s name=\"",
                 id[0], id[1], id[2], id[3], id[4], id[5], ch,
                 peers[peerCount].sig, isGo ? "GO" : "Device");
          for (const unsigned char *np = (const unsigned char *)peers[peerCount].name; *np; np++) {
            if (*np >= 0x20 && *np < 0x7f && *np != '"' && *np != '\\') putchar((int)*np);
            else printf("\\x%02x", *np);
          }
          puts("\"");
          if (jsonOutput) {
            printf("{\"type\":\"p2p_peer\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"channel\":%u,\"rssi_dbm\":%d,\"role\":\"%s\",\"name\":",
                   id[0], id[1], id[2], id[3], id[4], id[5], ch,
                   peers[peerCount].sig, isGo ? "GO" : "Device");
            jsonPrintEscaped((const uint8_t *)peers[peerCount].name, strlen(peers[peerCount].name));
            puts("}");
          }
          peerCount++;
        }
      }
    }
  }
stopRx:
  result = afterCleanup(result, rxStop());
done:
  (void)writeReg(usb, 0x522, 1, 0xff);
  printf("P2P scan complete: %u peer(s) found\n", peerCount);
  return result;
}

static int p2pGoRadio(libusb_device_handle *usb, const uint8_t efuse[512],
                      const char *ssidSuffix, unsigned channel, const uint8_t pmk[32]) {
  if (!ssidSuffix || !pmk) return LIBUSB_ERROR_INVALID_PARAM;
  char goSsid[33];
  const uint8_t *own = activeOwnMac(efuse);
  if (!p2pBuildSsid(own, ssidSuffix, goSsid)) return LIBUSB_ERROR_INVALID_PARAM;
  apP2pIeLen = p2pBuildIe(apP2pIe, own, ssidSuffix, channel, true);
  if (!apP2pIeLen) return LIBUSB_ERROR_INVALID_PARAM;
  printf("Wi-Fi Direct Group Owner starting: ssid=\"%s\" channel=%u\n", goSsid, channel);
  int res = apRadioTest(usb, efuse, goSsid, channel, pmk);
  apP2pIeLen = 0;
  return res;
}

#endif // T2U_MODES_RADIO && !T2U_MODES_RADIO_H
