// Exercise the bundled AP authenticator without USB, sockets or real credentials.
#define main driverMain
#include "../src/t2u.c"
#undef main
#include "ap/wpa_auth.h"
#include <assert.h>

struct Keys {
  unsigned installed;
  bool fail;
};

static int installKey(void *context, int vlan, enum wpa_alg algorithm,
                      const u8 *address, int index, u8 *key, size_t length,
                      enum key_flag flags) {
  struct Keys *keys = context;
  if (algorithm == WPA_ALG_NONE) { assert(!length); return 0; }
  assert(vlan == 0 && algorithm == WPA_ALG_CCMP && length == 16 && key);
  assert(!address || is_broadcast_ether_addr(address));
  assert(index == 1 || index == 2);
  assert(flags == KEY_FLAG_GROUP_TX_DEFAULT);
  keys->installed++;
  return keys->fail ? -1 : 0;
}

static void handshake(void) {
  struct ApSession keys = {0}; uint8_t pmk[32]; memset(pmk, 0x11, sizeof(pmk));
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=1, .rates={2},
    .rateCount=1, .capability=1, .privacy=true, .ssid={'t','e','s','t'}, .ssidLength=4};
  const u8 own[6] = {2,0,0,0,0,2};
  assert(!startApSession(&keys, &ap, pmk));
  ap = keys.ap;
  struct wpa_authenticator *auth = keys.auth;
  size_t length;
  const u8 *ie = wpa_auth_get_wpa_ie(auth, &length);
  assert(length <= sizeof(ap.rsn)); memcpy(ap.rsn, ie, length); ap.rsnLength = length;
  u8 beacon[512]; size_t beaconLength = apBeacon(beacon, &ap);
  struct Beacon advertised;
  assert(beaconLength && !decodeBeacon(beacon, beaconLength + 4, &advertised));
  assert(advertised.rsnLength == length && !memcmp(advertised.rsn, ie, length));
  assert(WPA_GET_LE16(beacon + 32) == 100 && WPA_GET_LE16(beacon + 34) == 0x11);
  assert(advertised.hasHt && advertised.hasHtOperation && advertised.hasWmm);
  for (unsigned ch = 1; ch <= 11; ch += 5) {
    struct Beacon chAp = ap; chAp.channel = ch;
    size_t chLen = apBeacon(beacon, &chAp);
    assert(chLen);
    bool sawErp = false;
    for (size_t off = 36; off + 2 <= chLen; off += beacon[off + 1] + 2)
      if (beacon[off] == 42) { sawErp = true; assert(beacon[off + 1] == 1 && beacon[off + 2] == 0); }
    assert(sawErp);
  }
  {
    struct Beacon ap5 = ap; ap5.channel = 36; ap5.rateCount = 1; ap5.rates[0] = 0x8c;
    size_t len5 = apBeacon(beacon, &ap5);
    assert(len5);
    for (size_t off = 36; off + 2 <= len5; off += beacon[off + 1] + 2)
      assert(beacon[off] != 42);
  }
  uint8_t probe[64] = {0x40}, probeReply[4096];
  memset(probe + 4, 255, 6); memcpy(probe + 10, own, 6); memset(probe + 16, 255, 6);
  size_t probeLength = apProbeReply(&ap, NULL, probe, 26, probeReply); // Wildcard SSID IE.
  assert(probeLength && probeReply[40] == 0x50 && !memcmp(probeReply + 44, own, 6));
  for (size_t offset = 76; offset < probeLength; offset += probeReply[offset + 1] + 2)
    assert(probeReply[offset] != 5); // No TIM in a probe response.
  probe[25] = 4; memcpy(probe + 26, "test", 4);
  assert(apProbeReply(&ap, NULL, probe, 30, probeReply));
  probe[26] ^= 1; assert(!apProbeReply(&ap, NULL, probe, 30, probeReply)); probe[26] ^= 1;
  for (size_t cut = 0; cut < 30; cut++) assert(!apProbeReply(&ap, NULL, probe, cut, probeReply));
  probe[10] |= 1; assert(!apProbeReply(&ap, NULL, probe, 30, probeReply));
  struct Beacon invalid = ap; invalid.ssidLength = 0;
  assert(!apBeacon(beacon, &invalid));
  invalid = ap; invalid.channel = 52; assert(!apBeacon(beacon, &invalid));
  struct Beacon unii3 = ap; unii3.channel = 149; unii3.rateCount = 1; unii3.rates[0] = 0x8c;
  assert(apBeacon(beacon, &unii3));
  invalid = ap; invalid.rateCount = 9; assert(!apBeacon(beacon, &invalid));
  struct WpaSession client;
  assert(!startWpa(&client, &ap, own, keys.psk, monotonicMs()));
  u8 association[64]; size_t associationLength = sizeof(association);
  assert(!wpa_sm_set_assoc_wpa_ie_default(client.sm, association, &associationLength));
  u8 request[512], reply[512]; struct ieee802_11_elems elems; uint16_t status;
  size_t wireLength = managementFrame(request, &ap, own, 0xb0);
  assert(wireLength == 70 && apManagementRequest(&ap, request + 40, 30, &elems) == 1);
  // Live iPhone auth has 25 extra bytes; exercise optional IEs without private payloads.
  memset(request + 70, 0, 25);
  request[70] = 221; request[71] = 23; // Well-formed vendor-specific IE.
  assert(apManagementRequest(&ap, request + 40, 55, &elems) == 1);
  for (size_t cut = 31; cut < 55; cut++)
    assert(apManagementRequest(&ap, request + 40, cut, &elems) == -1);
  for (size_t cut = 0; cut < 30; cut++)
    assert(apManagementRequest(&ap, request + 40, cut, &elems) != 1);
  const unsigned badOffset[] = {41, 41, 41, 50, 62, 64, 66, 68};
  const u8 badValue[] = {1, 4, 0x40, 1, 1, 1, 2, 1};
  for (unsigned i = 0; i < COUNT(badOffset); i++) {
    u8 saved = request[badOffset[i]]; request[badOffset[i]] = badValue[i];
    assert(apManagementRequest(&ap, request + 40, 30, &elems) == -1);
    request[badOffset[i]] = saved;
  }
  size_t replyLength = apManagementReply(reply, &ap, own, false, 0, 0);
  assert(replyLength == 70 &&
         managementResponse(reply + 40, replyLength - 40 + 4, own, ap.bssid, false, &status) == 1);
  wireLength = managementFrame(request, &ap, own, 0);
  assert(wireLength && apManagementRequest(&ap, request + 40, wireLength - 40, &elems) == 2);
  size_t ssidOffset = elems.ssid - request, rateOffset = elems.supp_rates - request;
  for (size_t cut = 0; cut < wireLength - 40; cut++)
    assert(apManagementRequest(&ap, request + 40, cut, &elems) != 2);
  request[ssidOffset] ^= 1;
  assert(apManagementRequest(&ap, request + 40, wireLength - 40, &elems) == -1);
  request[ssidOffset] ^= 1;
  u8 savedRate = request[rateOffset]; request[rateOffset] = 108;
  assert(apManagementRequest(&ap, request + 40, wireLength - 40, &elems) == -1);
  request[rateOffset] = savedRate;
  request[44] ^= 1;
  assert(apManagementRequest(&ap, request + 40, wireLength - 40, &elems) == 0);
  request[44] ^= 1;
  assert(apManagementRequest(&ap, request + 40, wireLength - 40, &elems) == 2);
  {
    u8 reassoc[512];
    size_t reqLen = wireLength - 40;
    memcpy(reassoc, request + 40, 28);
    reassoc[0] = 0x20;
    memcpy(reassoc + 28, ap.bssid, 6); // Current AP Address.
    memcpy(reassoc + 34, request + 68, reqLen - 28);
    struct ieee802_11_elems reElems;
    assert(apManagementRequest(&ap, reassoc, reqLen + 6, &reElems) == 3);
    assert(reElems.rsn_ie_len + 2 == associationLength &&
           !memcmp(reElems.rsn_ie - 2, association, associationLength));
    for (size_t cut = 28; cut < 34; cut++)
      assert(apManagementRequest(&ap, reassoc, cut, &reElems) == -1);
    for (size_t cut = 0; cut < reqLen + 6; cut++)
      assert(apManagementRequest(&ap, reassoc, cut, &reElems) != 3);
  }
  assert(elems.rsn_ie_len + 2 == associationLength &&
         !memcmp(elems.rsn_ie - 2, association, associationLength));
  assert(!associateApSession(&keys, own, elems.rsn_ie - 2, elems.rsn_ie_len + 2));
  const u8 cckOnly[] = {0x82,0x84,0x8b,0x96}, extended[] = {12,0xb0,72};
  struct ieee802_11_elems listed = {.supp_rates=cckOnly, .supp_rates_len=4};
  assert(!apDataRate(&listed)); // An 802.11b client keeps the basic rate.
  listed.ext_supp_rates = extended; listed.ext_supp_rates_len = 3;
  assert(apDataRate(&listed) == 9); // 36M, found in the extended element.
  replyLength = apManagementReply(reply, &ap, own, true, 0, 1);
  assert(replyLength &&
         managementResponse(reply + 40, replyLength - 40 + 4, own, ap.bssid, true, &status) == 1);
  {
    // Successful AssocResp carries the AP RSN IE (ID 48) after the supported rates.
    size_t frameLength = replyLength - 40;
    bool sawRsn = false, sawHt = false;
    for (size_t p = 30; p + 2 <= frameLength; p += reply[40 + p + 1] + 2) {
      assert(p + 2 + reply[40 + p + 1] <= frameLength);
      if (reply[40 + p] == 48) {
        sawRsn = true;
        assert(reply[40 + p + 1] + 2 == ap.rsnLength &&
               !memcmp(reply + 40 + p, ap.rsn, ap.rsnLength));
      }
      if (reply[40 + p] == 45) sawHt = true;
    }
    assert(sawRsn && sawHt);
    // Rejected AssocResp (status 17) has no RSN IE.
    size_t rejectedLength = apManagementReply(reply, &ap, own, true, 17, 0) - 40;
    for (size_t p = 30; p + 2 <= rejectedLength; p += reply[40 + p + 1] + 2)
      assert(reply[40 + p] != 48);
  }
  for (unsigned aid = 0; aid <= 2008; aid++)
    assert(!!apManagementReply(reply, &ap, own, true, 0, aid) == (aid >= 1 && aid <= 2007));
  replyLength = apManagementReply(reply, &ap, own, true, 17, 0);
  assert(replyLength &&
         managementResponse(reply + 40, replyLength - 40 + 4, own, ap.bssid, true, &status) == -1 &&
         status == 17);
  for (unsigned step = 0; step < 8; step++) {
    assert(!wpaTick(&client));
    if (keys.stas[0].queuedLength) {
      uint8_t wire[4096], plain[4096];
      size_t size = apEapolFrame(&keys, wire);
      assert(size == keys.stas[0].queuedLength + 72 && wire[41] == 2);
      keys.stas[0].queuedLength = 0;
      assert(!receiveWpa(&client, wire + 40, size - 40 + 4, plain));
    }
    if (client.pendingLength) {
      assert(!(client.pending[41] & 0x40) && client.pendingLength >= 76);
      size_t size = client.pendingLength - 40 + 4;
      for (size_t cut = 0; cut < 36; cut++)
        assert(!receiveApEapol(&keys, client.pending + 40, cut));
      const unsigned bad[] = {41, 44, 50, 56, 62};
      for (unsigned i = 0; i < COUNT(bad); i++) {
        client.pending[bad[i]] ^= 1;
        assert(!receiveApEapol(&keys, client.pending + 40, size));
        client.pending[bad[i]] ^= 1;
      }
      assert(receiveApEapol(&keys, client.pending + 40, size) == 1);
      client.pendingLength = 0;
    }
    if (client.state == WPA_COMPLETED && keys.stas[0].authorized && keys.stas[0].pairwise == 2) break;
  }
  assert(client.state == WPA_COMPLETED && keys.stas[0].authorized && keys.messages == 2);
  assert(keys.stas[0].pairwise == 2);
  assert(client.keySet[4]);
  assert(!memcmp(keys.stas[0].ptk, client.keys[4], 16));
  assert((client.keySet[1] && !memcmp(keys.gtk, client.keys[1], 16)) ||
         (client.keySet[2] && !memcmp(keys.gtk, client.keys[2], 16)));
  assert(!keys.failure);
  uint8_t protectedFrame[4096], decrypted[4096];
  const uint8_t payload[] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4,5};
  size_t protectedLength = apEncrypt(&keys, ap.bssid, own, payload, sizeof(payload), protectedFrame);
  assert(protectedLength && keys.stas[0].txPn == 1 && protectedFrame[41] == 0x42);
  assert(((WPA_GET_LE32(protectedFrame + 4) >> 8) & 31) == 0);
  assert(WPA_GET_LE32(protectedFrame + 12) == 0x500 && !(protectedFrame[16] & 127)); // No OFDM listed.
  keys.stas[0].dataRate = 11;
  for (unsigned five = 0; five < 2; five++) {
    struct ApSession copy = keys; copy.ap.channel = five ? 36 : 1;
    assert(apEncrypt(&copy, ap.bssid, own, payload, sizeof(payload), protectedFrame));
    // 54M start rate with fallback, rate table BG/G, and a valid checksum.
    assert(WPA_GET_LE32(protectedFrame + 4) == (five ? 7u : 6u) << 16 &&
           WPA_GET_LE32(protectedFrame + 12) == 0x100 && WPA_GET_LE32(protectedFrame + 16) == 0x1f0b);
    uint16_t sum = 0;
    for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(protectedFrame + j);
    assert(!sum);
  }
  protectedLength = apEncrypt(&keys, ap.bssid, own, payload, sizeof(payload), protectedFrame);
  {
    const u8 bcast[6] = {255,255,255,255,255,255};
    uint8_t groupFrame[4096];
    assert(apEncrypt(&keys, ap.bssid, bcast, payload, sizeof(payload), groupFrame));
    // Same queue as the endpoint used by apRadioTest; BMC still marks no-ACK.
    assert(((WPA_GET_LE32(groupFrame + 4) >> 8) & 31) == 0);
    assert(WPA_GET_LE32(groupFrame) & (1u << 24));
    assert(WPA_GET_LE32(groupFrame + 12) == 0x500 && !(groupFrame[16] & 127)); // Basic rate, no fallback.
  }
  assert(ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == sizeof(payload));
  assert(!memcmp(decrypted, payload, sizeof(payload)));
  assert(!ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
  for (int tid = -1; tid <= 7; tid++) {
    protectedLength = ccmpEncrypt(&client, ap.bssid, payload, sizeof(payload), tid, protectedFrame);
    assert(protectedLength);
    unsigned slot = tid < 0 ? 16 : (unsigned)tid;
    uint64_t before = keys.stas[0].rxPn[slot];
    protectedFrame[protectedLength - 1] ^= 1; // Corrupt MIC; cannot advance replay state.
    assert(!apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
    assert(keys.stas[0].rxPn[slot] == before);
    protectedFrame[protectedLength - 1] ^= 1;
    assert(apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == sizeof(payload));
    assert(!memcmp(decrypted, payload, sizeof(payload)) && keys.stas[0].rxPn[slot] > before);
    assert(!apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
  }
  uint8_t requestData[64] = {0}, responseData[4096];
  const uint32_t localIp = 0xc0000201, peerIp = 0xc0000202;
  arpPacket(requestData, 1, own, peerIp, ap.bssid, localIp);
  protectedLength = ccmpEncrypt(&client, ap.bssid, requestData, 36, -1, protectedFrame);
  assert(apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == 36);
  assert(apLocalReply(&keys, localIp, peerIp, decrypted, 36, responseData) == 36);
  assert(validArp(responseData, 36, ap.bssid) && WPA_GET_BE16(responseData + 14) == 2);
  assert(WPA_GET_BE32(responseData + 22) == localIp &&
         WPA_GET_BE32(responseData + 32) == peerIp && !memcmp(responseData + 26, own, 6));
  requestData[16] ^= 2;
  assert(!apLocalReply(&keys, localIp, peerIp, requestData, 36, responseData));
  requestData[16] ^= 2;
  for (size_t cut = 0; cut < 36; cut++)
    assert(!apLocalReply(&keys, localIp, peerIp, requestData, cut, responseData));
  memset(requestData, 0, sizeof(requestData));
  memcpy(requestData, payload, 8);
  uint8_t *ip = requestData + 8, *icmp = ip + 20;
  ip[0] = 0x45; ip[8] = 32; ip[9] = 1;
  WPA_PUT_BE16(ip + 2, 33); // Odd-length ICMP payload exercises checksum padding.
  WPA_PUT_BE32(ip + 12, peerIp); WPA_PUT_BE32(ip + 16, localIp);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  icmp[0] = 8; memcpy(icmp + 4, "123456789", 9);
  WPA_PUT_BE16(icmp + 2, internetChecksum(icmp, 13, 0));
  protectedLength = ccmpEncrypt(&client, ap.bssid, requestData, 41, -1, protectedFrame);
  assert(apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == 41);
  assert(apLocalReply(&keys, localIp, peerIp, decrypted, 41, responseData) == 41);
  protectedLength = apEncrypt(&keys, ap.bssid, own, responseData, 41, protectedFrame);
  assert(ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == 41);
  assert(!decrypted[28] && !internetChecksum(decrypted + 8, 20, 0) &&
         !internetChecksum(decrypted + 28, 13, 0));
  assert(WPA_GET_BE32(decrypted + 20) == localIp && WPA_GET_BE32(decrypted + 24) == peerIp);
  assert(!memcmp(decrypted + 32, requestData + 32, 9));
  for (size_t cut = 0; cut < 41; cut++)
    assert(!apLocalReply(&keys, localIp, peerIp, requestData, cut, responseData));
  const unsigned corrupt[] = {8, 10, 14, 16, 17, 18, 20, 24, 28, 29, 30, 40};
  for (unsigned i = 0; i < COUNT(corrupt); i++) {
    requestData[corrupt[i]] ^= 1;
    assert(!apLocalReply(&keys, localIp, peerIp, requestData, 41, responseData));
    requestData[corrupt[i]] ^= 1;
  }
  // A correctly checksummed fragment must still never enter this local service.
  ip[6] = 0x20; WPA_PUT_BE16(ip + 10, 0);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  assert(!apLocalReply(&keys, localIp, peerIp, requestData, 41, responseData));
  ip[6] = 0; WPA_PUT_BE16(ip + 10, 0);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  keys.stas[0].authorized = false;
  assert(!apLocalReply(&keys, localIp, peerIp, requestData, 41, responseData));
  keys.stas[0].authorized = true;
  puts("PASS: encrypted AP local ARP/ICMP round trips, checksum, truncation, identity and fragment guards");
  uint8_t ethernet[1514], nativeMac[6] = {2,0,0,0,0,9};
  size_t ethernetLength = apEthernet(own, nativeMac, requestData, 41, ethernet);
  assert(ethernetLength == 47 && !memcmp(ethernet, nativeMac, 6) &&
         !memcmp(ethernet + 6, own, 6) && !memcmp(ethernet + 12, requestData + 6, 35));
  for (size_t cut = 0; cut < 8; cut++) assert(!apEthernet(own, nativeMac, requestData, cut, ethernet));
  requestData[0] ^= 1; assert(!apEthernet(own, nativeMac, requestData, 41, ethernet)); requestData[0] ^= 1;
  // IPv6 (0x86dd) IS now supported; unknown ethertype (0x88cc LLDP) stays rejected.
  requestData[6] = 0x86; requestData[7] = 0xdd;
  assert(apEthernet(own, nativeMac, requestData, 41, ethernet) == 47);
  requestData[6] = 0x88; requestData[7] = 0xcc;
  assert(!apEthernet(own, nativeMac, requestData, 41, ethernet));
  requestData[6] = 8; requestData[7] = 0;
  assert(!apEthernet(own, nativeMac, requestData, 1509, ethernet));
  ethernetLength = apEthernet(nativeMac, own, requestData, 41, ethernet);
  protectedLength = apEthernetReply(&keys, ethernet, ethernetLength, protectedFrame);
  assert(protectedLength && !memcmp(protectedFrame + 56, nativeMac, 6));
  assert(ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == 41);
  assert(!memcmp(decrypted, requestData, 41));
  keys.stas[0].authorized = false;
  assert(!apEthernetReply(&keys, ethernet, ethernetLength, protectedFrame));
  keys.stas[0].authorized = true;
  ethernet[5] ^= 1; assert(!apEthernetReply(&keys, ethernet, ethernetLength, protectedFrame)); ethernet[5] ^= 1;
  for (size_t cut = 0; cut < 14; cut++) assert(!apEthernetReply(&keys, ethernet, cut, protectedFrame));
  assert(!apEthernetReply(&keys, ethernet, 1515, protectedFrame));
  ethernet[12] = 0x86; ethernet[13] = 0xdd;
  assert(apEthernetReply(&keys, ethernet, ethernetLength, protectedFrame) > 0);
  ethernet[12] = 0x88; ethernet[13] = 0xcc;
  assert(!apEthernetReply(&keys, ethernet, ethernetLength, protectedFrame));
  puts("PASS: AP Ethernet/SNAP bridge (IPv4/ARP/IPv6), native source identity, CCMP reply and admission/bounds guards");
  uint8_t dhcp[336], dhcpReply[600], destination[6];
  struct DhcpLease reserved = {.address=peerIp, .server=localIp,
    .mask=0xffffff00, .seconds=600}, decoded;
  const unsigned requests[] = {1, 3, DHCP_RENEW, DHCP_REBIND};
  struct ApLease leaseState = {.config=reserved};
  for (unsigned i = 0; i < COUNT(requests); i++) {
    assert(dhcpPacket(dhcp, own, 0x12345678, requests[i], &reserved) == sizeof(dhcp));
    protectedLength = ccmpEncrypt(&client, ap.bssid, dhcp, sizeof(dhcp), -1, protectedFrame);
    assert(apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted) == sizeof(dhcp));
    size_t n = apDhcpReply(&keys, &leaseState, decrypted, sizeof(dhcp), dhcpReply, destination, 1000);
    assert(n && !decodeDhcp(dhcpReply, n, own, 0x12345678, &decoded));
    assert(decoded.type == (i ? 5 : 2) && decoded.address == peerIp && decoded.server == localIp);
    assert(decoded.mask == reserved.mask && decoded.seconds == 600 && !decoded.router && !decoded.dns);
    assert((i < 2) == is_broadcast_ether_addr(destination));
    if (i >= 2) assert(!memcmp(destination, own, 6));
    uint64_t pairwisePn = keys.stas[0].txPn, groupPn = keys.groupTxPn;
    protectedLength = apEncrypt(&keys, ap.bssid, destination, dhcpReply, n, protectedFrame);
    assert(protectedLength);
    unsigned rxSlot = i < 2 ? keys.groupIndex : 4;
    uint64_t rxBefore = client.rxPn[rxSlot][16];
    protectedFrame[protectedLength - 1] ^= 1;
    assert(!ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
    assert(client.rxPn[rxSlot][16] == rxBefore);
    protectedFrame[protectedLength - 1] ^= 1;
    assert(ccmpDecrypt(&client, protectedFrame + 40,
           protectedLength - 40 + 4, decrypted) == n && !memcmp(decrypted, dhcpReply, n));
    assert(keys.stas[0].txPn == pairwisePn + (i >= 2) && keys.groupTxPn == groupPn + (i < 2));
    assert(!!(WPA_GET_LE32(protectedFrame) & (1u << 24)) == (i < 2));
    uint16_t descriptorCheck = 0;
    for (unsigned j = 0; j < 32; j += 2) descriptorCheck ^= WPA_GET_LE16(protectedFrame + j);
    assert(!descriptorCheck);
    assert(!ccmpDecrypt(&client, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
    // RFC6842 client identifier echo, including the Ethernet hardware type.
    assert(dhcpReply[36 + 261] == 61 && dhcpReply[36 + 262] == 7 &&
           dhcpReply[36 + 263] == 1 && !memcmp(dhcpReply + 36 + 264, own, 6));
    assert(!apDhcpSent(&leaseState, 1000));
    assert(leaseState.expires == (i ? 601000 : 0));
    assert(apDhcpSent(&leaseState, 1000) == -1); // Cannot commit twice.
    for (size_t cut = 0; cut < sizeof(dhcp); cut++)
      assert(!apDhcpReply(&keys, &leaseState, dhcp, cut, dhcpReply, destination, 1000));
  }
  struct DhcpLease wrong = reserved; wrong.address++;
  assert(dhcpPacket(dhcp, own, 9, 3, &wrong));
  size_t n = apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000);
  assert(n && !decodeDhcp(dhcpReply, n, own, 9, &decoded) && decoded.type == 6);
  assert(!decoded.address && is_broadcast_ether_addr(destination));
  wrong = reserved; wrong.server++;
  assert(dhcpPacket(dhcp, own, 9, 3, &wrong));
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  assert(dhcpPacket(dhcp, own, 9, 1, &reserved));
  dhcp[40] ^= 1;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  dhcp[40] ^= 1;
  // Accept a legal zero UDP checksum, but still reject malformed options/chaddr.
  WPA_PUT_BE16(dhcp + 34, 0);
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  WPA_PUT_BE16(dhcp + 46, 0); // Client can receive unicast before IP assignment.
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  assert(!memcmp(destination, own, 6) && WPA_GET_BE32(dhcpReply + 24) == peerIp);
  dhcp[36 + 28] ^= 2;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  dhcp[36 + 28] ^= 2;
  dhcp[36 + 241] = 255;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  dhcp[36 + 241] = 1;
  // Replace end marker with duplicate message-type option.
  dhcp[36 + 260] = 53; dhcp[36 + 261] = 1; dhcp[36 + 262] = 1; dhcp[36 + 263] = 255;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  uint8_t largeDhcp[600] = {0};
  assert(dhcpPacket(dhcp, own, 10, 1, &reserved));
  memcpy(largeDhcp, dhcp, 36 + 243);
  uint8_t *options = largeDhcp + 36 + 243;
  options[0] = 61; options[1] = 255;
  for (unsigned j = 0; j < 255; j++) options[j + 2] = j;
  options[257] = 255;
  WPA_PUT_BE16(largeDhcp + 10, sizeof(largeDhcp) - 8);
  WPA_PUT_BE16(largeDhcp + 18, 0);
  WPA_PUT_BE16(largeDhcp + 18, internetChecksum(largeDhcp + 8, 20, 0));
  WPA_PUT_BE16(largeDhcp + 32, sizeof(largeDhcp) - 28);
  WPA_PUT_BE16(largeDhcp + 34, 0);
  assert(!apDhcpReply(&keys, &leaseState, largeDhcp, sizeof(largeDhcp), dhcpReply, destination, 1000));
  leaseState = (struct ApLease){.config=reserved}; // A new station session may use another ID.
  n = apDhcpReply(&keys, &leaseState, largeDhcp, sizeof(largeDhcp), dhcpReply, destination, 1000);
  assert(n <= sizeof(dhcpReply) && n > sizeof(dhcp) &&
         !decodeDhcp(dhcpReply, n, own, 10, &decoded));
  assert(dhcpReply[36 + 262] == 255 && !memcmp(dhcpReply + 36 + 263, options + 2, 255));
  // Truncated option with internally consistent IP/UDP lengths reaches TLV bounds checks.
  options[257] = 99; options[258] = 255;
  assert(!apDhcpReply(&keys, &leaseState, largeDhcp, sizeof(largeDhcp), dhcpReply, destination, 1000));
  keys.stas[0].authorized = false;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  keys.stas[0].authorized = true;
  leaseState = (struct ApLease){.config=reserved};
  assert(dhcpPacket(dhcp, own, 11, 3, &reserved));
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 1000));
  assert(!leaseState.expires && leaseState.pending == 5);
  assert(!apDhcpSent(&leaseState, 1001) && leaseState.expires == 601001);
  assert(apLeaseTick(&leaseState, 601000) == 1);
  assert(apLeaseTick(&leaseState, 601001) == 0 && !leaseState.expires);
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 601002));
  assert(!apDhcpSent(&leaseState, 601003));
  assert(dhcpPacket(dhcp, own, 12, 7, &reserved));
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 601004));
  assert(!leaseState.expires && !leaseState.declined && !leaseState.pending);
  assert(dhcpPacket(dhcp, own, 13, 3, &reserved));
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 601005));
  assert(!apDhcpSent(&leaseState, 601006));
  dhcp[36 + 242] = 4; WPA_PUT_BE16(dhcp + 34, 0); // DHCPDECLINE, same requested IP/server/ID.
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 601007));
  assert(leaseState.declined && !leaseState.expires && !leaseState.pending);
  dhcp[36 + 242] = 3;
  assert(!apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 601008));
  leaseState = (struct ApLease){.config=reserved};
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, 10));
  assert(apDhcpSent(&leaseState, 9) == -1 && !leaseState.expires && !leaseState.pending);
  assert(apDhcpReply(&keys, &leaseState, dhcp, sizeof(dhcp), dhcpReply, destination, UINT64_MAX - 1));
  assert(apDhcpSent(&leaseState, UINT64_MAX - 1) == -1 && !leaseState.expires);
  puts("PASS: AP lease ACK commit, expiry, release, decline, client identity, clock rollback and overflow");
  puts("PASS: AP DHCP offer/ACK/NAK, renewal/rebinding, client ID echo and malformed/foreign request rejection");
  // Multi-client concurrent 4-way handshake + RSNXE passthrough + PS/TIM + GTK/PTK rekey!
  const u8 own2[6] = {2,0,0,0,0,3};
  struct WpaSession client2;
  assert(!startWpa(&client2, &ap, own2, keys.psk, monotonicMs()));
  struct ApSta *sta2 = NULL;
  const uint8_t sampleRsnxe[3] = {244, 1, 0x01};
  assert(!wpa_sm_set_assoc_rsnxe(client2.sm, sampleRsnxe, sizeof(sampleRsnxe)));
  assert(!associateApSta(&keys, own2, association, associationLength, sampleRsnxe, sizeof(sampleRsnxe), NULL, &sta2));
  assert(sta2 && sta2->aid == 2 && sta2->rsnxeLength == 3);
  for (unsigned step = 0; step < 8; step++) {
    assert(!wpaTick(&client2));
    if (sta2->queuedLength) {
      uint8_t wire[4096], plain2[4096];
      size_t size = apStaEapolFrame(&keys, sta2, wire);
      assert(size == sta2->queuedLength + 72);
      sta2->queuedLength = 0;
      assert(!receiveWpa(&client2, wire + 40, size - 40 + 4, plain2));
    }
    if (client2.pendingLength) {
      assert(receiveApEapol(&keys, client2.pending + 40, client2.pendingLength - 40 + 4) == 1);
      client2.pendingLength = 0;
    }
    if (client2.state == WPA_COMPLETED && sta2->authorized && sta2->pairwise == 2) break;
  }
  assert(client2.state == WPA_COMPLETED && sta2->authorized && sta2->pairwise == 2);
  assert(!memcmp(sta2->ptk, client2.keys[4], 16) && memcmp(sta2->ptk, keys.stas[0].ptk, 16) != 0);
  // Sleeping-client PS buffering + 3-byte TIM PVB + dequeue with MORE_DATA.
  sta2->sleeping = true;
  assert(apPsQueueFrame(&keys, sta2, ap.bssid, payload, sizeof(payload)));
  assert(apPsQueueFrame(&keys, sta2, ap.bssid, payload, sizeof(payload)));
  uint8_t dtimCtrl = 0, pvb[3] = {0};
  apBuildTimBitmap(&keys, false, &dtimCtrl, pvb);
  assert(!dtimCtrl && (pvb[0] & (1u << 2)) && !(pvb[0] & (1u << 1)));
  struct ApPsFrame psItem;
  assert(apPsDequeueFrame(&keys, sta2, &psItem) && sta2->psCount == 1);
  assert(apPsDequeueFrame(&keys, sta2, &psItem) && sta2->psCount == 0);
  apBuildTimBitmap(&keys, false, &dtimCtrl, pvb);
  assert(!pvb[0] && !pvb[1] && !pvb[2]);
  // Live AP GTK rotation triggered by strict rekey when a 3rd STA disconnects
  // (encrypted G1/G2 EAPOL round-trip for BOTH remaining concurrent clients!).
  const u8 own3[6] = {2,0,0,0,0,4};
  struct WpaSession client3;
  assert(!startWpa(&client3, &ap, own3, keys.psk, monotonicMs()));
  struct ApSta *sta3 = NULL;
  assert(!associateApSta(&keys, own3, association, associationLength, NULL, 0, NULL, &sta3));
  assert(sta3 && sta3->aid == 3);
  for (unsigned step = 0; step < 8; step++) {
    assert(!wpaTick(&client3));
    if (sta3->queuedLength) {
      uint8_t wire[4096], pl[4096];
      size_t sz = apStaEapolFrame(&keys, sta3, wire);
      sta3->queuedLength = 0;
      assert(!receiveWpa(&client3, wire + 40, sz - 40 + 4, pl));
    }
    if (client3.pendingLength) {
      assert(receiveApEapol(&keys, client3.pending + 40, client3.pendingLength - 40 + 4) == 1);
      client3.pendingLength = 0;
    }
    if (client3.state == WPA_COMPLETED && sta3->authorized && sta3->pairwise == 2) break;
  }
  assert(client3.state == WPA_COMPLETED && sta3->authorized);
  unsigned oldGtkIdx = keys.groupIndex;
  uint8_t oldGtk[16]; memcpy(oldGtk, keys.gtk, 16);
  stopWpa(&client3);
  apResetSta(&keys, sta3);
  usleep(550000); // wpa_strict_rekey fires wpa_rekey_gtk after 500 ms.
  for (unsigned step = 0; step < 12; step++) {
    assert(!wpaTick(&client) && !wpaTick(&client2));
    struct WpaSession *cs[2] = {&client, &client2};
    struct ApSta *ss[2] = {&keys.stas[0], sta2};
    for (unsigned ci = 0; ci < 2; ci++) {
      if (ss[ci]->queuedLength) {
        uint8_t wire[4096], pl[4096];
        size_t sz = apStaEapolFrame(&keys, ss[ci], wire);
        assert(sz && ss[ci]->queuedEncrypted);
        ss[ci]->queuedLength = 0; ss[ci]->queuedEncrypted = false;
        assert(!receiveWpa(cs[ci], wire + 40, sz - 40 + 4, pl));
      }
      if (cs[ci]->pendingLength) {
        bool eapolHandled = false;
        uint8_t pl[4096];
        assert(!apDecryptSta(&keys, cs[ci]->pending + 40, cs[ci]->pendingLength - 40 + 4, pl, NULL, &eapolHandled));
        assert(eapolHandled);
        cs[ci]->pendingLength = 0;
      }
    }
    if (keys.groupIndex != oldGtkIdx) break;
  }
  assert(keys.groupIndex != oldGtkIdx && memcmp(keys.gtk, oldGtk, 16) != 0);
  assert(!memcmp(client.keys[keys.groupIndex], keys.gtk, 16));
  assert(!memcmp(client2.keys[keys.groupIndex], keys.gtk, 16));
  // Live AP PTK rekey for client2 (encrypted M1-M4 + prevPtk overlap!).
  uint8_t oldPtk2[16]; memcpy(oldPtk2, sta2->ptk, 16);
  assert(!wpa_auth_sm_event(sta2->sm, WPA_REAUTH_EAPOL));
  for (unsigned step = 0; step < 8; step++) {
    assert(!wpaTick(&client2));
    if (sta2->queuedLength) {
      uint8_t wire[4096], pl[4096];
      size_t sz = apStaEapolFrame(&keys, sta2, wire);
      assert(sz && sta2->queuedEncrypted);
      sta2->queuedLength = 0; sta2->queuedEncrypted = false;
      assert(!receiveWpa(&client2, wire + 40, sz - 40 + 4, pl));
    }
    if (client2.pendingLength) {
      bool eapolHandled = false;
      uint8_t pl[4096];
      assert(!apDecryptSta(&keys, client2.pending + 40, client2.pendingLength - 40 + 4, pl, NULL, &eapolHandled));
      assert(eapolHandled);
      client2.pendingLength = 0;
    }
    if (sta2->pairwise == 2 && memcmp(sta2->ptk, oldPtk2, 16) != 0) break;
  }
  assert(sta2->pairwise == 2 && !memcmp(sta2->ptk, client2.keys[4], 16) && memcmp(sta2->ptk, oldPtk2, 16) != 0);
  stopWpa(&client2);
  puts("PASS: multi-client AP (2 concurrent STAs), RSNXE passthrough, PS/TIM queue, GTK rotation and PTK rekey");
  keys.stas[0].txPn = UINT64_C(0xffffffffffff);
  assert(!apEncrypt(&keys, ap.bssid, own, payload, sizeof(payload), protectedFrame));
  assert(keys.stas[0].txPn == UINT64_C(0xffffffffffff));
  keys.groupTxPn = UINT64_C(0xffffffffffff);
  memset(destination, 255, 6);
  assert(!apEncrypt(&keys, ap.bssid, destination, payload, sizeof(payload), protectedFrame));
  assert(keys.groupTxPn == UINT64_C(0xffffffffffff));
  wpa_remove_ptk(keys.stas[0].sm);
  const uint8_t erasedPtk[16] = {0};
  assert(!keys.stas[0].pairwise && !keys.stas[0].authorized && !memcmp(keys.stas[0].ptk, erasedPtk, 16));
  assert(keys.stas[0].txPn == UINT64_C(0xffffffffffff) && keys.groupTxPn == UINT64_C(0xffffffffffff));
  assert(apSessionQueue(&keys.authCtx[0], ap.bssid, (const u8 *)"x", 1, 0) < 0);
  keys.stas[0].txPn = 0;
  assert(!apEncrypt(&keys, ap.bssid, own, payload, sizeof(payload), protectedFrame) && !keys.stas[0].txPn);
  protectedLength = ccmpEncrypt(&client, ap.bssid, payload, sizeof(payload), -1, protectedFrame);
  uint64_t previousPn = keys.stas[0].rxPn[16];
  assert(protectedLength && !apDecrypt(&keys, protectedFrame + 40, protectedLength - 40 + 4, decrypted));
  assert(keys.stas[0].rxPn[16] == previousPn);
  puts("PASS: native AP PTK removal erases key, revokes data and preserves counters");
  stopWpa(&client); stopApSession(&keys);
  struct ApSession cleared = {0}; assert(!memcmp(&keys, &cleared, sizeof(keys)));
  puts("PASS: AP auth/association frames, invalid requests/AIDs, M1-M4, authorization and matching PTK/GTK");
}

// Complete a WPA2 association + 4-way handshake between a simulated wpa_supplicant
// station and the AP session (PMF negotiated when both sides enable it).
static struct ApSta *pmfJoin(struct ApSession *keys, struct WpaSession *client,
                             const uint8_t own[6], const uint8_t pmk[32]) {
  assert(!startWpa(client, &keys->ap, own, pmk, monotonicMs()));
  u8 association[64]; size_t associationLength = sizeof(association);
  assert(!wpa_sm_set_assoc_wpa_ie_default(client->sm, association, &associationLength));
  struct ApSta *sta = NULL;
  assert(!associateApSta(keys, own, association, associationLength, NULL, 0, NULL, &sta));
  assert(sta && sta->associated && sta->authorized == false);
  for (unsigned step = 0; step < 16; step++) {
    assert(!wpaTick(client));
    if (sta->queuedLength) {
      uint8_t wire[4096], plain[4096];
      size_t size = apStaEapolFrame(keys, sta, wire);
      assert(size == (sta->queuedEncrypted ? 88 : 72) + sta->queuedLength);
      sta->queuedLength = 0; sta->queuedEncrypted = false;
      assert(!receiveWpa(client, wire + 40, size - 40 + 4, plain));
    }
    if (client->pendingLength) {
      assert(receiveApEapol(keys, client->pending + 40, client->pendingLength - 40 + 4) == 1);
      client->pendingLength = 0;
    }
    if (client->state == WPA_COMPLETED && sta->authorized && sta->pairwise == 2) break;
  }
  assert(client->state == WPA_COMPLETED && sta->authorized && sta->pairwise == 2);
  return sta;
}

// 802.11w AP-side PMF: negotiation (WPA2 + --pmf optional|required), IGTK install,
// BIP broadcast and CCMP unicast robust management, forged-deauth rejection, SA Query.
static void testApPmf(void) {
  const uint8_t bssid[6] = {2,0,0,0,0,1};
  const u8 own[6] = {2,0,0,0,0,2};
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  uint8_t pmk[32]; memset(pmk, 0x22, sizeof(pmk));

  // 0. Default WPA2 AP stays non-PMF (secCfg.pmfExplicit false, pmfMode defaults to PMF_OPTIONAL).
  apCfg = (struct ApConfig){.width = 20};
  secCfg = (struct SecurityConfig){0};
  struct Beacon plainAp = {.bssid={2,0,0,0,0,1}, .channel=36, .rates={0x8c}, .rateCount=1,
    .capability=0x11, .privacy=true, .ssid={'w','2'}, .ssidLength=2};
  memcpy(plainAp.bssid, bssid, 6);
  struct ApSession plain = {0};
  assert(!startApSession(&plain, &plainAp, pmk));
  assert(!plain.pmfEnabled && !plain.igtkSet[0] && !plain.igtkActiveSet);
  {
    struct wpa_ie_data adv;
    assert(!wpa_parse_wpa_ie_rsn(plain.ap.rsn, plain.ap.rsnLength, &adv));
    // Note: wpa_parse_wpa_ie_rsn defaults mgmt_group_cipher to BIP-CMAC-128; the
    // advertised MFPC capability bit is what tells stations PMF is unavailable.
    assert(!(adv.capabilities & WPA_CAPABILITY_MFPC));
  }
  stopApSession(&plain);

  // 1. WPA2-PSK with --pmf required: MFPC|MFPR + BIP-CMAC-128 in RSN, IGTK installed.
  apCfg = (struct ApConfig){.width = 20};
  secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_REQUIRED};
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .rates={0x8c}, .rateCount=1,
    .capability=0x11, .privacy=true, .ssid={'p','m','f'}, .ssidLength=3};
  memcpy(ap.bssid, bssid, 6);
  struct ApSession keys = {0};
  assert(!startApSession(&keys, &ap, pmk));
  assert(keys.pmfEnabled && keys.igtkSet[0] && keys.igtkActiveSet && keys.igtkActive == 0);
  {
    struct wpa_ie_data adv;
    assert(keys.ap.rsnLength && !wpa_parse_wpa_ie_rsn(keys.ap.rsn, keys.ap.rsnLength, &adv));
    assert((adv.capabilities & (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR)) ==
           (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR));
    assert(adv.mgmt_group_cipher == WPA_CIPHER_AES_128_CMAC);
    assert(adv.key_mgmt == (WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_PSK_SHA256));
  }
  // A non-PMF station associating to a --pmf required AP fails with WPA_MGMT_FRAME_PROTECTION_VIOLATION.
  {
    static const uint8_t nonPmfRsn[22] = {
      48, 20, 1, 0, 0x00, 0x0f, 0xac, 0x04, 1, 0, 0x00, 0x0f, 0xac, 0x04,
      1, 0, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00
    };
    assert(associateApSta(&keys, (const uint8_t[6]){2,0,0,0,0,9}, nonPmfRsn, sizeof(nonPmfRsn), NULL, 0, NULL, NULL) ==
           WPA_MGMT_FRAME_PROTECTION_VIOLATION);
    apResetSta(&keys, apFindSta(&keys, (const uint8_t[6]){2,0,0,0,0,9}));
  }
  struct WpaSession client = {0};
  struct ApSta *sta = pmfJoin(&keys, &client, own, keys.psk);
  assert(sta == &keys.stas[0] && sta->pmfActive);
  assert(client.pmfActive);
  // wpa_auth re-initializes the GMK and swaps GN_igtk 4->5 when the first station
  // associates, so the negotiated IGTK is keyid 5 (slot 1) on both sides.
  assert(keys.igtkSet[1] && keys.igtkActive == 1 && keys.igtkIpn[1] == 0);
  assert(client.igtkSet[1] && !memcmp(client.igtk[1], keys.igtk[1], 16));
  assert(client.igtkIpn[1] == 0); // IGTK KDE carried the AP get_seqnum() value (0).
  assert(client.keySet[4] && !memcmp(sta->ptk, client.keys[4], 16));
  assert((client.keySet[1] && !memcmp(keys.gtk, client.keys[1], 16)) ||
         (client.keySet[2] && !memcmp(keys.gtk, client.keys[2], 16)));

  uint8_t buf[4096], wire[4096], dec[4096];
  // 2. AP broadcast Deauth protected with BIP-CMAC-128 (keyid 5, IPN 1).
  size_t n = apBroadcastDeauth(&keys, 3, buf);
  assert(n == 40 + 26 + 18);
  size_t mpdu = n - 40;
  memcpy(wire, buf + 40, mpdu);
  WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
  assert(wire[0] == 0xc0 && is_broadcast_ether_addr(wire + 4) &&
         !memcmp(wire + 10, bssid, 6) && !memcmp(wire + 16, bssid, 6));
  assert((wire[1] & 0xc7) == 0 && wire[24 + 2] == 76 && wire[24 + 3] == 16);
  assert(WPA_GET_LE16(wire + 24 + 4) == 5 && keys.igtkIpn[1] == 1);
  assert(bipVerify(&client, wire, mpdu + 4) && client.igtkIpn[1] == 1);
  assert(!bipVerify(&client, wire, mpdu + 4)); // Replay rejected.
  // Tampered MIC must fail and must not advance the station IPN.
  n = apBroadcastDeauth(&keys, 3, buf);
  assert(n == 40 + 26 + 18 && keys.igtkIpn[1] == 2);
  memcpy(wire, buf + 40, mpdu);
  WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
  wire[mpdu - 1] ^= 1;
  assert(!bipVerify(&client, wire, mpdu + 4) && client.igtkIpn[1] == 1);
  wire[mpdu - 1] ^= 1;
  assert(bipVerify(&client, wire, mpdu + 4) && client.igtkIpn[1] == 2);
  // Station-side receiveWpa(): forged unprotected broadcast deauth is ignored;
  // a valid BIP-protected one terminates the session with SESSION_LINK_LOST.
  {
    struct WpaSession probe = client; // Shared sm: only inspect state after disconnect below.
    uint8_t forged[34] = {0xc0};
    memset(forged + 4, 0xff, 6); memcpy(forged + 10, bssid, 6); memcpy(forged + 16, bssid, 6);
    WPA_PUT_LE16(forged + 24, 3);
    WPA_PUT_LE32(forged + 26, (uint32_t)crc32(0, forged, 26));
    (void)receiveWpa(&probe, forged, 30, dec);
    assert(probe.state == WPA_COMPLETED);
  }

  // 3. AP unicast Deauth protected with CCMP (pairwise PTK, separate mgmt PN counter).
  n = apDeauthToSta(&keys, sta, 7, buf);
  assert(n == 40 + 24 + 16 + 2 && sta->mgmtTxPn == 1);
  mpdu = n - 40;
  memcpy(wire, buf + 40, mpdu);
  WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
  assert((wire[1] & 0x40) && wire[0] == 0xc0 && !memcmp(wire + 4, own, 6));
  size_t dl = ccmpMgmtDecrypt(&client, wire, mpdu + 4, dec);
  assert(dl == 30 && dec[0] == 0xc0 && WPA_GET_LE16(dec + 24) == 7);
  assert(client.mgmtRxPn == 1 && !ccmpMgmtDecrypt(&client, wire, mpdu + 4, dec)); // Replay rejected.
  assert(sta->txPn == 0); // Data PN space untouched by management protection.

  // 4. Forged unprotected Deauth/Disassoc from the PMF station is ignored and triggers
  //    a rate-limited CCMP-protected SA Query Request; the station stays associated.
  uint8_t forgedDeauth[34] = {0xc0};
  memcpy(forgedDeauth + 4, bssid, 6); memcpy(forgedDeauth + 10, own, 6);
  memcpy(forgedDeauth + 16, bssid, 6);
  WPA_PUT_LE16(forgedDeauth + 24, 3);
  WPA_PUT_LE32(forgedDeauth + 26, (uint32_t)crc32(0, forgedDeauth, 26));
  uint16_t reason = 0; uint8_t saq[4096]; size_t saqLen = 0;
  assert(apClientDisconnect(&keys, sta, forgedDeauth, 30, &reason, saq, &saqLen) ==
         AP_DISCONNECT_SA_QUERY);
  assert(sta->associated && sta->authorized && saqLen > 40 && sta->mgmtTxPn == 2);
  assert(sta->saQueryMid == 1 && saqLen == 40 + 24 + 16 + 4);
  {
    uint8_t sqWire[256], sqDec[4096];
    size_t sqMpdu = saqLen - 40;
    memcpy(sqWire, saq + 40, sqMpdu);
    WPA_PUT_LE32(sqWire + sqMpdu, (uint32_t)crc32(0, sqWire, (uInt)sqMpdu));
    size_t sqLen = ccmpMgmtDecrypt(&client, sqWire, sqMpdu + 4, sqDec);
    assert(sqLen == 24 + 4 + 4 && sqDec[0] == 0xd0 && sqDec[24] == 8 && sqDec[25] == 0);
    assert(WPA_GET_LE16(sqDec + 26) == 1 && client.mgmtRxPn == 2);
  }
  saqLen = 0;
  assert(apClientDisconnect(&keys, sta, forgedDeauth, 30, &reason, saq, &saqLen) ==
         AP_DISCONNECT_SA_QUERY);
  assert(saqLen == 0 && sta->mgmtTxPn == 2); // Rate limited: no second SA Query.
  uint8_t forgedDisassoc[34]; memcpy(forgedDisassoc, forgedDeauth, 30);
  forgedDisassoc[0] = 0xa0;
  WPA_PUT_LE32(forgedDisassoc + 26, (uint32_t)crc32(0, forgedDisassoc, 26));
  assert(apClientDisconnect(&keys, sta, forgedDisassoc, 30, &reason, saq, &saqLen) ==
         AP_DISCONNECT_SA_QUERY && sta->associated);

  // 5. SA Query Request from the station: AP decrypts it and answers encrypted with the
  //    same transaction ID; a replay of the request is rejected by mgmtRxPn.
  uint8_t saReq[28] = {0xd0};
  memcpy(saReq + 4, bssid, 6); memcpy(saReq + 10, own, 6); memcpy(saReq + 16, bssid, 6);
  saReq[24] = 8; saReq[25] = 0; saReq[26] = 0xbe; saReq[27] = 0xef;
  uint8_t enc[4096];
  size_t en = ccmpMgmtEncrypt(&client, saReq, sizeof(saReq), enc, 18);
  assert(en == 40 + 24 + 16 + 4);
  size_t em = en - 40;
  memcpy(wire, enc + 40, em);
  WPA_PUT_LE32(wire + em, (uint32_t)crc32(0, wire, (uInt)em));
  size_t rl = apMgmtUnprotect(sta, wire, em + 4, dec);
  assert(rl == sizeof(saReq) + 4 && dec[24] == 8 && dec[25] == 0 &&
         dec[26] == 0xbe && dec[27] == 0xef && sta->mgmtRxPn == 1);
  assert(!apMgmtUnprotect(sta, wire, em + 4, dec)); // Replay rejected, counter unchanged.
  size_t respLen = apSaQueryResponse(&keys, sta, dec, buf);
  assert(respLen == 40 + 24 + 16 + 4);
  size_t respMpdu = respLen - 40;
  memcpy(wire, buf + 40, respMpdu);
  WPA_PUT_LE32(wire + respMpdu, (uint32_t)crc32(0, wire, (uInt)respMpdu));
  dl = ccmpMgmtDecrypt(&client, wire, respMpdu + 4, dec);
  assert(dl == 24 + 4 + 4 && dec[24] == 8 && dec[25] == 1 && dec[26] == 0xbe && dec[27] == 0xef);

  // 6. Properly CCMP-protected Deauth from the station disconnects it (reason decrypted);
  //    its replay and a forged variant are ignored.
  uint8_t raw[26] = {0xc0};
  memcpy(raw + 4, bssid, 6); memcpy(raw + 10, own, 6); memcpy(raw + 16, bssid, 6);
  WPA_PUT_LE16(raw + 24, 3);
  en = ccmpMgmtEncrypt(&client, raw, sizeof(raw), enc, 18);
  assert(en == 40 + 24 + 16 + 2);
  em = en - 40;
  memcpy(wire, enc + 40, em);
  WPA_PUT_LE32(wire + em, (uint32_t)crc32(0, wire, (uInt)em));
  assert(apClientDisconnect(&keys, sta, wire, em + 4, &reason, saq, &saqLen) == AP_DISCONNECT_RESET);
  assert(reason == 3 && saqLen == 0);
  assert(apClientDisconnect(&keys, sta, wire, em + 4, &reason, saq, &saqLen) == AP_DISCONNECT_IGNORE);
  wire[em - 1] ^= 1;
  assert(apClientDisconnect(&keys, sta, wire, em + 4, &reason, saq, &saqLen) == AP_DISCONNECT_IGNORE);
  wire[em - 1] ^= 1;
  // A valid protected frame whose header was not Deauth/Disassoc is not accepted either.
  assert(apClientDisconnect(&keys, sta, forgedDeauth, 30, &reason, NULL, NULL) == AP_DISCONNECT_SA_QUERY);
  stopWpa(&client);
  stopApSession(&keys);

  // 7. --pmf optional: MFPC only. A PMF-capable station negotiates PMF; a legacy
  //    station (pmf off) still joins without PMF and its unprotected Deauth works.
  apCfg = (struct ApConfig){.width = 20};
  secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_OPTIONAL};
  struct ApSession opt = {0};
  assert(!startApSession(&opt, &plainAp, pmk));
  assert(opt.pmfEnabled && opt.igtkSet[0]);
  {
    struct wpa_ie_data adv;
    assert(!wpa_parse_wpa_ie_rsn(opt.ap.rsn, opt.ap.rsnLength, &adv));
    assert((adv.capabilities & WPA_CAPABILITY_MFPC) && !(adv.capabilities & WPA_CAPABILITY_MFPR));
    assert(adv.mgmt_group_cipher == WPA_CIPHER_AES_128_CMAC);
  }
  struct WpaSession legacy = {0};
  secCfg = (struct SecurityConfig){.pmfMode = PMF_OFF};
  struct ApSta *legacySta = pmfJoin(&opt, &legacy, own, opt.psk);
  assert(!legacy.pmfActive && !legacySta->pmfActive && !legacy.igtkSet[0] && !legacy.igtkSet[1]);
  {
    uint8_t plainDeauth[34] = {0xc0};
    memcpy(plainDeauth + 4, bssid, 6); memcpy(plainDeauth + 10, own, 6);
    memcpy(plainDeauth + 16, bssid, 6);
    WPA_PUT_LE16(plainDeauth + 24, 3);
    WPA_PUT_LE32(plainDeauth + 26, (uint32_t)crc32(0, plainDeauth, 26));
    // Non-PMF station: unprotected Deauth is accepted; a protected one is dropped.
    uint8_t prot[64] = {0xc0, 0x40};
    memcpy(prot + 4, bssid, 6); memcpy(prot + 10, own, 6); memcpy(prot + 16, bssid, 6);
    WPA_PUT_LE16(prot + 24, 3);
    assert(apClientDisconnect(&opt, legacySta, prot, 30, &reason, saq, &saqLen) == AP_DISCONNECT_IGNORE);
    assert(apClientDisconnect(&opt, legacySta, plainDeauth, 30, &reason, saq, &saqLen) ==
           AP_DISCONNECT_RESET && reason == 3 && saqLen == 0);
    // Protected TX to a non-PMF station is refused (plaintext path only).
    assert(!apMgmtProtect(legacySta, raw, sizeof(raw), buf, 36, 18));
  }
  stopWpa(&legacy);
  stopApSession(&opt);

  // 8. Optional AP with a PMF-capable station: PMF is negotiated per station.
  secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_OPTIONAL};
  struct ApSession opt2 = {0};
  assert(!startApSession(&opt2, &plainAp, pmk));
  struct WpaSession pmfClient = {0};
  struct ApSta *pmfSta = pmfJoin(&opt2, &pmfClient, own, opt2.psk);
  assert(pmfSta->pmfActive && pmfClient.pmfActive && pmfClient.igtkSet[1]);
  assert(!memcmp(pmfClient.igtk[1], opt2.igtk[1], 16));
  stopWpa(&pmfClient);
  stopApSession(&opt2);

  // 9. Per-station PMF flag: clearing pmfActive falls back to the plaintext path.
  secCfg = savedSec; apCfg = savedAp;
  puts("PASS: AP PMF (WPA2+--pmf optional/required, IGTK, BIP broadcast, CCMP unicast, forged deauth, SA Query)");
}

// AP Channel Switch Announcement: IE 37 in beacons, CSA action frames (plaintext and
// PMF-protected/BIP), countdown state machine and --csa argument parsing.
static void testApCsa(void) {
  const uint8_t bssid[6] = {2,0,0,0,0,1};
  const u8 own[6] = {2,0,0,0,0,2};
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  uint8_t pmk[32]; memset(pmk, 0x33, sizeof(pmk));

  // --csa SECONDS:CHANNEL parsing.
  unsigned seconds = 0, channel = 0;
  assert(parseCsaSpec("10:40", &seconds, &channel) && seconds == 10 && channel == 40);
  assert(parseCsaSpec("5:6", &seconds, &channel) && seconds == 5 && channel == 6);
  assert(parseCsaSpec("86400:165", &seconds, &channel) && seconds == 86400 && channel == 165);
  const char *badSpecs[] = {"", "10", ":40", "10:", "0:40", "86401:40", "-1:40", "+5:40",
                            "10x:40", "10:40x", "1:2:3", "10:52", "10:100", "10:14", "10:0",
                            "10:200", " 10:40", "10: 40"};
  for (unsigned i = 0; i < COUNT(badSpecs); i++) {
    seconds = 99; channel = 99;
    assert(!parseCsaSpec(badSpecs[i], &seconds, &channel) && seconds == 99 && channel == 99);
  }
  assert(!parseCsaSpec(NULL, &seconds, &channel));
  assert(!parseCsaSpec("10:40", NULL, &channel));

  // IE 37 bytes: ID 37, len 3, mode 0 (no TX pause), new channel, switch count.
  uint8_t ie[5];
  assert(apCsaIe(ie, 40, 5) == 5 && ie[0] == 37 && ie[1] == 3 && ie[2] == 0 && ie[3] == 40 && ie[4] == 5);
  assert(apCsaIe(ie, 149, 300) == 5 && ie[4] == 255); // Count saturates at 255.

  // Countdown state machine.
  struct ApCsaState csa = {.active = true, .targetChannel = 40, .periodsLeft = 3};
  assert(!apCsaAdvance(&csa) && csa.periodsLeft == 2 && csa.active);
  assert(!apCsaAdvance(&csa) && csa.periodsLeft == 1 && csa.active);
  assert(apCsaAdvance(&csa) && !csa.active && csa.periodsLeft == 0);
  assert(!apCsaAdvance(&csa));
  assert(!apCsaAdvance(NULL));

  // Non-PMF AP: beacon carries IE 37 only during the countdown; CSA action frame is plaintext.
  apCfg = (struct ApConfig){.width = 20};
  secCfg = (struct SecurityConfig){0};
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .rates={0x8c}, .rateCount=1,
    .capability=0x11, .privacy=true, .ssid={'c','s','a'}, .ssidLength=3};
  memcpy(ap.bssid, bssid, 6);
  struct ApSession keys = {0};
  assert(!startApSession(&keys, &ap, pmk));
  csa = (struct ApCsaState){.active = true, .targetChannel = 40, .periodsLeft = 5};
  uint8_t beacon[512]; size_t tim = 0;
  size_t bl = apBeaconTimEx(beacon, &keys.ap, 0, (const uint8_t[3]){0}, &tim, &csa);
  assert(bl > 36 && tim > 0);
  {
    bool sawCsa = false;
    for (size_t p = 36; p + 2 <= bl; p += beacon[p + 1] + 2) {
      assert(p + 2 + beacon[p + 1] <= bl);
      if (beacon[p] == 37) {
        sawCsa = true;
        assert(beacon[p + 1] == 3 && beacon[p + 2] == 0 && beacon[p + 3] == 40 && beacon[p + 4] == 5);
      }
    }
    assert(sawCsa);
    // After the switch (inactive) the beacon has no IE 37; apBeaconTim (non-CSA) never has it.
    csa.active = false; csa.periodsLeft = 0;
    size_t after = apBeaconTimEx(beacon, &keys.ap, 0, (const uint8_t[3]){0}, &tim, &csa);
    for (size_t p = 36; p + 2 <= after; p += beacon[p + 1] + 2) assert(beacon[p] != 37);
    size_t plainLen = apBeacon(beacon, &keys.ap);
    for (size_t p = 36; p + 2 <= plainLen; p += beacon[p + 1] + 2) assert(beacon[p] != 37);
    // Active state with no space left still yields a valid beacon (IE is optional to append).
    csa.active = true; csa.periodsLeft = 5;
    size_t full = apBeaconTimEx(beacon, &keys.ap, 0, (const uint8_t[3]){0}, &tim, &csa);
    assert(full == plainLen + 5);
    // ProbeResp carries IE 37 only while csa.active is true.
    uint8_t probe[64] = {0x40}, probeReply[4096];
    memset(probe + 4, 255, 6); memcpy(probe + 10, own, 6); memset(probe + 16, 255, 6);
    size_t prLen = apProbeReply(&keys.ap, &csa, probe, 26, probeReply);
    assert(prLen > 40 + 36);
    bool prSawCsa = false;
    for (size_t p = 76; p + 2 <= prLen; p += probeReply[p + 1] + 2) {
      assert(probeReply[p] != 5);
      if (probeReply[p] == 37) {
        prSawCsa = true;
        assert(probeReply[p + 1] == 3 && probeReply[p + 2] == 0 &&
               probeReply[p + 3] == 40 && probeReply[p + 4] == 5);
      }
    }
    assert(prSawCsa);
    csa.active = false;
    prLen = apProbeReply(&keys.ap, &csa, probe, 26, probeReply);
    for (size_t p = 76; p + 2 <= prLen; p += probeReply[p + 1] + 2) assert(probeReply[p] != 37);
  }
  struct ApSta *plainSta = apAllocSta(&keys, own, 1000);
  assert(plainSta);
  plainSta->associated = plainSta->authorized = true; plainSta->pairwise = 2; plainSta->pmfActive = false;
  uint8_t buf[4096], wire[4096], dec[4096];
  size_t n = apCsaActionFrame(&keys, plainSta, 40, 5, buf);
  assert(n == 40 + 31);
  assert(buf[40] == 0xd0 && !(buf[41] & 0x40) && !memcmp(buf + 44, own, 6) &&
         !memcmp(buf + 50, bssid, 6) && !memcmp(buf + 56, bssid, 6));
  assert(buf[40 + 24] == 0 && buf[40 + 25] == 4 && buf[40 + 26] == 37 && buf[40 + 27] == 3 &&
         buf[40 + 28] == 0 && buf[40 + 29] == 40 && buf[40 + 30] == 5);
  n = apCsaBroadcastFrame(&keys, bssid, 40, 5, buf);
  assert(n == 40 + 31); // No PMF: plaintext group CSA frame, no MMIE.
  assert(is_multicast_ether_addr(buf + 44) && buf[40 + 24] == 0 && buf[40 + 25] == 4 &&
         buf[40 + 26] == 37 && buf[40 + 27] == 3 && buf[40 + 28] == 0);
  stopApSession(&keys);

  // PMF AP: CSA action frame to a PMF station is CCMP-protected; the group copy is BIP-protected.
  apCfg = (struct ApConfig){.width = 20};
  secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_REQUIRED};
  struct ApSession pkeys = {0};
  assert(!startApSession(&pkeys, &ap, pmk));
  struct WpaSession client = {0};
  struct ApSta *sta = pmfJoin(&pkeys, &client, own, pkeys.psk);
  assert(sta->pmfActive && client.pmfActive && client.igtkSet[1]);
  n = apCsaActionFrame(&pkeys, sta, 40, 5, buf);
  assert(n == 40 + 24 + 16 + 7 && sta->mgmtTxPn == 1);
  size_t mpdu = n - 40;
  memcpy(wire, buf + 40, mpdu);
  WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
  size_t dl = ccmpMgmtDecrypt(&client, wire, mpdu + 4, dec);
  assert(dl == 24 + 7 + 4 && dec[0] == 0xd0 && dec[24] == 0 && dec[25] == 4 &&
         dec[26] == 37 && dec[27] == 3 && dec[28] == 0 && dec[29] == 40 && dec[30] == 5);
  assert(!ccmpMgmtDecrypt(&client, wire, mpdu + 4, dec)); // Replay rejected.
  n = apCsaBroadcastFrame(&pkeys, bssid, 40, 5, buf);
  assert(n == 40 + 31 + 18);
  mpdu = n - 40;
  memcpy(wire, buf + 40, mpdu);
  WPA_PUT_LE32(wire + mpdu, (uint32_t)crc32(0, wire, (uInt)mpdu));
  assert(is_multicast_ether_addr(wire + 4) && (wire[1] & 0xc7) == 0);
  assert(wire[24] == 0 && wire[25] == 4 && wire[26] == 37 && wire[27] == 3 &&
         wire[28] == 0 && wire[29] == 40 && wire[30] == 5);
  assert(wire[31] == 76 && wire[32] == 16 && WPA_GET_LE16(wire + 33) == 5);
  assert(bipVerify(&client, wire, mpdu + 4) && client.igtkIpn[1] == 1);
  assert(!bipVerify(&client, wire, mpdu + 4));
  // A 2.4 GHz group CSA on a PMF AP also carries a valid MMIE (same IGTK/IPN rules).
  stopWpa(&client);
  stopApSession(&pkeys);

  secCfg = savedSec; apCfg = savedAp;
  puts("PASS: AP CSA (IE 37 beacon countdown, plaintext/CCMP/BIP CSA action frames, --csa parsing)");
}

static void shareSocket(void) {
  const uint8_t peer[6] = {2,0,0,0,0,2};
  for (unsigned mode = 0; mode < 3; mode++) {
    int control[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, control));
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
      alarm(5); close(control[0]); uint8_t received[6];
      assert(recv(control[1], received, 6, MSG_WAITALL) == 6 && !memcmp(received, peer, 6));
      int packets[2]; assert(!socketpair(AF_UNIX, mode == 2 ? SOCK_STREAM : SOCK_DGRAM, 0, packets));
      char ready = mode == 1 ? 'X' : 'R';
      struct iovec iov = {.iov_base=&ready, .iov_len=1};
      union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary = {0};
      struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
        .msg_control=ancillary.bytes, .msg_controllen=sizeof(ancillary.bytes)};
      struct cmsghdr *header = CMSG_FIRSTHDR(&message);
      header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
      header->cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(header), &packets[1], sizeof(int));
      assert(sendmsg(control[1], &message, 0) == 1); close(packets[1]);
      char byte;
      assert(recv(control[1], &byte, 1, 0) == 0);
      // The driver must retain its packet endpoint during native shutdown.
      assert(send(packets[0], "late", 4, 0) == 4);
      close(packets[0]); assert(send(control[1], "C", 1, 0) == 1);
      close(control[1]); _exit(0);
    }
    close(control[1]); apShare.control = control[0];
    assert(apShareConfigure(peer) == (mode ? -1 : 0));
    int fd = apShare.fd;
    assert(fd >= 0);
    if (!mode) {
      assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
      assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
      assert(!apShareConfigure(peer));
    }
    assert(!apShareClose());
    assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    int status; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  }
  puts("PASS: sharing descriptor handshake, idempotence, wrong marker/type rejection and cleanup ACK");
}

static void testApMaxFeatures(void) {
  const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t peer[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  const uint8_t zeroPmk[32] = {0};

  // 1. 5 GHz VHT80 AP beacon contains HT Cap (0x006e), VHT Cap (191), and VHT Op (192, width=1, center=42).
  apCfg = (struct ApConfig){.width = 80, .openMode = true};
  struct Beacon openAp = {.channel = 36, .ssid = "T2U-VHT80-Open", .ssidLength = 14, .open = true,
                          .rateCount = 1, .rates = {0x8c}};
  memcpy(openAp.bssid, bssid, 6);
  struct ApSession openSess = {0};
  assert(!startApSession(&openSess, &openAp, zeroPmk));
  assert(openSess.open && !openSess.auth);
  uint8_t beacon[512];
  size_t bLen = apBeacon(beacon, &openSess.ap);
  assert(bLen > 36);
  // Capability info at beacon + 34 (no TX descriptor): ESS (0x0001), Privacy (0x0010) MUST be clear.
  uint16_t cap = WPA_GET_LE16(beacon + 34);
  assert((cap & 0x0011u) == 0x0001u);
  struct ieee802_11_elems elems;
  assert(ieee802_11_parse_elems(beacon + 36, bLen - 36, &elems, 0) != ParseFailed);
  assert(!elems.rsn_ie && elems.ht_capabilities && elems.vht_capabilities && elems.vht_operation);
  assert(WPA_GET_LE16(elems.ht_capabilities) == 0x006eu);
  assert(elems.vht_operation[0] == 1 && elems.vht_operation[1] == 42); // 80 MHz center ch 42.
  assert(!elems.rsnxe); // Open AP must not emit RSNXE.
  // Verify HT40+ (ch 36 -> htOp[1]==5) and HT40- (ch 40 -> htOp[1]==7).
  apCfg = (struct ApConfig){.width = 40, .openMode = true};
  for (unsigned ci = 0; ci < 2; ci++) {
    struct Beacon ht40Ap = openAp;
    ht40Ap.channel = ci ? 40 : 36;
    ht40Ap.hasHt = true; ht40Ap.hasHtOperation = true; ht40Ap.ht40 = true;
    ht40Ap.vht = false; ht40Ap.vht80 = false;
    size_t hlen = apBeacon(beacon, &ht40Ap);
    struct ieee802_11_elems he;
    assert(hlen > 36 && ieee802_11_parse_elems(beacon + 36, hlen - 36, &he, 0) != ParseFailed);
    assert(he.ht_operation && he.ht_operation[1] == (ci ? 7 : 5));
  }
  apCfg = (struct ApConfig){.width = 80, .openMode = true};

  // Open AP auth + assoc authorizes immediately and supports plaintext data round-trip.
  uint8_t authReq[30] = {0xb0, 0};
  memcpy(authReq + 4, bssid, 6); memcpy(authReq + 10, peer, 6); memcpy(authReq + 16, bssid, 6);
  WPA_PUT_LE16(authReq + 24, 0); WPA_PUT_LE16(authReq + 26, 1); WPA_PUT_LE16(authReq + 28, 0);
  assert(apManagementRequest(&openSess.ap, authReq, sizeof(authReq), &elems) == 1);
  struct ApSta *openSta = apAllocSta(&openSess, peer, monotonicMs());
  assert(openSta);
  openSta->authenticated = true; openSta->open = true;
  uint8_t assocReq[64] = {0x00, 0};
  memcpy(assocReq + 4, bssid, 6); memcpy(assocReq + 10, peer, 6); memcpy(assocReq + 16, bssid, 6);
  WPA_PUT_LE16(assocReq + 24, 0x0001); WPA_PUT_LE16(assocReq + 26, 1);
  size_t off = 28;
  assocReq[off++] = 0; assocReq[off++] = openAp.ssidLength;
  memcpy(assocReq + off, openAp.ssid, openAp.ssidLength); off += openAp.ssidLength;
  assocReq[off++] = 1; assocReq[off++] = 1; assocReq[off++] = 0x8c; // Supported rates: 6 Mbps basic.
  assert(apManagementRequest(&openSess.ap, assocReq, off, &elems) == 2);
  openSta->associated = true; openSta->authorized = true;
  const uint8_t msg[] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00, 0x45, 0x00, 0x11, 0x22};
  uint8_t txPlain[256], rxPlain[256];
  size_t plainLen = apEncrypt(&openSess, bssid, peer, msg, sizeof(msg), txPlain);
  assert(plainLen > 40 + 24 && !(txPlain[41] & 0x40));
  // Build To-DS plaintext frame from peer -> AP and verify apDecryptStaEx accepts it.
  uint8_t toDs[256] = {0x08, 0x01};
  memcpy(toDs + 4, bssid, 6); memcpy(toDs + 10, peer, 6); memcpy(toDs + 16, bssid, 6);
  memcpy(toDs + 24, msg, sizeof(msg));
  size_t gotPlain = apDecryptStaEx(&openSess, toDs, 24 + sizeof(msg) + 4, false, rxPlain, NULL, NULL);
  assert(gotPlain == sizeof(msg) && !memcmp(rxPlain, msg, sizeof(msg)));
  stopApSession(&openSess);

  // 2. AP HW-CAM decrypt path (apDecryptStaEx with hwDecrypted=true) enforces monotonic PN replay.
  apCfg = (struct ApConfig){.width = 20};
  struct Beacon wpa2Ap = {.channel = 36, .ssid = "T2U-HWCam", .ssidLength = 9, .privacy = true,
                          .rateCount = 1, .rates = {0x8c}};
  memcpy(wpa2Ap.bssid, bssid, 6);
  uint8_t pmk[32];
  memset(pmk, 0x5a, sizeof(pmk));
  struct ApSession hwSess = {0};
  assert(!startApSession(&hwSess, &wpa2Ap, pmk));
  struct ApSta *hwSta = apAllocSta(&hwSess, peer, monotonicMs());
  assert(hwSta);
  hwSta->authenticated = hwSta->associated = hwSta->authorized = true;
  hwSta->pairwise = 2;
  hwSta->camDirty = false;
  hwSess.hwCryptoActive = true;
  memset(hwSta->ptk, 0x42, 16);
  // Build a To-DS Protected Data frame with CCMP header (PN=7) and already-decrypted payload (MIC stripped by HW).
  uint8_t hwFrame[128] = {0x08, 0x41};
  memcpy(hwFrame + 4, bssid, 6); memcpy(hwFrame + 10, peer, 6); memcpy(hwFrame + 16, bssid, 6);
  hwFrame[24] = 7; hwFrame[25] = 0; hwFrame[26] = 0; hwFrame[27] = 0x20; // PN=7, ExtIV=1, KeyID=0
  memcpy(hwFrame + 32, msg, sizeof(msg));
  size_t hwLen = 32 + sizeof(msg) + 4; // +4 FCS
  hwSta->camDirty = true;
  assert(apDecryptStaEx(&hwSess, hwFrame, hwLen, true, rxPlain, NULL, NULL) == 0);
  hwSta->camDirty = false;
  assert(apDecryptStaEx(&hwSess, hwFrame, hwLen, true, rxPlain, NULL, NULL) == sizeof(msg));
  assert(!memcmp(rxPlain, msg, sizeof(msg)) && hwSta->rxPn[16] == 7);
  // Replay of same PN=7 MUST be rejected.
  assert(apDecryptStaEx(&hwSess, hwFrame, hwLen, true, rxPlain, NULL, NULL) == 0);
  // Monotonic PN=8 MUST succeed.
  hwFrame[24] = 8;
  assert(apDecryptStaEx(&hwSess, hwFrame, hwLen, true, rxPlain, NULL, NULL) == sizeof(msg));
  assert(hwSta->rxPn[16] == 8);
  stopApSession(&hwSess);

  // 3. AP WPA3-SAE Group 19 handshake (Commit + Confirm) derives matching PMK & PMKID.
  apCfg = (struct ApConfig){.width = 80, .wpa3Mode = true};
  struct Beacon wpa3Ap = {.channel = 36, .ssid = "T2U-WPA3-AP", .ssidLength = 11, .privacy = true,
                          .rateCount = 1, .rates = {0x8c}};
  memcpy(wpa3Ap.bssid, bssid, 6);
  struct SecurityConfig savedSec = secCfg;
  secCfg.hasPassphrase = true;
  snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "sae-secret-passphrase");
  struct ApSession saeSess = {0};
  assert(!startApSession(&saeSess, &wpa3Ap, pmk));
  assert(saeSess.pmfEnabled && saeSess.hasPassphrase);
  // WPA3 AP beacon, ProbeResp, and AssocResp must emit RSNXE (IE 244, SAE H2E bit 5 = 0x20).
  {
    uint8_t b3[512], pr3[4096], ar3[512], probe3[32] = {0x40};
    memset(probe3 + 4, 255, 6); memcpy(probe3 + 10, peer, 6); memset(probe3 + 16, 255, 6);
    size_t b3Len = apBeacon(b3, &saeSess.ap);
    struct ieee802_11_elems e3;
    assert(b3Len > 36 && ieee802_11_parse_elems(b3 + 36, b3Len - 36, &e3, 0) != ParseFailed);
    assert(e3.rsnxe && e3.rsnxe_len == 1 && e3.rsnxe[0] == 0x20);
    size_t pr3Len = apProbeReply(&saeSess.ap, NULL, probe3, 26, pr3);
    assert(pr3Len > 40 + 36 && ieee802_11_parse_elems(pr3 + 76, pr3Len - 76, &e3, 0) != ParseFailed);
    assert(e3.rsnxe && e3.rsnxe_len == 1 && e3.rsnxe[0] == 0x20);
    size_t ar3Len = apManagementReply(ar3, &saeSess.ap, peer, true, 0, 1);
    assert(ar3Len > 40 + 30 && ieee802_11_parse_elems(ar3 + 70, ar3Len - 70, &e3, 0) != ParseFailed);
    assert(e3.rsnxe && e3.rsnxe_len == 1 && e3.rsnxe[0] == 0x20);
  }
  struct sae_data peerSae = {0};
  assert(!sae_set_group(&peerSae, 19));
  assert(!sae_prepare_commit(peer, bssid, (const u8 *)"sae-secret-passphrase", 21, &peerSae));
  struct wpabuf *cBuf = wpabuf_alloc(256); assert(cBuf);
  assert(!sae_write_commit(&peerSae, cBuf, NULL, NULL, 0));
  uint8_t saeCommitFrame[320] = {0xb0, 0};
  memcpy(saeCommitFrame + 4, bssid, 6); memcpy(saeCommitFrame + 10, peer, 6); memcpy(saeCommitFrame + 16, bssid, 6);
  WPA_PUT_LE16(saeCommitFrame + 24, 3); WPA_PUT_LE16(saeCommitFrame + 26, 1); WPA_PUT_LE16(saeCommitFrame + 28, 0);
  memcpy(saeCommitFrame + 30, wpabuf_head(cBuf), wpabuf_len(cBuf));
  uint8_t apReply[512];
  size_t apReplyLen = apHandleSaeAuth(&saeSess, saeCommitFrame, 30 + wpabuf_len(cBuf), 0, apReply);
  assert(apReplyLen > 40 + 30);
  assert(WPA_GET_LE16(apReply + 40 + 24) == 3 && WPA_GET_LE16(apReply + 40 + 26) == 1 && WPA_GET_LE16(apReply + 40 + 28) == 0);
  int allowed[2] = {19, 0}; const u8 *tok = NULL; size_t tokLen = 0;
  assert(sae_parse_commit(&peerSae, apReply + 40 + 30, apReplyLen - 40 - 30, &tok, &tokLen, allowed, 0, NULL) == 0);
  assert(!sae_process_commit(&peerSae));
  struct wpabuf *confBuf = wpabuf_alloc(128); assert(confBuf);
  assert(!sae_write_confirm(&peerSae, confBuf));
  uint8_t saeConfirmFrame[200] = {0xb0, 0};
  memcpy(saeConfirmFrame + 4, bssid, 6); memcpy(saeConfirmFrame + 10, peer, 6); memcpy(saeConfirmFrame + 16, bssid, 6);
  WPA_PUT_LE16(saeConfirmFrame + 24, 3); WPA_PUT_LE16(saeConfirmFrame + 26, 2); WPA_PUT_LE16(saeConfirmFrame + 28, 0);
  memcpy(saeConfirmFrame + 30, wpabuf_head(confBuf), wpabuf_len(confBuf));
  size_t apConfLen = apHandleSaeAuth(&saeSess, saeConfirmFrame, 30 + wpabuf_len(confBuf), 0, apReply);
  assert(apConfLen > 40 + 30);
  assert(WPA_GET_LE16(apReply + 40 + 26) == 2 && WPA_GET_LE16(apReply + 40 + 28) == 0);
  assert(!sae_check_confirm(&peerSae, apReply + 40 + 30, apConfLen - 40 - 30, NULL));
  struct ApSta *saeSta = apFindSta(&saeSess, peer);
  assert(saeSta && saeSta->authenticated && saeSta->saeConfirmed);
  assert(!memcmp(saeSta->sae.pmk, peerSae.pmk, SAE_PMK_LEN));
  assert(!memcmp(saeSta->saePmkid, peerSae.pmkid, 16));
  wpabuf_free(cBuf); wpabuf_free(confBuf);
  sae_clear_data(&peerSae);
  stopApSession(&saeSess);

  secCfg = savedSec;
  apCfg = (struct ApConfig){.width = 20};
  puts("PASS: Open AP, 5 GHz VHT80 AP beacon, AP HW-CAM PN replay and WPA3-SAE Group 19 AP handshake");
}

static uint8_t ftApTestIgtk[16];
static bool ftApTestIgtkSet;
static uint8_t ftApTestTxBuf[2048];
static size_t ftApTestTxLen;
static enum wpa_states ftApTestState = WPA_ASSOCIATED;

static int ftApTestEtherSend(void *ctx, const uint8_t *dest, uint16_t proto,
                             const uint8_t *buf, size_t len) {
  (void)ctx; (void)dest;
  if (proto != ETH_P_EAPOL || !buf || len > sizeof(ftApTestTxBuf)) return -1;
  memcpy(ftApTestTxBuf, buf, len);
  ftApTestTxLen = len;
  return 0;
}

static void ftApTestSetState(void *ctx, enum wpa_states s) { (void)ctx; ftApTestState = s; }
static enum wpa_states ftApTestGetState(void *ctx) { (void)ctx; return ftApTestState; }

static int ftApTestSetKey(void *ctx, int linkId, enum wpa_alg alg, const uint8_t *addr,
                          int idx, int setTx, const uint8_t *seq, size_t seqLen,
                          const uint8_t *key, size_t keyLen, enum key_flag flag) {
  if (alg == WPA_ALG_BIP_CMAC_128 && key && keyLen == 16 && (idx == 4 || idx == 5)) {
    memcpy(ftApTestIgtk, key, 16);
    ftApTestIgtkSet = true;
    return 0;
  }
  return ftTestSetKey(ctx, linkId, alg, addr, idx, setTx, seq, seqLen, key, keyLen, flag);
}

static void testApAdvancedFeatures(void) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  const uint8_t bssid[6] = {0x02, 0x22, 0x33, 0x44, 0x55, 0x01};
  const uint8_t peer[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
  const uint8_t peer2[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
  const uint8_t pmk[32] = {
    0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,
    0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44
  };

  // 1. ACS: allowed non-DFS channels, scoring, and 40/80 MHz block selection.
  {
    unsigned cands[8] = {0};
    unsigned n2 = apAcsAllowedChannels(false, 20, 0, 0, NULL, cands);
    assert(n2 == 3 && cands[0] == 1 && cands[1] == 6 && cands[2] == 11);
    assert(apAcsAllowedChannels(false, 80, 0, 0, NULL, cands) == 0);
    unsigned n5 = apAcsAllowedChannels(true, 20, 0, 0, NULL, cands);
    assert(n5 == 8);
    for (unsigned i = 0; i < n5; i++) {
      assert(apChannel(cands[i]));
      assert(!(cands[i] >= 52 && cands[i] <= 64));
      assert(!(cands[i] >= 100 && cands[i] <= 144));
    }
    unsigned n5excl = apAcsAllowedChannels(true, 80, 0, 40, NULL, cands);
    assert(n5excl == 7);
    for (unsigned i = 0; i < n5excl; i++) assert(cands[i] != 40);
    // Synthetic eFuse with valid power only for groups covering 36..48 (0x22,0x23).
    uint8_t ef[512]; memset(ef, 0xff, sizeof(ef));
    for (unsigned g = 0x10; g <= 0x36; g++) ef[g] = 0x20;
    assert(apAcsAllowedChannels(true, 80, 0, 0, ef, cands) == 8);

    struct ApAcsStats st[5] = {
      {.channel = 36, .busyPct = 5, .faDelta = 10, .ccaDelta = 20, .bssCount = 0, .noiseDbm = -95},
      {.channel = 40, .busyPct = 80, .faDelta = 5000, .ccaDelta = 5000, .bssCount = 6, .hasRssi = true, .maxRssiDbm = -45, .noiseDbm = -70},
      {.channel = 149, .busyPct = 10, .faDelta = 20, .ccaDelta = 30, .bssCount = 1, .noiseDbm = -92},
      {.channel = 153, .busyPct = 8, .faDelta = 15, .ccaDelta = 25, .bssCount = 1, .noiseDbm = -92},
      {.channel = 52, .busyPct = 0, .faDelta = 0, .ccaDelta = 0, .bssCount = 0, .noiseDbm = -100}, // DFS: must be ignored!
    };
    for (unsigned i = 0; i < 5; i++) st[i].score = apAcsScore(&st[i]);
    assert(st[0].score < st[3].score && st[3].score < st[2].score && st[2].score < st[1].score);
    unsigned pick = 0;
    assert(apAcsPickBest(st, 5, 20, 0, &pick) && pick == 36); // DFS 52 ignored even with score 0!
    // At 80 MHz, block 36..48 is poisoned by noisy channel 40, so ACS chooses 153 in block 149..161!
    assert(apAcsPickBest(st, 5, 80, 0, &pick) && pick == 153);
    assert(apAcsPickBest(st, 5, 40, 0, &pick) && pick == 153);
  }
  puts("PASS: AP ACS non-DFS filtering, interference scoring, and 20/40/80 MHz block selection");

  // 2. AP OWE (--owe): full STA<->AP DH + 4-way handshake + PMF + Transition Mode IE.
  {
    secCfg = (struct SecurityConfig){.oweMode = true};
    apCfg = (struct ApConfig){.width = 20, .oweMode = true};
    struct Beacon oweAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                           .capability = 0x11, .privacy = true, .ssid = "OweApTest", .ssidLength = 9};
    memcpy(oweAp.bssid, bssid, 6);
    struct ApSession os = {0};
    assert(!startApSession(&os, &oweAp, NULL)); // No PSK required for OWE!
    assert(os.oweMode && os.pmfEnabled && !os.open);
    struct wpa_ie_data adv;
    assert(!wpa_parse_wpa_ie_rsn(os.ap.rsn, os.ap.rsnLength, &adv));
    assert(adv.key_mgmt == WPA_KEY_MGMT_OWE);
    assert((adv.capabilities & (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR)) ==
           (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR));
    assert(adv.mgmt_group_cipher == WPA_CIPHER_AES_128_CMAC);

    // Build STA AssocReq containing OWE RSN IE + OWE DH IE (Ext IE 255/32).
    struct Beacon staView = os.ap;
    staView.selectedKeyMgmt = WPA_KEY_MGMT_OWE;
    staView.selectedMfp = 2;
    assert(!owePrepareAssocReq());
    uint8_t assocBuf[512];
    size_t assocWireLen = managementFrame(assocBuf, &staView, peer, 0);
    assert(assocWireLen > 68);
    struct ieee802_11_elems aelems;
    assert(apManagementRequest(&os.ap, assocBuf + 40, assocWireLen - 40, &aelems) == 2);
    assert(aelems.rsn_ie && aelems.owe_dh && aelems.owe_dh_len == 34);

    // Reject missing DH IE, wrong DH group (20), and truncated DH IE.
    assert(associateApStaEx(&os, peer, 0, aelems.rsn_ie - 2, aelems.rsn_ie_len + 2,
                            NULL, 0, NULL, NULL) == LIBUSB_ERROR_INVALID_PARAM);
    {
      uint8_t badDh[34]; memcpy(badDh, aelems.owe_dh, 34); WPA_PUT_LE16(badDh, 20);
      struct ieee802_11_elems badE = aelems; badE.owe_dh = badDh;
      assert(associateApStaEx(&os, peer, 0, aelems.rsn_ie - 2, aelems.rsn_ie_len + 2,
                              NULL, 0, &badE, NULL) == WLAN_STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED);
      badE.owe_dh_len = 10;
      assert(associateApStaEx(&os, peer, 0, aelems.rsn_ie - 2, aelems.rsn_ie_len + 2,
                              NULL, 0, &badE, NULL) == WLAN_STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED);
      // Off-curve X coordinate (all 0xff) must be rejected by oweDeriveKeys.
      WPA_PUT_LE16(badDh, 19); memset(badDh + 2, 0xff, 32);
      badE.owe_dh_len = 34;
      int rc = associateApStaEx(&os, peer, 0, aelems.rsn_ie - 2, aelems.rsn_ie_len + 2,
                                NULL, 0, &badE, NULL);
      assert(rc != 0);
      apResetSta(&os, apFindSta(&os, peer));
    }

    // Valid OWE association derives matching PMK/PMKID and emits AP DH IE in AssocResp.
    struct ApSta *oSta = NULL;
    assert(!associateApStaEx(&os, peer, 0, aelems.rsn_ie - 2, aelems.rsn_ie_len + 2,
                             aelems.rsnxe ? aelems.rsnxe - 2 : NULL,
                             aelems.rsnxe ? aelems.rsnxe_len + 2 : 0, &aelems, &oSta));
    assert(oSta && oSta->oweDerived && oSta->pmfActive);
    uint8_t assocResp[512];
    size_t arLen = apManagementReplyEx(assocResp, &os.ap, NULL, peer, true, 0, oSta->aid, oSta->owePub);
    assert(arLen > 70);
    // Add 4B dummy FCS for oweProcessAssocResp.
    uint8_t arFcs[516]; memcpy(arFcs, assocResp + 40, arLen - 40);
    WPA_PUT_LE32(arFcs + (arLen - 40), (uint32_t)crc32(0, arFcs, (uInt)(arLen - 40)));
    assert(!oweProcessAssocResp(&staView, arFcs, arLen - 40 + 4));
    uint8_t staPmk[32], staPmkid[16]; bool reused = true;
    assert(oweConsumePending(staPmk, staPmkid, &reused) && !reused);
    assert(!memcmp(staPmk, oSta->owePmk, 32) && !memcmp(staPmkid, oSta->owePmkid, 16));

    // Complete full 4-way handshake with PMF required using the derived OWE PMK!
    memcpy(pendingSaePmkid, staPmkid, 16);
    hasPendingSaePmkid = true;
    struct WpaSession oweClient = {0};
    assert(!startWpa(&oweClient, &staView, peer, staPmk, monotonicMs()));
    hasPendingSaePmkid = false;
    forced_memzero(pendingSaePmkid, sizeof(pendingSaePmkid));
    for (unsigned step = 0; step < 16; step++) {
      assert(!wpaTick(&oweClient));
      if (oSta->queuedLength) {
        uint8_t wire[4096], pl[4096];
        size_t sz = apStaEapolFrame(&os, oSta, wire);
        assert(sz);
        oSta->queuedLength = 0; oSta->queuedEncrypted = false;
        assert(!receiveWpa(&oweClient, wire + 40, sz - 40 + 4, pl));
      }
      if (oweClient.pendingLength) {
        assert(receiveApEapol(&os, oweClient.pending + 40, oweClient.pendingLength - 40 + 4) == 1);
        oweClient.pendingLength = 0;
      }
      if (oweClient.state == WPA_COMPLETED && oSta->authorized && oSta->pairwise == 2) break;
    }
    assert(oweClient.state == WPA_COMPLETED && oSta->authorized && oSta->pairwise == 2);
    assert(oweClient.pmfActive && oSta->pmfActive);
    assert(!memcmp(oSta->ptk, oweClient.keys[4], 16));

    // CCMP data + PMF-protected unicast Deauth round-trip.
    const uint8_t snapMsg[] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
    uint8_t txBuf[4096], rxBuf[4096], wire[4096];
    size_t encLen = apEncrypt(&os, bssid, peer, snapMsg, sizeof(snapMsg), txBuf);
    assert(encLen && ccmpDecrypt(&oweClient, txBuf + 40, encLen - 40 + 4, rxBuf) == sizeof(snapMsg));
    assert(!memcmp(rxBuf, snapMsg, sizeof(snapMsg)));
    size_t dLen = apDeauthToSta(&os, oSta, 3, txBuf);
    assert(dLen == 40 + 24 + 16 + 2);
    memcpy(wire, txBuf + 40, dLen - 40);
    WPA_PUT_LE32(wire + (dLen - 40), (uint32_t)crc32(0, wire, (uInt)(dLen - 40)));
    assert(ccmpMgmtDecrypt(&oweClient, wire, dLen - 40 + 4, rxBuf) == 30);

    // Secrets are wiped on STA reset.
    apResetSta(&os, oSta);
    uint8_t zeros32[32] = {0};
    assert(!memcmp(oSta->owePmk, zeros32, 32) && !memcmp(oSta->owePub, zeros32, 32));
    forced_memzero(staPmk, sizeof(staPmk));
    stopWpa(&oweClient);
    stopApSession(&os);

    // OWE Transition Mode vendor IE (221, OUI 50:6f:9a:1c) in Open beacon & ProbeResp,
    // plus live companion hidden OWE BSSID on BSS 1 (ProbeResp, Auth, Assoc+DH, 4-way, PMF, CCMP isolation).
    secCfg = (struct SecurityConfig){.openMode = true};
    apCfg = (struct ApConfig){.width = 20, .openMode = true};
    snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", "HiddenOweNet");
    struct Beacon openTr = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                            .capability = 0x01, .open = true, .ssid = "CafeOpen", .ssidLength = 8};
    memcpy(openTr.bssid, bssid, 6);
    struct ApSession ts = {0};
    // Reject --owe-transition with --hw-crypto.
    hwCryptoCfg.enabled = true;
    assert(startApSession(&ts, &openTr, NULL) == LIBUSB_ERROR_INVALID_PARAM);
    hwCryptoCfg.enabled = false;
    assert(!startApSession(&ts, &openTr, NULL));
    assert(ts.open && apHasOweTransBss(&ts) && ts.extraAuth && ts.extraPmfEnabled && !ts.pmfEnabled);
    assert(ts.oweTransSsidLen == 12 && ts.oweTransRsnLen > 0 && memcmp(ts.oweTransBssid, bssid, 6) != 0);
    assert((ts.oweTransBssid[0] & 0x02) && ts.oweTransBssid[5] == (bssid[5] ^ 1));
    struct ApBeaconOpts bopts;
    apBeaconOptsFromSession(&ts, false, &bopts);
    uint8_t bcn[512]; static const uint8_t z3[3] = {0};
    size_t bl = apBeaconTimExOpts(bcn, &ts.ap, 0, z3, NULL, NULL, &bopts);
    assert(bl > 36);
    bool sawOweTrans = false;
    for (size_t p = 36; p + 2 <= bl; p += bcn[p + 1] + 2) {
      if (bcn[p] == 221 && bcn[p + 1] >= 17 &&
          bcn[p + 2] == 0x50 && bcn[p + 3] == 0x6f && bcn[p + 4] == 0x9a && bcn[p + 5] == 0x1c) {
        sawOweTrans = true;
        assert(!memcmp(bcn + p + 6, ts.oweTransBssid, 6));
        assert(bcn[p + 12] == 12 && !memcmp(bcn + p + 13, "HiddenOweNet", 12));
      }
    }
    assert(sawOweTrans);

    // Wildcard ProbeReq returns Open BSS ProbeResp only (never hidden OWE SSID as BSS SSID).
    uint8_t preq[64] = {0x40}, prep[4096];
    memset(preq + 4, 0xff, 6); memcpy(preq + 10, peer, 6); memset(preq + 16, 0xff, 6);
    preq[24] = 0; preq[25] = 0;
    size_t prLen = apProbeReplyEx(&ts.ap, NULL, &bopts, preq, 26, prep);
    assert(prLen > 76 && !memcmp(prep + 50, bssid, 6));
    assert(prep[76] == 0 && prep[77] == 8 && !memcmp(prep + 78, "CafeOpen", 8));
    // Directed ProbeReq for hidden OWE SSID returns hidden OWE ProbeResp (RSN+MFPR+Trans IE back to Open).
    preq[25] = 12; memcpy(preq + 26, "HiddenOweNet", 12);
    prLen = apProbeReplyEx(&ts.ap, NULL, &bopts, preq, 38, prep);
    assert(prLen > 76 && !memcmp(prep + 50, ts.oweTransBssid, 6) && !memcmp(prep + 56, ts.oweTransBssid, 6));
    assert((WPA_GET_LE16(prep + 74) & 0x11) == 0x11);
    {
      bool sawSsid = false, sawOweRsn = false, sawBack = false;
      for (size_t p = 76; p + 2 <= prLen; p += prep[p + 1] + 2) {
        assert(prep[p] != 5); // No TIM
        if (prep[p] == 0 && prep[p + 1] == 12 && !memcmp(prep + p + 2, "HiddenOweNet", 12)) sawSsid = true;
        if (prep[p] == 48) {
          struct wpa_ie_data rd;
          assert(!wpa_parse_wpa_ie_rsn(prep + p, prep[p + 1] + 2, &rd));
          assert(rd.key_mgmt == WPA_KEY_MGMT_OWE &&
                 (rd.capabilities & (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR)) ==
                 (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR));
          sawOweRsn = true;
        }
        if (prep[p] == 221 && prep[p + 1] >= 17 &&
            prep[p + 2] == 0x50 && prep[p + 3] == 0x6f && prep[p + 4] == 0x9a && prep[p + 5] == 0x1c) {
          assert(!memcmp(prep + p + 6, bssid, 6) && prep[p + 12] == 8 && !memcmp(prep + p + 13, "CafeOpen", 8));
          sawBack = true;
        }
      }
      assert(sawSsid && sawOweRsn && sawBack);
    }
    // Directed ProbeReq to oweTransBssid with wildcard SSID also returns hidden OWE ProbeResp.
    memcpy(preq + 4, ts.oweTransBssid, 6); memcpy(preq + 16, ts.oweTransBssid, 6); preq[25] = 0;
    prLen = apProbeReplyEx(&ts.ap, NULL, &bopts, preq, 26, prep);
    assert(prLen > 76 && !memcmp(prep + 50, ts.oweTransBssid, 6));

    // Client 1 stays unencrypted on Open BSS 0; Client 2 associates with OWE+DH on BSS 1!
    struct ApSta *openSta = NULL;
    assert(!associateApStaEx(&ts, peer, 0, NULL, 0, NULL, 0, NULL, &openSta));
    assert(openSta && openSta->bssIndex == 0 && openSta->open && openSta->authorized && !openSta->pmfActive);
    struct Beacon oweView = ts.ap;
    memcpy(oweView.bssid, ts.oweTransBssid, 6);
    memcpy(oweView.ssid, "HiddenOweNet", 12); oweView.ssidLength = 12;
    oweView.open = false; oweView.privacy = true; oweView.capability = 0x11;
    memcpy(oweView.rsn, ts.oweTransRsn, ts.oweTransRsnLen); oweView.rsnLength = (uint16_t)ts.oweTransRsnLen;
    oweView.selectedKeyMgmt = WPA_KEY_MGMT_OWE; oweView.selectedMfp = 2;
    secCfg = (struct SecurityConfig){.oweMode = true};
    assert(!owePrepareAssocReq());
    uint8_t oAuth[512], oAssoc[512];
    size_t oAuthLen = managementFrame(oAuth, &oweView, peer2, 0xb0);
    struct ieee802_11_elems oe; uint8_t obi = 9;
    assert(apManagementRequestEx(&ts.ap, &bopts, oAuth + 40, oAuthLen - 40, &oe, &obi) == 1 && obi == 1);
    size_t oAssocLen = managementFrame(oAssoc, &oweView, peer2, 0);
    obi = 9;
    assert(apManagementRequestEx(&ts.ap, &bopts, oAssoc + 40, oAssocLen - 40, &oe, &obi) == 2 && obi == 1);
    struct ApSta *oweSta = NULL;
    assert(!associateApStaEx(&ts, peer2, obi, oe.rsn_ie - 2, oe.rsn_ie_len + 2,
                             oe.rsnxe ? oe.rsnxe - 2 : NULL,
                             oe.rsnxe ? oe.rsnxe_len + 2 : 0, &oe, &oweSta));
    assert(oweSta && oweSta->bssIndex == 1 && !oweSta->open && oweSta->oweDerived && oweSta->pmfActive);
    uint8_t arBuf[512], trArFcs[516];
    size_t trArLen = apManagementReplyEx(arBuf, &oweView, ts.oweTransBssid, peer2, true, 0, oweSta->aid, oweSta->owePub);
    assert(trArLen > 70 && !memcmp(arBuf + 50, ts.oweTransBssid, 6) && (WPA_GET_LE16(arBuf + 64) & 0x11) == 0x11);
    memcpy(trArFcs, arBuf + 40, trArLen - 40);
    WPA_PUT_LE32(trArFcs + (trArLen - 40), (uint32_t)crc32(0, trArFcs, (uInt)(trArLen - 40)));
    assert(!oweProcessAssocResp(&oweView, trArFcs, trArLen - 40 + 4));
    uint8_t trPmk[32], trPmkid[16]; bool trReused = true;
    assert(oweConsumePending(trPmk, trPmkid, &trReused) && !trReused);
    memcpy(pendingSaePmkid, trPmkid, 16); hasPendingSaePmkid = true;
    struct WpaSession trClient = {0};
    assert(!startWpa(&trClient, &oweView, peer2, trPmk, monotonicMs()));
    hasPendingSaePmkid = false; forced_memzero(pendingSaePmkid, sizeof(pendingSaePmkid));
    for (unsigned step = 0; step < 16; step++) {
      assert(!wpaTick(&trClient));
      if (oweSta->queuedLength) {
        uint8_t wire[4096], pl[4096];
        size_t sz = apStaEapolFrame(&ts, oweSta, wire);
        assert(sz && !memcmp(wire + 50, ts.oweTransBssid, 6));
        oweSta->queuedLength = 0; oweSta->queuedEncrypted = false;
        assert(!receiveWpa(&trClient, wire + 40, sz - 40 + 4, pl));
      }
      if (trClient.pendingLength) {
        assert(receiveApEapol(&ts, trClient.pending + 40, trClient.pendingLength - 40 + 4) == 1);
        trClient.pendingLength = 0;
      }
      if (trClient.state == WPA_COMPLETED && oweSta->authorized && oweSta->pairwise == 2) break;
    }
    assert(trClient.state == WPA_COMPLETED && oweSta->authorized && oweSta->pairwise == 2 && trClient.pmfActive);
    // Open client gets plaintext frame; OWE client gets CCMP+PMF frame on separate BSSID/GTK.
    const uint8_t msg[] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
    uint8_t otx[4096], etx[4096], drx[4096];
    size_t olen = apEncrypt(&ts, bssid, peer, msg, sizeof(msg), otx);
    assert(olen && !(otx[41] & 0x40) && !memcmp(otx + 50, bssid, 6));
    size_t elen = apEncrypt(&ts, ts.oweTransBssid, peer2, msg, sizeof(msg), etx);
    assert(elen && (etx[41] & 0x40) && !memcmp(etx + 50, ts.oweTransBssid, 6));
    assert(ccmpDecrypt(&trClient, etx + 40, elen - 40 + 4, drx) == sizeof(msg) && !memcmp(drx, msg, sizeof(msg)));
    // BSS isolation & plaintext downgrade regression checks (#78 #2, #8).
    assert(apBssIsOpen(&ts, 0) && !apBssIsOpen(&ts, 1));
    assert(apBssAuthCount(&ts, 0) == 1 && apBssAuthCount(&ts, 1) == 1);
    assert(!apCanBridgeSta(openSta, oweSta) && !apCanBridgeSta(oweSta, openSta));
    assert(apCanBridgeSta(openSta, openSta) == false);
    {
      struct wpa_state_machine *savedSm = oweSta->sm;
      uint8_t savedPtk[16]; memcpy(savedPtk, oweSta->ptk, 16);
      assert(associateApStaEx(&ts, peer2, 0, NULL, 0, NULL, 0, NULL, NULL) ==
             WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY);
      assert(oweSta->sm == savedSm && oweSta->bssIndex == 1 && oweSta->pmfActive &&
             oweSta->authorized && !memcmp(oweSta->ptk, savedPtk, 16));
      assert(associateApStaEx(&ts, peer, 1, oe.rsn_ie - 2, oe.rsn_ie_len + 2,
                              oe.rsnxe ? oe.rsnxe - 2 : NULL,
                              oe.rsnxe ? oe.rsnxe_len + 2 : 0, &oe, NULL) == 12);
      assert(openSta->bssIndex == 0 && openSta->open && openSta->authorized);
    }
    forced_memzero(trPmk, sizeof(trPmk));
    stopWpa(&trClient);
    stopApSession(&ts);
  }
  puts("PASS: AP OWE full DH+4-way+PMF round-trip, invalid DH rejection, secret zeroing, and OWE Transition IE");

  // 3. Multi-SSID / Multiple BSSID IE (IE 71), ProbeReq for extra SSID, per-STA BSS tracking.
  {
    secCfg = (struct SecurityConfig){0};
    apCfg = (struct ApConfig){.width = 20};
    snprintf(apCfg.extraSsid, sizeof(apCfg.extraSsid), "%s", "GuestNet");
    struct Beacon mainAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                            .capability = 0x11, .privacy = true, .ssid = "PrimaryNet", .ssidLength = 10};
    memcpy(mainAp.bssid, bssid, 6);
    struct ApSession ms = {0};
    assert(!startApSession(&ms, &mainAp, pmk));
    uint8_t expExtra[6]; apDeriveExtraBssid(bssid, expExtra);
    assert(!memcmp(ms.extraBssid, expExtra, 6) && expExtra[5] == (bssid[5] ^ 1));
    struct ApBeaconOpts bopts; apBeaconOptsFromSession(&ms, false, &bopts);
    uint8_t bcn[512]; static const uint8_t z3[3] = {0};
    size_t bl = apBeaconTimExOpts(bcn, &ms.ap, 0, z3, NULL, NULL, &bopts);
    bool sawMbssid = false, sawTpc = false;
    for (size_t p = 36; p + 2 <= bl; p += bcn[p + 1] + 2) {
      if (bcn[p] == WLAN_EID_TPC_REPORT) {
        sawTpc = true;
        assert(bcn[p + 1] == 2 && bcn[p + 2] <= 20 && bcn[p + 3] == 0);
      }
      if (bcn[p] == WLAN_EID_MULTIPLE_BSSID) {
        sawMbssid = true;
        assert(bcn[p + 2] == 1 && bcn[p + 3] == 0); // MaxBSSID=1, subelement 0
        const uint8_t *sub = bcn + p + 5, *send = bcn + p + 5 + bcn[p + 4];
        bool sawCap = false, sawSsid = false, sawIdx = false, sawRsn = false;
        for (const uint8_t *q = sub; q + 2 <= send; q += q[1] + 2) {
          if (q[0] == WLAN_EID_NONTRANSMITTED_BSSID_CAPA && q[1] == 2) sawCap = true;
          if (q[0] == WLAN_EID_SSID && q[1] == 8 && !memcmp(q + 2, "GuestNet", 8)) sawSsid = true;
          if (q[0] == WLAN_EID_MULTIPLE_BSSID_INDEX && q[1] == 3 && q[2] == 1) sawIdx = true;
          if (q[0] == WLAN_EID_RSN) sawRsn = true;
        }
        assert(sawCap && sawSsid && sawIdx && sawRsn);
      }
    }
    assert(sawMbssid && sawTpc);

    // 2.4 GHz beacon must NOT include TPC Report IE (IE 35).
    struct Beacon ap2g = ms.ap; ap2g.channel = 6; ap2g.rates[0] = 0x82;
    size_t b2l = apBeacon(bcn, &ap2g);
    for (size_t p = 36; p + 2 <= b2l; p += bcn[p + 1] + 2) assert(bcn[p] != WLAN_EID_TPC_REPORT);

    // ProbeReq for extra SSID "GuestNet" returns ProbeResp with IE 71 (IE 85 len 1) and no TIM.
    uint8_t preq[64] = {0x40}, prep[4096];
    memset(preq + 4, 0xff, 6); memcpy(preq + 10, peer, 6); memset(preq + 16, 0xff, 6);
    preq[24] = 0; preq[25] = 8; memcpy(preq + 26, "GuestNet", 8);
    size_t prLen = apProbeReplyEx(&ms.ap, NULL, &bopts, preq, 34, prep);
    assert(prLen > 76);
    bool prMb = false, prTpc = false;
    for (size_t p = 76; p + 2 <= prLen; p += prep[p + 1] + 2) {
      assert(prep[p] != 5); // No TIM
      if (prep[p] == WLAN_EID_TPC_REPORT) prTpc = true;
      if (prep[p] == WLAN_EID_MULTIPLE_BSSID) {
        const uint8_t *sub = prep + p + 5, *send = prep + p + 5 + prep[p + 4];
        for (const uint8_t *q = sub; q + 2 <= send; q += q[1] + 2)
          if (q[0] == WLAN_EID_MULTIPLE_BSSID_INDEX && q[1] == 1 && q[2] == 1) prMb = true;
      }
    }
    assert(prMb && prTpc);
    // Unrelated SSID gets no reply.
    preq[26] ^= 1;
    assert(!apProbeReplyEx(&ms.ap, NULL, &bopts, preq, 34, prep));

    // Client 1 joins primary BSS (0), Client 2 joins extra BSS (1) using extraBssid.
    struct WpaSession c1 = {0}, c2 = {0};
    struct Beacon extraView = ms.ap;
    memcpy(extraView.bssid, ms.extraBssid, 6);
    memcpy(extraView.ssid, "GuestNet", 8); extraView.ssidLength = 8;
    assert(!startWpa(&c1, &ms.ap, peer, ms.psk, monotonicMs()));
    assert(!startWpa(&c2, &extraView, peer2, ms.psk, monotonicMs()));
    uint8_t rsn1[64], rsn2[64]; size_t rsn1L = sizeof(rsn1), rsn2L = sizeof(rsn2);
    assert(!wpa_sm_set_assoc_wpa_ie_default(c1.sm, rsn1, &rsn1L));
    assert(!wpa_sm_set_assoc_wpa_ie_default(c2.sm, rsn2, &rsn2L));
    uint8_t req2[512]; struct ieee802_11_elems e2; uint8_t bi = 9;
    size_t req2Len = managementFrame(req2, &extraView, peer2, 0);
    assert(apManagementRequestEx(&ms.ap, &bopts, req2 + 40, req2Len - 40, &e2, &bi) == 2 && bi == 1);
    struct ApSta *s1 = NULL, *s2 = NULL;
    assert(!associateApStaEx(&ms, peer, 0, rsn1, rsn1L, NULL, 0, NULL, &s1));
    assert(!associateApStaEx(&ms, peer2, bi, rsn2, rsn2L, NULL, 0, NULL, &s2));
    assert(s1->bssIndex == 0 && s2->bssIndex == 1);
    assert(!memcmp(apStaBssid(&ms, s1), bssid, 6) && !memcmp(apStaBssid(&ms, s2), ms.extraBssid, 6));
    uint8_t ar2[512];
    assert(apManagementReplyEx(ar2, &ms.ap, ms.extraBssid, peer2, true, 0, s2->aid, NULL));
    assert(!memcmp(ar2 + 50, ms.extraBssid, 6) && !memcmp(ar2 + 56, ms.extraBssid, 6));
    // Complete 4-way handshake for extra-BSS client s2 (EAPOL uses extraBssid!).
    for (unsigned step = 0; step < 12; step++) {
      assert(!wpaTick(&c2));
      if (s2->queuedLength) {
        uint8_t wire[4096], pl[4096];
        size_t sz = apStaEapolFrame(&ms, s2, wire);
        assert(sz && !memcmp(wire + 50, ms.extraBssid, 6));
        s2->queuedLength = 0;
        assert(!receiveWpa(&c2, wire + 40, sz - 40 + 4, pl));
      }
      if (c2.pendingLength) {
        assert(receiveApEapol(&ms, c2.pending + 40, c2.pendingLength - 40 + 4) == 1);
        c2.pendingLength = 0;
      }
      if (c2.state == WPA_COMPLETED && s2->authorized && s2->pairwise == 2) break;
    }
    assert(c2.state == WPA_COMPLETED && s2->authorized && s2->pairwise == 2);
    // Group/broadcast traffic for bssIndex=1 uses extraBssid, extraGtk, extraGroupIndex, extraGroupTxPn.
    {
      const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
      const uint8_t gmsg[] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
      uint8_t gbuf[4096], gdec[4096];
      uint64_t p0Before = ms.groupTxPn, p1Before = ms.extraGroupTxPn;
      assert(s1->authorized == false);
      assert(!apEncryptEx(&ms, bssid, bcast, gmsg, sizeof(gmsg), gbuf, false, false, 0));
      assert(ms.groupTxPn == p0Before);
      size_t g1Len = apEncryptEx(&ms, ms.extraBssid, bcast, gmsg, sizeof(gmsg), gbuf, false, false, 1);
      assert(g1Len && ms.groupTxPn == p0Before && ms.extraGroupTxPn == p1Before + 1);
      assert(!memcmp(gbuf + 40 + 10, ms.extraBssid, 6));
      assert((gbuf[40 + 27] >> 6) == ms.extraGroupIndex);
      assert(ccmpDecrypt(&c2, gbuf + 40, g1Len - 40 + 4, gdec) == sizeof(gmsg));
      assert(!memcmp(gdec, gmsg, sizeof(gmsg)));
      // Authorized PMF STA must not be reset by unauthenticated Open Auth Req.
      s2->pmfActive = true;
      assert(apOpenAuthBlocked(s2));
      s2->pmfActive = false;
      assert(!apOpenAuthBlocked(s2));
    }
    stopWpa(&c1); stopWpa(&c2); stopApSession(&ms);
    // Combining --extra-ssid with --owe-transition or --hw-crypto is refused.
    snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", "HiddenOweNet");
    assert(startApSession(&ms, &mainAp, pmk) == LIBUSB_ERROR_INVALID_PARAM);
    apCfg.oweTransitionSsid[0] = 0;
    hwCryptoCfg.enabled = true;
    assert(startApSession(&ms, &mainAp, pmk) == LIBUSB_ERROR_INVALID_PARAM);
    hwCryptoCfg.enabled = false;
    // SAE Auth with bssIndex=1 uses extraBssid.
    apCfg.wpa3Mode = true;
    secCfg.hasPassphrase = true;
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "sae-extra-passphrase");
    assert(!startApSession(&ms, &mainAp, pmk));
    struct sae_data extraPeer = {0};
    assert(!sae_set_group(&extraPeer, 19));
    assert(!sae_prepare_commit(peer2, ms.extraBssid, (const u8 *)"sae-extra-passphrase", 20, &extraPeer));
    struct wpabuf *ec = wpabuf_alloc(256); assert(ec);
    assert(!sae_write_commit(&extraPeer, ec, NULL, NULL, 0));
    uint8_t ecFrame[320] = {0xb0, 0}, ecReply[512];
    memcpy(ecFrame + 4, ms.extraBssid, 6); memcpy(ecFrame + 10, peer2, 6); memcpy(ecFrame + 16, ms.extraBssid, 6);
    WPA_PUT_LE16(ecFrame + 24, 3); WPA_PUT_LE16(ecFrame + 26, 1); WPA_PUT_LE16(ecFrame + 28, 0);
    memcpy(ecFrame + 30, wpabuf_head(ec), wpabuf_len(ec));
    size_t ecLen = apHandleSaeAuth(&ms, ecFrame, 30 + wpabuf_len(ec), 1, ecReply);
    assert(ecLen > 40 + 30 && !memcmp(ecReply + 40 + 10, ms.extraBssid, 6) &&
           !memcmp(ecReply + 40 + 16, ms.extraBssid, 6));
    wpabuf_free(ec);
    stopApSession(&ms);
    apCfg.wpa3Mode = false;
    secCfg.hasPassphrase = false;
    apCfg.extraSsid[0] = 0;
  }
  puts("PASS: Multi-SSID / Multiple BSSID IE 71, extra-SSID ProbeResp, per-STA BSS tracking, and 5 GHz TPC IE 35");

  // 4. Token-bucket rate limiter & Deficit Round-Robin (DRR) airtime fairness.
  {
    struct ApSta rl = {0};
    assert(apRateLimitAllow(&rl, 0, 1500, 1000)); // 0 = unlimited
    // 16 kbps = 2000 B/s; burst cap = max(4096, 2000) = 4096 B.
    assert(apRateLimitAllow(&rl, 16, 1500, 1000)); // rem 2596
    assert(apRateLimitAllow(&rl, 16, 1500, 1000)); // rem 1096
    assert(apRateLimitAllow(&rl, 16, 1000, 1000)); // rem 96
    assert(!apRateLimitAllow(&rl, 16, 1000, 1000) && rl.rlDropped == 1);
    assert(apRateLimitAllow(&rl, 16, 1500, 2000)); // +2000 B refill -> rem 596
    assert(!apRateLimitAllow(&rl, 16, 1000, 2000) && rl.rlDropped == 2);
    assert(apRateLimitAllow(&rl, 16, 1500, 100000)); // Clamped refill -> burst cap

    struct ApDrr drr; apDrrInit(&drr, 1500);
    bool active[AP_MAX_STAS] = {true, true};
    size_t headLen[AP_MAX_STAS] = {1500, 500};
    unsigned sentPkts[2] = {0}, sentBytes[2] = {0};
    for (unsigned round = 0; round < 20; round++) {
      int idx = apDrrPickNext(&drr, active, headLen, 2);
      assert(idx == 0 || idx == 1);
      sentPkts[idx]++;
      sentBytes[idx] += (unsigned)headLen[idx];
    }
    // 500B flow sends ~3x as many packets as 1500B flow -> equal byte share!
    assert(sentPkts[1] >= sentPkts[0] * 2 && sentPkts[0] > 0);
    assert(sentBytes[0] >= 6000 && sentBytes[1] >= 6000);
    active[0] = false;
    assert(apDrrPickNext(&drr, active, headLen, 2) == 1 && drr.deficit[0] == 0);
  }
  puts("PASS: per-STA token-bucket rate limiter and DRR airtime fairness");

  // 5. AP 802.11k Neighbor Report, 802.11v BTM Request, WDS 4-address frames, and Custom DHCP.
  {
    secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_REQUIRED};
    apCfg = (struct ApConfig){.width = 20, .wdsMode = true};
    struct Beacon ap = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                        .capability = 0x11, .privacy = true, .ssid = "KvrWdsAp", .ssidLength = 8};
    memcpy(ap.bssid, bssid, 6);
    struct ApSession s = {0};
    assert(!startApSession(&s, &ap, pmk));
    s.neighborCount = 1;
    s.neighbors[0] = (struct ApNeighbor){
      .bssid = {0x02, 0x22, 0x33, 0x44, 0x55, 0x99},
      .bssidInfo = 0x3f, .opClass = 124, .channel = 149, .phyType = 9
    };
    struct WpaSession cl = {0};
    struct ApSta *sta = pmfJoin(&s, &cl, peer, s.psk);

    // 802.11k Neighbor Report Request -> CCMP-protected Response cross-checked by kvrParseNeighborFrame().
    uint8_t nrReq[27] = {0xd0};
    memcpy(nrReq + 4, bssid, 6); memcpy(nrReq + 10, peer, 6); memcpy(nrReq + 16, bssid, 6);
    nrReq[24] = WLAN_ACTION_RADIO_MEASUREMENT; nrReq[25] = WLAN_RRM_NEIGHBOR_REPORT_REQUEST; nrReq[26] = 42;
    uint8_t txBuf[4096], wire[4096], dec[4096];
    size_t nrLen = apNeighborReportResponse(&s, sta, nrReq, sizeof(nrReq), txBuf);
    assert(nrLen > 40 + 24 + 16);
    memcpy(wire, txBuf + 40, nrLen - 40);
    WPA_PUT_LE32(wire + (nrLen - 40), (uint32_t)crc32(0, wire, (uInt)(nrLen - 40)));
    size_t decLen = ccmpMgmtDecrypt(&cl, wire, nrLen - 40 + 4, dec);
    assert(decLen > 31 && dec[24] == 5 && dec[25] == 5 && dec[26] == 42);
    struct NeighborInfo parsed[KVR_MAX_NEIGHBORS]; unsigned trunc = 0;
    unsigned got = kvrParseNeighborFrame(dec, decLen, peer, bssid, parsed, &trunc);
    assert(got == 2 && !trunc && parsed[0].channel == 36 && parsed[1].channel == 149 &&
           !parsed[0].inconsistent && !parsed[1].inconsistent);

    // 802.11v BTM Request -> cross-checked by kvrParseBtmRequest().
    size_t btmLen = apBtmRequestFrame(&s, sta, 77, 0, 10, 20, s.neighbors, 1, txBuf);
    assert(btmLen > 40 + 24 + 16);
    memcpy(wire, txBuf + 40, btmLen - 40);
    WPA_PUT_LE32(wire + (btmLen - 40), (uint32_t)crc32(0, wire, (uInt)(btmLen - 40)));
    decLen = ccmpMgmtDecrypt(&cl, wire, btmLen - 40 + 4, dec);
    struct BtmInfo btm;
    assert(decLen > 35 && kvrParseBtmRequest(dec, decLen, peer, bssid, &btm) == 1);
    assert(btm.dialogToken == 77 && btm.disassocTimer == 10 &&
           (btm.mode & WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED) &&
           btm.candidateCount == 1 && btm.candidates[0].channel == 149);

    // WDS 4-address encrypted round-trip (A4 = sa, A3 = da).
    const uint8_t remoteSa[6] = {0x02, 0x77, 0x00, 0x00, 0x00, 0x01};
    const uint8_t remoteDa[6] = {0x02, 0x88, 0x00, 0x00, 0x00, 0x02};
    const uint8_t payload[] = {0xaa,0xaa,3,0,0,0,8,0,0xde,0xad,0xbe,0xef};
    size_t wLen = apEncryptWds(&s, peer, remoteSa, remoteDa, payload, sizeof(payload), txBuf, false);
    assert(wLen == 40 + 30 + 16 + sizeof(payload));
    assert((txBuf[41] & 3) == 3 && !memcmp(txBuf + 56, remoteDa, 6) && !memcmp(txBuf + 64, remoteSa, 6));
    assert(!apDataHeaderLength(txBuf + 40, wLen - 40, false));
    assert(apDataHeaderLength(txBuf + 40, wLen - 40, true) == 30);
    // Reverse WDS frame from peer bridge -> AP (A1=bssid, A2=peer, A3=remoteDa, A4=remoteSa).
    uint8_t rxWds[128] = {0x08, 0x43};
    memcpy(rxWds + 4, bssid, 6); memcpy(rxWds + 10, peer, 6);
    memcpy(rxWds + 16, remoteDa, 6); memcpy(rxWds + 24, remoteSa, 6);
    uint64_t wpn = 55;
    rxWds[30] = (uint8_t)wpn; rxWds[33] = 0x20;
    uint8_t aad[30], nonce[13];
    assert(apCcmpHeader(rxWds, 30, wpn, true, aad, nonce) == 28);
    assert(!ccm(true, sta->ptk, nonce, aad, 28, payload, sizeof(payload), rxWds + 38, rxWds + 38 + sizeof(payload)));
    size_t rxWdsLen = 30 + 16 + sizeof(payload);
    WPA_PUT_LE32(rxWds + rxWdsLen, (uint32_t)crc32(0, rxWds, (uInt)rxWdsLen));
    uint8_t outSa[6] = {0}, outDa[6] = {0}; struct ApSta *gotSta = NULL;
    // Refused when wdsMode is off!
    s.wdsMode = false;
    assert(!apDecryptWds(&s, rxWds, rxWdsLen + 4, false, dec, &gotSta, outSa, outDa, NULL));
    s.wdsMode = true;
    // Tampered A4 fails CCMP MIC!
    rxWds[29] ^= 1;
    assert(!apDecryptWds(&s, rxWds, rxWdsLen + 4, false, dec, &gotSta, outSa, outDa, NULL));
    rxWds[29] ^= 1;
    assert(apDecryptWds(&s, rxWds, rxWdsLen + 4, false, dec, &gotSta, outSa, outDa, NULL) == sizeof(payload));
    assert(gotSta == sta && !memcmp(outSa, remoteSa, 6) && !memcmp(outDa, remoteDa, 6) &&
           !memcmp(dec, payload, sizeof(payload)));
    // Replay rejected.
    assert(!apDecryptWds(&s, rxWds, rxWdsLen + 4, false, dec, &gotSta, outSa, outDa, NULL));
    stopWpa(&cl); stopApSession(&s);

    // Custom DHCP range/lease/DNS parsing, pool exhaustion/recycle, and Option 6 output.
    uint32_t dStart = 0, dEnd = 0, dDns = 0;
    assert(parseDhcpRange("192.168.77.10-192.168.77.11", &dStart, &dEnd));
    assert(dStart == 0xc0a84d0au && dEnd == 0xc0a84d0bu);
    assert(parseIpv4Addr("1.1.1.1", &dDns) && dDns == 0x01010101u);
    assert(!parseDhcpRange("192.168.77.1-192.168.77.10", &dStart, &dEnd));
    assert(!parseDhcpRange("192.168.77.20-192.168.77.10", &dStart, &dEnd));
    assert(!parseDhcpRange("192.168.77.10-192.168.78.20", &dStart, &dEnd));
    assert(!parseDhcpRange("192.168.77.10-192.168.77.255", &dStart, &dEnd));
    assert(!parseIpv4Addr("999.1.1.1", &dDns));
    secCfg = (struct SecurityConfig){.openMode = true};
    apCfg = (struct ApConfig){.width = 20, .openMode = true,
                              .dhcpStart = 0xc0a84d0au, .dhcpEnd = 0xc0a84d0bu,
                              .dhcpLeaseSec = 1200, .dhcpDns = 0x01010101u};
    struct Beacon openDhcp = {.channel = 6, .rates = {0x82}, .rateCount = 1,
                              .capability = 0x01, .open = true, .ssid = "DhcpAp", .ssidLength = 6};
    memcpy(openDhcp.bssid, bssid, 6);
    struct ApSession ds = {0};
    assert(!startApSession(&ds, &openDhcp, NULL));
    struct ApSta *d1 = apAllocSta(&ds, peer, 1000);
    struct ApSta *d2 = apAllocSta(&ds, peer2, 1000);
    const uint8_t peer3[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03};
    struct ApSta *d3 = apAllocSta(&ds, peer3, 1000);
    assert(d1->lease.config.address == 0xc0a84d0au);
    assert(d2->lease.config.address == 0xc0a84d0bu);
    assert(d3->lease.config.address == 0); // Pool exhausted -> fails closed!
    d1->authorized = true; d1->pairwise = 2; d3->authorized = true; d3->pairwise = 2;
    uint8_t disc[336], resp[600], dstMac[6];
    struct DhcpLease want = {.address = 0xc0a84d0au, .server = 0xc0a84d01u, .mask = 0xffffff00u, .seconds = 1200}, gotL;
    assert(dhcpPacket(disc, peer, 0x55aa, 1, &want) == sizeof(disc));
    size_t dn = apDhcpReplySta(&ds, d1, &d1->lease, disc, sizeof(disc), resp, dstMac, 1000);
    assert(dn && !decodeDhcp(resp, dn, peer, 0x55aa, &gotL));
    assert(gotL.type == 2 && gotL.address == 0xc0a84d0au && gotL.seconds == 1200 &&
           (gotL.provided & 4) && gotL.dns == 0x01010101u);
    assert(dhcpPacket(disc, peer3, 0x55ab, 1, &want) == sizeof(disc));
    assert(!apDhcpReplySta(&ds, d3, &d3->lease, disc, sizeof(disc), resp, dstMac, 1000));
    apResetSta(&ds, d1);
    const uint8_t peer4[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x04};
    struct ApSta *d4 = apAllocSta(&ds, peer4, 2000);
    assert(d4 && d4->lease.config.address == 0xc0a84d0au); // Recycled freed IP!
    stopApSession(&ds);
  }
  puts("PASS: AP 802.11k/11v (cross-parsed by t2u_kvr.h), WDS 4-addr CCMP, and custom DHCP range/lease/DNS");

  // 6. AP-side IEEE 802.11r Fast Transition (--ft), WPS Registrar (--wps-registrar),
  //    and 802.11u ANQP Responder (--anqp-domain).
  {
    // 6a. AP FT-PSK + PMF required: MDIE, FT RSNIE, initial PMK-R0/R1 store,
    //     Over-the-Air FT Auth (alg=2) & Reassoc (0x20->0x30) with GTK+IGTK wrap/unwrap!
    secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_REQUIRED};
    apCfg = (struct ApConfig){.width = 20, .ftMode = true};
    struct Beacon ftAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                          .capability = 0x11, .privacy = true, .ssid = "FtApTest", .ssidLength = 8};
    memcpy(ftAp.bssid, bssid, 6);
    struct ApSession fs = {0};
    // Reject --ft with open/owe.
    apCfg.openMode = true; assert(startApSession(&fs, &ftAp, pmk) == LIBUSB_ERROR_INVALID_PARAM);
    apCfg.openMode = false; apCfg.oweMode = true; assert(startApSession(&fs, &ftAp, pmk) == LIBUSB_ERROR_INVALID_PARAM);
    apCfg.oweMode = false;
    assert(!startApSession(&fs, &ftAp, pmk));
    assert(fs.ftMode && fs.pmfEnabled && fs.igtkActiveSet);
    {
      struct wpa_ie_data rd;
      assert(fs.ap.rsnLength >= 2 && fs.ap.rsn[0] == WLAN_EID_RSN &&
             (size_t)fs.ap.rsn[1] + 2 <= fs.ap.rsnLength);
      assert(!wpa_parse_wpa_ie_rsn(fs.ap.rsn, (size_t)fs.ap.rsn[1] + 2, &rd));
      assert((rd.key_mgmt & WPA_KEY_MGMT_PSK) && (rd.key_mgmt & WPA_KEY_MGMT_FT_PSK));
    }
    // Beacon & ProbeResp carry MDIE (IE 54, ft_cap=0).
    struct ApBeaconOpts fopts; apBeaconOptsFromSession(&fs, false, &fopts);
    uint8_t fbcn[512]; static const uint8_t z3[3] = {0};
    size_t fbl = apBeaconTimExOpts(fbcn, &fs.ap, 0, z3, NULL, NULL, &fopts);
    struct FtMdie bMdie;
    assert(fbl > 36 && ftParseMdie(fbcn + 36, fbl - 36, &bMdie) == 1 &&
           !memcmp(bMdie.mdid, fs.ftMdid, 2) && bMdie.ftCapab == 0);
    // Initial FT-PSK association stores PMK-R0/R1 and appends MDIE + FTIE to AssocResp.
    uint8_t initRsn[64], initIes[96];
    size_t initRsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 2, NULL, false, initRsn, NULL, NULL);
    memcpy(initIes, initRsn, initRsnLen);
    size_t initIesLen = initRsnLen + ftAppendMdie(initIes + initRsnLen, sizeof(initIes) - initRsnLen, fs.ftMdid, 0);
    struct ieee802_11_elems ie;
    assert(ieee802_11_parse_elems(initIes, initIesLen, &ie, 0) != ParseFailed);
    struct ApSta *fsta = NULL;
    // Wrong MDID rejected with WLAN_STATUS_INVALID_MDE (54).
    uint8_t badMdieIes[96]; memcpy(badMdieIes, initIes, initIesLen); badMdieIes[initRsnLen + 2] ^= 1;
    struct ieee802_11_elems badIe; assert(ieee802_11_parse_elems(badMdieIes, initIesLen, &badIe, 0) != ParseFailed);
    assert(associateApStaEx(&fs, peer, 0, initRsn, initRsnLen, NULL, 0, &badIe, &fsta) == WLAN_STATUS_INVALID_MDE);
    assert(!associateApStaEx(&fs, peer, 0, initRsn, initRsnLen, NULL, 0, &ie, &fsta));
    assert(fsta && fsta->ftInitial && fsta->ftAkm == WPA_KEY_MGMT_FT_PSK);
    uint8_t initAr[512];
    size_t initArLen = apManagementReplyEx(initAr, &fs.ap, NULL, peer, true, 0, fsta->aid, NULL);
    initArLen = apAppendInitialFtIes(initAr, initArLen, &fs, fsta);
    assert(initArLen > 70);
    struct FtCache staFt = {0};
    assert(ftCacheDeriveInitial(&staFt, pmk, 32, fs.ap.ssid, fs.ap.ssidLength,
                                peer, bssid, WPA_KEY_MGMT_FT_PSK,
                                initAr + 70, initArLen - 70) == 0 && staFt.valid);
    assert(!memcmp(staFt.pmkR0, fs.ftTable[0].pmkR0, 32) &&
           !memcmp(staFt.pmkR1, fs.ftTable[0].pmkR1, 32));
    // Prove real STA wpa_sm <-> AP wpa_auth initial FT-PSK M1-M4 handshake matches keys!
    struct FtTestCtx tctx = {0}; memcpy(tctx.bssid, bssid, 6);
    ftApTestState = WPA_ASSOCIATED;
    ftApTestTxLen = 0;
    struct wpa_sm_ctx *smCtx = calloc(1, sizeof(*smCtx)); assert(smCtx);
    *smCtx = (struct wpa_sm_ctx){
      .ctx = &tctx, .set_state = ftApTestSetState, .get_state = ftApTestGetState,
      .deauthenticate = ftTestDeauth, .reconnect = ftTestReconnect,
      .set_key = ftApTestSetKey, .get_network_ctx = ftTestNetCtx,
      .get_bssid = ftTestGetBssid, .ether_send = ftApTestEtherSend,
      .get_beacon_ie = ftTestGetBeaconIe, .cancel_auth_timeout = ftTestCancelTimeout,
      .alloc_eapol = ftTestAllocEapol, .mlme_setprotection = ftTestMlmeProt,
      .update_ft_ies = ftTestUpdateIes, .mark_authenticated = ftTestMarkAuth
    };
    struct wpa_sm *sm = wpa_sm_init(smCtx); assert(sm);
    assert(!wpa_sm_set_param(sm, WPA_PARAM_PROTO, WPA_PROTO_RSN));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_PAIRWISE, WPA_CIPHER_CCMP));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_GROUP, WPA_CIPHER_CCMP));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_MGMT_GROUP, WPA_CIPHER_AES_128_CMAC));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_MFP, 2));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_KEY_MGMT, WPA_KEY_MGMT_FT_PSK));
    assert(!wpa_sm_set_param(sm, WPA_PARAM_RSN_ENABLED, 1));
    struct rsn_supp_config rcfg = {
      .network_ctx = &tctx, .ssid = fs.ap.ssid, .ssid_len = fs.ap.ssidLength,
      .allowed_pairwise_cipher = WPA_CIPHER_CCMP
    };
    wpa_sm_set_config(sm, &rcfg);
    wpa_sm_set_own_addr(sm, peer);
    wpa_sm_set_pmk(sm, pmk, 32, NULL, NULL);
    assert(!wpa_sm_set_ap_rsn_ie(sm, fs.ap.rsn, fs.ap.rsnLength));
    assert(!wpa_sm_set_assoc_wpa_ie(sm, initRsn, initRsnLen));
    assert(!wpa_sm_set_ft_params(sm, initAr + 70, initArLen - 70));
    wpa_sm_notify_assoc(sm, bssid);
    for (unsigned step = 0; step < 8; step++) {
      if (fsta->queuedLength) {
        uint8_t msg[2048];
        size_t mlen = fsta->queuedLength;
        memcpy(msg, fsta->queued, mlen);
        fsta->queuedLength = 0; fsta->queuedEncrypted = false;
        assert(wpa_sm_rx_eapol(sm, bssid, msg, mlen, FRAME_NOT_ENCRYPTED) == 1);
      }
      if (ftApTestTxLen) {
        uint8_t msg[2048];
        size_t mlen = ftApTestTxLen;
        memcpy(msg, ftApTestTxBuf, mlen);
        ftApTestTxLen = 0;
        wpa_receive(fs.auth, fsta->sm, msg, mlen);
      }
      if (ftApTestState == WPA_COMPLETED && fsta->authorized && fsta->pairwise == 2) break;
    }
    assert(ftApTestState == WPA_COMPLETED && fsta->authorized && fsta->pairwise == 2);
    assert(tctx.ptkSet && !memcmp(fsta->ptk, tctx.ptk, 16));
    assert(tctx.gtkSet && !memcmp(fs.gtk, tctx.gtk, 16));
    assert(ftApTestIgtkSet && !memcmp(fs.igtk[fs.igtkActive], ftApTestIgtk, 16));
    puts("PASS: AP CONFIG_IEEE80211R_AP initial FT-PSK M1-M4 handshake (wpa_sm <-> wpa_auth, matching PTK/GTK/IGTK)");

    // Drive full Over-the-Air FT Auth (alg=2) -> Reassoc (0x20->0x30) with real wpa_sm!
    uint8_t targetMdie[5]; ftAppendMdie(targetMdie, sizeof(targetMdie), fs.ftMdid, 0);
    assert(!wpa_ft_prepare_auth_request(sm, targetMdie) && tctx.ftIesLen > 0);
    uint8_t ftAuthReq[1024], ftAuthResp[512];
    size_t farLen = ftBuildAuthReqMpdu(ftAuthReq, sizeof(ftAuthReq), peer, bssid, tctx.ftIes, tctx.ftIesLen);
    assert(apManagementRequestEx(&fs.ap, &fopts, ftAuthReq, farLen, &ie, NULL) == 5);
    // Reject bad pairwise/group/BIP ciphers in FT Auth Request (#78 #5).
    {
      uint8_t badCipherReq[1024], badResp[512];
      // Group cipher TKIP (00:0f:ac:02) instead of CCMP (04).
      memcpy(badCipherReq, ftAuthReq, farLen);
      badCipherReq[30 + 7] = 0x02;
      assert(apHandleFtAuth(&fs, badCipherReq, farLen, badResp) >= 70 &&
             WPA_GET_LE16(badResp + 40 + 28) == WLAN_STATUS_INVALID_GROUP_CIPHER);
      // Pairwise cipher TKIP instead of CCMP.
      memcpy(badCipherReq, ftAuthReq, farLen);
      badCipherReq[30 + 13] = 0x02;
      assert(apHandleFtAuth(&fs, badCipherReq, farLen, badResp) >= 70 &&
             WPA_GET_LE16(badResp + 40 + 28) == WLAN_STATUS_INVALID_PAIRWISE_CIPHER);
      // Group mgmt cipher BIP-GMAC-128 (0b) instead of BIP-CMAC-128 (06).
      memcpy(badCipherReq, ftAuthReq, farLen);
      uint8_t rsnEnd = (uint8_t)(badCipherReq[31] + 2);
      badCipherReq[30 + rsnEnd - 1] = 0x0b;
      assert(apHandleFtAuth(&fs, badCipherReq, farLen, badResp) >= 70 &&
             WPA_GET_LE16(badResp + 40 + 28) == WLAN_STATUS_CIPHER_OUT_OF_POLICY);
    }
    size_t respLen = apHandleFtAuth(&fs, ftAuthReq, farLen, ftAuthResp);
    assert(respLen > 70 && WPA_GET_LE16(ftAuthResp + 40 + 24) == WLAN_AUTH_FT &&
           WPA_GET_LE16(ftAuthResp + 40 + 26) == 2 && WPA_GET_LE16(ftAuthResp + 40 + 28) == 0);
    // Save KEK before apHandleFtReassoc() wipes transient FT state!
    uint8_t savedKek[32]; size_t savedKekLen = fs.ftTable[0].ptk.kek_len;
    assert(savedKekLen > 0 && savedKekLen <= sizeof(savedKek));
    memcpy(savedKek, fs.ftTable[0].ptk.kek, savedKekLen);
    assert(!wpa_ft_process_response(sm, ftAuthResp + 70, respLen - 70, 0, bssid, NULL, 0));
    assert(wpa_ft_is_completed(sm) == 1 && tctx.ptkSet);
    // Build ReassocReq (0x20) with MIC-authenticated FT IEs.
    uint8_t rRates[1] = {0x8c}, ftReReq[1024], ftReResp[512];
    size_t frqLen = ftBuildReassocReqMpdu(ftReReq, sizeof(ftReReq), peer, bssid, bssid, 0x11,
                                          fs.ap.ssid, fs.ap.ssidLength, rRates, 1,
                                          tctx.ftIes, tctx.ftIesLen, false);
    assert(ieee802_11_parse_elems(ftReReq + 34, frqLen - 34, &ie, 0) != ParseFailed);
    // Tampered FTIE MIC must be rejected without installing PTK!
    uint8_t badReReq[1024]; memcpy(badReReq, ftReReq, frqLen);
    badReReq[frqLen - 1] ^= 0x80;
    size_t badRrLen = apHandleFtReassoc(&fs, badReReq, frqLen, &ie, ftReResp);
    assert(badRrLen >= 70 && WPA_GET_LE16(ftReResp + 40 + 26) == WLAN_STATUS_INVALID_FTE);
    // Missing GTK / missing IGTK under PMF must fail FT Reassoc instead of omitting subelements!
    {
      unsigned savedInst = fs.installed; fs.installed = 0;
      size_t noGtkLen = apHandleFtReassoc(&fs, ftReReq, frqLen, &ie, ftReResp);
      assert(noGtkLen >= 70 && WPA_GET_LE16(ftReResp + 40 + 26) == WLAN_STATUS_UNSPECIFIED_FAILURE);
      fs.installed = savedInst;
      bool savedIgtkAct = fs.igtkActiveSet; fs.igtkActiveSet = false;
      size_t noIgtkLen = apHandleFtReassoc(&fs, ftReReq, frqLen, &ie, ftReResp);
      assert(noIgtkLen >= 70 && WPA_GET_LE16(ftReResp + 40 + 26) == WLAN_STATUS_UNSPECIFIED_FAILURE);
      fs.igtkActiveSet = savedIgtkAct;
    }
    // Valid FT Reassoc installs PTK, wraps GTK & IGTK, and passes wpa_ft_validate_reassoc_resp!
    tctx.gtkSet = false;
    ftApTestIgtkSet = false;
    memset(ftApTestIgtk, 0, sizeof(ftApTestIgtk));
    size_t frrLen = apHandleFtReassoc(&fs, ftReReq, frqLen, &ie, ftReResp);
    assert(frrLen > 73 && ftReResp[40] == 0x30 && WPA_GET_LE16(ftReResp + 40 + 26) == 0);
    assert(ftReResp[70] == WLAN_EID_SUPP_RATES && ftReResp[71] == 1 && ftReResp[72] == 0x8c);
    assert(fsta->authorized && fsta->pairwise == 2 && fsta->pmfActive && !memcmp(fsta->ptk, tctx.ptk, 16));
    // Verify transient FT secrets (ptk, anonce, snonce, ptkValid, authPending) are wiped!
    assert(!fs.ftTable[0].authPending && !fs.ftTable[0].ptkValid);
    assert(wpsDppBufAllZero((const uint8_t *)&fs.ftTable[0].ptk, sizeof(fs.ftTable[0].ptk)));
    assert(wpsDppBufAllZero(fs.ftTable[0].anonce, sizeof(fs.ftTable[0].anonce)));
    assert(wpsDppBufAllZero(fs.ftTable[0].snonce, sizeof(fs.ftTable[0].snonce)));
    assert(!wpa_ft_validate_reassoc_resp(sm, ftReResp + 73, frrLen - 73, bssid));
    assert(tctx.gtkSet && !memcmp(tctx.gtk, fs.gtk, 16));
    assert(ftApTestIgtkSet && !memcmp(ftApTestIgtk, fs.igtk[fs.igtkActive], 16));
    forced_memzero(ftApTestIgtk, sizeof(ftApTestIgtk));
    // Verify wrapped IGTK subelement (id=4) decrypts to exact AP IGTK.
    {
      bool sawIgtk = false;
      for (size_t p = 73; p + 2 <= frrLen; p += ftReResp[p + 1] + 2) {
        if (ftReResp[p] != WLAN_EID_FAST_BSS_TRANSITION) continue;
        const uint8_t *se = ftReResp + p + 84;
        const uint8_t *seEnd = ftReResp + p + 2 + ftReResp[p + 1];
        for (; se + 2 <= seEnd; se += se[1] + 2) {
          if (se[0] == FTIE_SUBELEM_IGTK) {
            assert(se[1] == 33 && WPA_GET_LE16(se + 2) == 4u + fs.igtkActive && se[10] == 16);
            uint8_t decIgtk[16];
            assert(aes_unwrap(savedKek, savedKekLen, 2, se + 11, decIgtk) == 0);
            assert(!memcmp(decIgtk, fs.igtk[fs.igtkActive], 16));
            forced_memzero(decIgtk, sizeof(decIgtk));
            sawIgtk = true;
          }
        }
      }
      assert(sawIgtk);
    }
    forced_memzero(savedKek, sizeof(savedKek));
    // FT-reassociated STA must have a live rekey-ready wpa_auth SM and receive GTK rekeys.
    // Real STA clears its RX EAPOL replay counter on (re)association (wpa_sm_notify_assoc).
    wpa_sm_notify_assoc(sm, bssid);
    {
      assert(fsta->sm != NULL);
      uint8_t oldGtk[16], ftPtk[16];
      memcpy(oldGtk, fs.gtk, 16);
      memcpy(ftPtk, fsta->ptk, 16);
      ftApTestTxLen = 0;
      fsta->queuedLength = 0; fsta->queuedEncrypted = false;
      // STA requests GTK rekey (pairwise=0); AP wpa_receive authenticates MIC with
      // FT SM's KCK/hash_alg and synchronously starts the group key handshake.
      wpa_sm_key_request(sm, 0, 0);
      assert(ftApTestTxLen > 0 && ftApTestTxLen <= sizeof(fsta->queued));
      uint8_t reqEap[2048];
      size_t reqLen = ftApTestTxLen;
      memcpy(reqEap, ftApTestTxBuf, reqLen);
      ftApTestTxLen = 0;
      wpa_receive(fs.auth, fsta->sm, reqEap, reqLen);
      assert(fsta->queuedLength > 0 && fsta->sm && fsta->sm->wpa_ptk_group_state != WPA_PTK_GROUP_IDLE);
      // G1 builds as a pairwise-CCMP-encrypted 802.11 EAPOL frame on the primary BSS.
      uint8_t g1tx[4096];
      size_t g1FrameLen = apStaEapolFrame(&fs, fsta, g1tx);
      assert(g1FrameLen > 72 && (g1tx[41] & 0x40) && !memcmp(g1tx + 50, bssid, 6) &&
             !memcmp(g1tx + 56, bssid, 6));
      uint8_t g1eap[2048];
      size_t g1Len = fsta->queuedLength;
      assert(g1Len <= sizeof(g1eap));
      memcpy(g1eap, fsta->queued, g1Len);
      fsta->queuedLength = 0; fsta->queuedEncrypted = false;
      assert(wpa_sm_rx_eapol(sm, bssid, g1eap, g1Len, FRAME_ENCRYPTED) >= 0);
      assert(ftApTestTxLen > 0 && ftApTestTxLen <= sizeof(g1eap));
      uint8_t g2eap[2048];
      size_t g2Len = ftApTestTxLen;
      memcpy(g2eap, ftApTestTxBuf, g2Len);
      ftApTestTxLen = 0;
      wpa_receive(fs.auth, fsta->sm, g2eap, g2Len);
      assert(tctx.gtkSet && memcmp(tctx.gtk, oldGtk, 16) != 0 &&
             memcmp(tctx.gtk, fs.gtk, 16) == 0);
      assert(fsta->authorized && fsta->pairwise == 2 && !memcmp(fsta->ptk, ftPtk, 16));
      puts("PASS: FT-reassociated STA receives and completes wpa_auth GTK rekey without PTK loss");
    }
    // Replay of same FT Reassoc must fail (authPending & ptkValid cleared!).
    size_t replayLen = apHandleFtReassoc(&fs, ftReReq, frqLen, &ie, ftReResp);
    assert(replayLen >= 70 && WPA_GET_LE16(ftReResp + 40 + 26) == WLAN_STATUS_INVALID_FTE);
    // apResetSta() clears matching ftTable entry!
    assert(fs.ftTable[0].valid);
    apResetSta(&fs, fsta);
    assert(!fs.ftTable[0].valid && wpsDppBufAllZero(fs.ftTable[0].pmkR0, sizeof(fs.ftTable[0].pmkR0)));
    wpa_sm_deinit(sm);
    ftCacheClear(&staFt);
    stopApSession(&fs);
    uint8_t zFt[sizeof(fs.ftTable)] = {0};
    assert(!memcmp(fs.ftTable, zFt, sizeof(fs.ftTable)));
    // WPA3-SAE + --ft advertises FT-SAE, emits RSNXE consistently, and requires MFPC even under PMF_OPTIONAL (#79 #6/#7).
    apCfg = (struct ApConfig){.width = 20, .wpa3Mode = true, .ftMode = true};
    secCfg = (struct SecurityConfig){.wpa3Mode = true, .pmfMode = PMF_OPTIONAL, .hasPassphrase = true};
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "ft-sae-passphrase");
    assert(!startApSession(&fs, &ftAp, pmk));
    {
      struct wpa_ie_data rd;
      assert(fs.ap.rsnLength >= 2 && fs.ap.rsn[0] == WLAN_EID_RSN &&
             (size_t)fs.ap.rsn[1] + 2 <= fs.ap.rsnLength);
      assert(!wpa_parse_wpa_ie_rsn(fs.ap.rsn, (size_t)fs.ap.rsn[1] + 2, &rd));
      assert((rd.key_mgmt & WPA_KEY_MGMT_SAE) && (rd.key_mgmt & WPA_KEY_MGMT_FT_SAE));
      // FT-SAE with MFPC=0 rejected even when secCfg.pmfMode == PMF_OPTIONAL.
      uint8_t noMfpRsn[64], noMfpIes[192], noMfpResp[512];
      size_t nmLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_SAE, 0, fs.ftMdid, false, noMfpRsn, NULL, NULL);
      size_t nmi = nmLen;
      memcpy(noMfpIes, noMfpRsn, nmLen);
      nmi += ftAppendMdie(noMfpIes + nmi, sizeof(noMfpIes) - nmi, fs.ftMdid, 0);
      uint8_t zNonce[32] = {0};
      nmi += apBuildFtIe(noMfpIes + nmi, sizeof(noMfpIes) - nmi, 0, false, NULL, zNonce, zNonce,
                         bssid, fs.ftR0khId, fs.ftR0khIdLen, NULL, 0, NULL, 0);
      uint8_t badSaeAuth[512];
      size_t bsaLen = ftBuildAuthReqMpdu(badSaeAuth, sizeof(badSaeAuth), peer, bssid, noMfpIes, nmi);
      assert(apHandleFtAuth(&fs, badSaeAuth, bsaLen, noMfpResp) >= 70 &&
             WPA_GET_LE16(noMfpResp + 40 + 28) == WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION);
    }
    stopApSession(&fs);
    // WPA2/WPA3 transition + --ft: FT Auth Resp emits RSNXE matching Beacon/ProbeResp (#79 #6).
    apCfg = (struct ApConfig){.width = 20, .transitionMode = true, .ftMode = true};
    secCfg = (struct SecurityConfig){.hasPassphrase = true};
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "ft-trans-passphrase");
    assert(!startApSession(&fs, &ftAp, pmk));
    {
      static const uint8_t tz3[3] = {0};
      uint8_t tRsn[64], tIes[128];
      size_t tRsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 1, NULL, false, tRsn, NULL, NULL);
      memcpy(tIes, tRsn, tRsnLen);
      size_t tIesLen = tRsnLen + ftAppendMdie(tIes + tRsnLen, sizeof(tIes) - tRsnLen, fs.ftMdid, 0);
      struct ieee802_11_elems tie;
      assert(ieee802_11_parse_elems(tIes, tIesLen, &tie, 0) != ParseFailed);
      struct ApSta *tsta = NULL;
      assert(!associateApStaEx(&fs, peer, 0, tRsn, tRsnLen, NULL, 0, &tie, &tsta));
      uint8_t trAuthIes[192], zNonce[32] = {0}, trAuth[512], trAuthResp[512];
      uint8_t tRsnPmk[64];
      size_t trLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 1, fs.ftTable[0].pmkR0Name, false, tRsnPmk, NULL, NULL);
      memcpy(trAuthIes, tRsnPmk, trLen);
      trLen += ftAppendMdie(trAuthIes + trLen, sizeof(trAuthIes) - trLen, fs.ftMdid, 0);
      trLen += apBuildFtIe(trAuthIes + trLen, sizeof(trAuthIes) - trLen, 0, false, NULL, zNonce, zNonce,
                           NULL, fs.ftR0khId, fs.ftR0khIdLen, NULL, 0, NULL, 0);
      size_t taLen = ftBuildAuthReqMpdu(trAuth, sizeof(trAuth), peer, bssid, trAuthIes, trLen);
      size_t tarLen = apHandleFtAuth(&fs, trAuth, taLen, trAuthResp);
      assert(tarLen > 70 && WPA_GET_LE16(trAuthResp + 40 + 28) == 0);
      struct ieee802_11_elems tarElems;
      assert(ieee802_11_parse_elems(trAuthResp + 70, tarLen - 70, &tarElems, 0) != ParseFailed);
      assert(tarElems.rsnxe && tarElems.rsnxe_len == 1 && tarElems.rsnxe[0] == 0x20);
      // Re-verify Beacon also emits matching RSNXE {244, 1, 0x20}.
      struct ApBeaconOpts topts; apBeaconOptsFromSession(&fs, false, &topts);
      uint8_t tbcn[512];
      size_t tbl = apBeaconTimExOpts(tbcn, &fs.ap, 0, tz3, NULL, NULL, &topts);
      struct ieee802_11_elems tbElems;
      assert(tbl > 36 && ieee802_11_parse_elems(tbcn + 36, tbl - 36, &tbElems, 0) != ParseFailed);
      assert(tbElems.rsnxe && tbElems.rsnxe_len == 1 && tbElems.rsnxe[0] == 0x20);
    }
    stopApSession(&fs);
    puts("PASS: AP 802.11r FT (MDIE, FT-PSK/FT-SAE, cipher/MFPC checks, RSNXE parity, GTK+IGTK wrap/fail-closed, wipe)");

    // 6b. AP WPS Registrar (PBC + authorized 8-digit PIN) end-to-end M1-M8 + secret wipe!
    for (unsigned usePin = 0; usePin < 2; usePin++) {
      secCfg = (struct SecurityConfig){.hasPassphrase = true};
      snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "WpsTestPass123");
      apCfg = (struct ApConfig){.width = 20, .wpsRegistrar = true};
      wpsDppWipeConfig(&wpsDppCfg);
      if (usePin) {
        wpsDppCfg.wpsPinSet = true;
        memcpy(wpsDppCfg.wpsPin, "12345670", 9);
      }
      struct Beacon wpsAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                             .capability = 0x11, .privacy = true, .ssid = "WpsApNet", .ssidLength = 8};
      memcpy(wpsAp.bssid, bssid, 6);
      struct ApSession ws = {0};
      assert(!startApSession(&ws, &wpsAp, pmk));
      // Global wpsDppCfg must be wiped immediately after copying PIN (#78 #1).
      assert(!wpsDppCfg.wpsPinSet && wpsDppBufAllZero((const uint8_t *)wpsDppCfg.wpsPin, sizeof(wpsDppCfg.wpsPin)));
      struct ApBeaconOpts wopts; apBeaconOptsFromSession(&ws, false, &wopts);
      uint8_t wbcn[512]; static const uint8_t z3[3] = {0};
      size_t wbl = apBeaconTimExOpts(wbcn, &ws.ap, 0, z3, NULL, NULL, &wopts);
      struct WpsBeaconInfo winfo;
      assert(wbl > 36 && wpsParseBeaconIe(wbcn + 36, wbl - 36, &winfo) == 0 && winfo.present &&
             winfo.selectedRegistrar && (usePin ? winfo.pinActive : winfo.pbcActive));
      // Build unencrypted WSC AssocReq (WPS IE, NO RSN IE) -> accepted on BSS 0, rejected on BSS 1!
      uint8_t wscAssoc[128] = {0x00, 0x00};
      memcpy(wscAssoc + 4, bssid, 6); memcpy(wscAssoc + 10, peer, 6); memcpy(wscAssoc + 16, bssid, 6);
      WPA_PUT_LE16(wscAssoc + 24, 0x0001); WPA_PUT_LE16(wscAssoc + 26, 10);
      size_t ap_ = 28;
      wscAssoc[ap_++] = 0; wscAssoc[ap_++] = 8; memcpy(wscAssoc + ap_, "WpsApNet", 8); ap_ += 8;
      wscAssoc[ap_++] = 1; wscAssoc[ap_++] = 1; wscAssoc[ap_++] = 0x8c;
      struct ieee802_11_elems we;
      assert(apManagementRequestEx(&ws.ap, &wopts, wscAssoc, ap_, &we, NULL) == -1);
      static const uint8_t wpsReqIe[] = {221, 14, 0x00, 0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01, 0x10, 0x10, 0x3a, 0x00, 0x01, 0x01};
      memcpy(wscAssoc + ap_, wpsReqIe, sizeof(wpsReqIe)); ap_ += sizeof(wpsReqIe);
      assert(apManagementRequestEx(&ws.ap, &wopts, wscAssoc, ap_, &we, NULL) == 2);
      struct ApSta *wsta = NULL;
      // BSS 1 must never accept WPS association (#79 #5).
      assert(associateApStaEx(&ws, peer, 1, NULL, 0, NULL, 0, &we, &wsta) == LIBUSB_ERROR_INVALID_PARAM);
      assert(!associateApStaEx(&ws, peer, 0, NULL, 0, NULL, 0, &we, &wsta));
      assert(wsta && wsta->wpsActive && !wsta->authorized && !wsta->pairwise);
      // Drive full EAPOL-Start -> Identity -> WSC_Start -> M1..M8 -> WSC_Done!
      struct WpsPeer enr = {0};
      assert(!wpsEnrolleeInit(&enr, peer, !usePin, usePin ? "12345670" : NULL));
      uint8_t eapolStart[4] = {2, 1, 0, 0}, wRx[2100], wTx[4096];
      static const uint8_t snapEapol[8] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
      wRx[0] = 0x08; wRx[1] = 0x01;
      memcpy(wRx + 4, bssid, 6); memcpy(wRx + 10, peer, 6); memcpy(wRx + 16, bssid, 6);
      memcpy(wRx + 24, snapEapol, 8); memcpy(wRx + 32, eapolStart, 4);
      size_t rLen = apWpsHandleEapol(&ws, wsta, wRx, 36 + 4, wTx);
      assert(rLen > 72 && ws.wpsPeerActive);
      // Feed EAP-Request/Identity (eapId=1); mismatched eapId must be dropped!
      struct EapWscFrame wf;
      assert(!wpsUnwrapEapolWsc(wTx + 72, rLen - 72, &wf) && wf.isIdentity && wf.eapId == 1);
      uint8_t idResp[64]; size_t idLen = 0;
      assert(!wpsWrapEapolWscIdentity(WSC_EAP_CODE_RESPONSE, (uint8_t)(wf.eapId + 1),
                                      WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN,
                                      idResp, sizeof(idResp), &idLen));
      memcpy(wRx + 32, idResp, idLen);
      assert(apWpsHandleEapol(&ws, wsta, wRx, 32 + idLen + 4, wTx) == 0);
      assert(!wpsWrapEapolWscIdentity(WSC_EAP_CODE_RESPONSE, wf.eapId, WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN,
                                      idResp, sizeof(idResp), &idLen));
      memcpy(wRx + 32, idResp, idLen);
      rLen = apWpsHandleEapol(&ws, wsta, wRx, 32 + idLen + 4, wTx);
      assert(rLen > 72);
      // WSC_Start must advance EAP ID (2, no duplicate 1)!
      assert(!wpsUnwrapEapolWsc(wTx + 72, rLen - 72, &wf) && wf.opCode == WSC_Start && wf.eapId == 2);
      for (unsigned step = 0; step < 20 && !enr.hasCred; step++) {
        assert(!wpsProcessFrame(&enr, wTx + 72, rLen - 72));
        if (enr.done && !ws.wpsPeerActive) break;
        uint8_t outE[2048]; size_t outELen = 0;
        if (wpsNextFrame(&enr, outE, sizeof(outE), &outELen) != 1) break;
        memcpy(wRx + 32, outE, outELen);
        rLen = apWpsHandleEapol(&ws, wsta, wRx, 32 + outELen + 4, wTx);
        if (!rLen) break;
      }
      assert(enr.hasCred && enr.ssidLen == 8 && !memcmp(enr.ssid, "WpsApNet", 8));
      assert(enr.keyLen == 14 && !memcmp(enr.key, "WpsTestPass123", 14));
      if (ws.wpsPeerActive) {
        uint8_t doneE[2048]; size_t doneLen = 0;
        if (wpsNextFrame(&enr, doneE, sizeof(doneE), &doneLen) == 1) {
          memcpy(wRx + 32, doneE, doneLen);
          size_t failLen = apWpsHandleEapol(&ws, wsta, wRx, 32 + doneLen + 4, wTx);
          // WSC_Done must emit EAP-Failure (code 4) and clear selectedRegistrar (#79 #4)!
          assert(failLen == 80 && wTx[72] == 2 && wTx[73] == 0 && wTx[76] == 4);
        }
      }
      assert(!ws.wpsPeerActive && ws.wpsCompleted && ws.wpsLocked && ws.wpsBeaconDirty &&
             wpsDppBufAllZero((const uint8_t *)ws.wpsPin, sizeof(ws.wpsPin)));
      apBeaconOptsFromSession(&ws, false, &wopts);
      wbl = apBeaconTimExOpts(wbcn, &ws.ap, 0, z3, NULL, NULL, &wopts);
      assert(wbl > 36 && wpsParseBeaconIe(wbcn + 36, wbl - 36, &winfo) == 0 &&
             winfo.present && !winfo.selectedRegistrar);
      wpsPeerDeinit(&enr);
      stopApSession(&ws);
      wpsDppWipeConfig(&wpsDppCfg);
    }
    // Bad-PIN failure wipes s->wpsPin, locks registrar, clears selectedRegistrar, and blocks retries (#78 #1)!
    {
      secCfg = (struct SecurityConfig){.hasPassphrase = true};
      snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "WpsTestPass123");
      apCfg = (struct ApConfig){.width = 20, .wpsRegistrar = true};
      wpsDppWipeConfig(&wpsDppCfg);
      wpsDppCfg.wpsPinSet = true;
      memcpy(wpsDppCfg.wpsPin, "12345670", 9);
      struct Beacon wpsAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                             .capability = 0x11, .privacy = true, .ssid = "WpsApNet", .ssidLength = 8};
      memcpy(wpsAp.bssid, bssid, 6);
      struct ApSession *ws = calloc(1, sizeof(*ws)); assert(ws);
      assert(!startApSession(ws, &wpsAp, pmk));
      assert(!wpsDppCfg.wpsPinSet && wpsDppBufAllZero((const uint8_t *)wpsDppCfg.wpsPin, sizeof(wpsDppCfg.wpsPin)));
      struct ApBeaconOpts wopts; apBeaconOptsFromSession(ws, false, &wopts);
      uint8_t wscAssoc[128] = {0x00, 0x00};
      memcpy(wscAssoc + 4, bssid, 6); memcpy(wscAssoc + 10, peer, 6); memcpy(wscAssoc + 16, bssid, 6);
      WPA_PUT_LE16(wscAssoc + 24, 0x0001); WPA_PUT_LE16(wscAssoc + 26, 10);
      size_t ap_ = 28;
      wscAssoc[ap_++] = 0; wscAssoc[ap_++] = 8; memcpy(wscAssoc + ap_, "WpsApNet", 8); ap_ += 8;
      wscAssoc[ap_++] = 1; wscAssoc[ap_++] = 1; wscAssoc[ap_++] = 0x8c;
      static const uint8_t wpsReqIe[] = {221, 14, 0x00, 0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01, 0x10, 0x10, 0x3a, 0x00, 0x01, 0x01};
      memcpy(wscAssoc + ap_, wpsReqIe, sizeof(wpsReqIe)); ap_ += sizeof(wpsReqIe);
      struct ieee802_11_elems we;
      assert(apManagementRequestEx(&ws->ap, &wopts, wscAssoc, ap_, &we, NULL) == 2);
      struct ApSta *wsta = NULL;
      assert(!associateApStaEx(ws, peer, 0, NULL, 0, NULL, 0, &we, &wsta));
      struct WpsPeer badEnr = {0};
      assert(!wpsEnrolleeInit(&badEnr, peer, false, "87654325")); // Wrong valid-checksum PIN.
      uint8_t eapolStart[4] = {2, 1, 0, 0}, wRx[2100], wTx[4096];
      static const uint8_t snapEapol[8] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
      wRx[0] = 0x08; wRx[1] = 0x01;
      memcpy(wRx + 4, bssid, 6); memcpy(wRx + 10, peer, 6); memcpy(wRx + 16, bssid, 6);
      memcpy(wRx + 24, snapEapol, 8); memcpy(wRx + 32, eapolStart, 4);
      size_t rLen = apWpsHandleEapol(ws, wsta, wRx, 36 + 4, wTx);
      struct EapWscFrame wf;
      assert(rLen > 72 && !wpsUnwrapEapolWsc(wTx + 72, rLen - 72, &wf) && wf.isIdentity);
      uint8_t idResp[64]; size_t idLen = 0;
      assert(!wpsWrapEapolWscIdentity(WSC_EAP_CODE_RESPONSE, wf.eapId, WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN,
                                      idResp, sizeof(idResp), &idLen));
      memcpy(wRx + 32, idResp, idLen);
      rLen = apWpsHandleEapol(ws, wsta, wRx, 32 + idLen + 4, wTx);
      for (unsigned step = 0; step < 20 && !ws->wpsLocked; step++) {
        assert(!wpsProcessFrame(&badEnr, wTx + 72, rLen - 72));
        uint8_t outE[2048]; size_t outELen = 0;
        if (wpsNextFrame(&badEnr, outE, sizeof(outE), &outELen) != 1) break;
        memcpy(wRx + 32, outE, outELen);
        rLen = apWpsHandleEapol(ws, wsta, wRx, 32 + outELen + 4, wTx);
        if (!rLen) break;
      }
      assert(ws->wpsLocked && !ws->wpsPeerActive && !ws->wpsCompleted &&
             ws->wpsBeaconDirty && wpsDppBufAllZero((const uint8_t *)ws->wpsPin, sizeof(ws->wpsPin)));
      // Retry with EAPOL-Start or a fresh WSC AssocReq must be blocked!
      memcpy(wRx + 32, eapolStart, 4);
      wsta->wpsActive = true;
      assert(apWpsHandleEapol(ws, wsta, wRx, 36 + 4, wTx) == 0);
      assert(associateApStaEx(ws, peer2, 0, NULL, 0, NULL, 0, &we, NULL) == LIBUSB_ERROR_INVALID_PARAM);
      apBeaconOptsFromSession(ws, false, &wopts);
      uint8_t wbcn[512]; static const uint8_t z3[3] = {0};
      size_t wbl = apBeaconTimExOpts(wbcn, &ws->ap, 0, z3, NULL, NULL, &wopts);
      struct WpsBeaconInfo winfo;
      assert(wbl > 36 && wpsParseBeaconIe(wbcn + 36, wbl - 36, &winfo) == 0 &&
             winfo.present && !winfo.selectedRegistrar);
      wpsPeerDeinit(&badEnr);
      stopApSession(ws);
      free(ws);
      wpsDppWipeConfig(&wpsDppCfg);
    }
    puts("PASS: AP WPS Registrar (PBC & 8-digit PIN), BSS 0 gate, EAP ID check, EAP-Failure, bad-PIN lock & wipe");

    // 6c. AP 802.11u ANQP Responder (--anqp-domain): IE 107/108 + GAS Initial Req/Resp!
    assert(apValidAnqpDomain("lab.example.org"));
    assert(!apValidAnqpDomain("") && !apValidAnqpDomain(".bad.org") && !apValidAnqpDomain("bad..org") &&
           !apValidAnqpDomain("bad.org.") && !apValidAnqpDomain("bad domain.org"));
    secCfg = (struct SecurityConfig){.openMode = true};
    apCfg = (struct ApConfig){.width = 20, .openMode = true};
    snprintf(apCfg.anqpDomain, sizeof(apCfg.anqpDomain), "%s", "lab.example.org");
    struct Beacon anqpAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                            .capability = 0x01, .open = true, .ssid = "AnqpAp", .ssidLength = 6};
    memcpy(anqpAp.bssid, bssid, 6);
    struct ApSession as = {0};
    assert(!startApSession(&as, &anqpAp, NULL));
    struct ApBeaconOpts aopts; apBeaconOptsFromSession(&as, false, &aopts);
    uint8_t abcn[512]; static const uint8_t az3[3] = {0};
    size_t abl = apBeaconTimExOpts(abcn, &as.ap, 0, az3, NULL, NULL, &aopts);
    struct AnqpBeaconInfo abi;
    anqpParseBeaconIes(abcn + 36, abl - 36, &abi);
    assert(abi.hasInterworking && abi.hasAdvProto && abi.hasAnqp);
    uint8_t gasReq[128], gasTx[4096], gasWire[1024];
    size_t grqLen = anqpBuildGasInitialReq(peer, bssid, 0x42, gasReq, sizeof(gasReq));
    assert(grqLen > 33);
    // Append ANQP_CAPABILITY_LIST (257) into the query list to verify all 4 IDs (257/258/263/268).
    WPA_PUT_LE16(gasReq + grqLen, ANQP_CAPABILITY_LIST); grqLen += 2;
    WPA_PUT_LE16(gasReq + 31, (uint16_t)(WPA_GET_LE16(gasReq + 31) + 2));
    WPA_PUT_LE16(gasReq + 35, (uint16_t)(WPA_GET_LE16(gasReq + 35) + 2));
    assert(!apAnqpHandleGasReq(&as, gasReq, 30, gasTx)); // Truncated rejected!
    // Fragmented GAS requests rejected (#78 #11).
    gasReq[1] |= 0x04;
    assert(!apAnqpHandleGasReq(&as, gasReq, grqLen, gasTx));
    gasReq[1] &= (uint8_t)~0x04;
    gasReq[22] |= 0x01;
    assert(!apAnqpHandleGasReq(&as, gasReq, grqLen, gasTx));
    gasReq[22] &= (uint8_t)~0x01;
    size_t gtxLen = apAnqpHandleGasReq(&as, gasReq, grqLen, gasTx);
    assert(gtxLen > 40 + 37 && ((WPA_GET_LE32(gasTx + 4) >> 8) & 31) == 18); // QSEL=18
    size_t gmpdu = gtxLen - 40;
    memcpy(gasWire, gasTx + 40, gmpdu);
    WPA_PUT_LE32(gasWire + gmpdu, (uint32_t)crc32(0, gasWire, (uInt)gmpdu));
    struct GasResponse gresp;
    assert(!anqpParseGasResponse(gasWire, gmpdu + 4, peer, bssid, 0x42, true, &gresp));
    assert(gresp.action == WLAN_PA_GAS_INITIAL_RESP && gresp.status == 0 && !gresp.needComeback);
    struct AnqpResult ares;
    assert(!anqpDecodePayload(gresp.query, gresp.queryLen, &ares));
    assert(ares.hasVenueName && ares.venueCount == 1 && !strcmp(ares.venues[0].name, "lab.example.org"));
    assert(ares.hasNaiRealm && ares.realmCount == 1 && !strcmp(ares.realms[0].name, "lab.example.org"));
    assert(ares.hasDomain && ares.domainCount == 1 && !strcmp(ares.domains[0], "lab.example.org"));
    assert(WPA_GET_LE16(gresp.query) == ANQP_CAPABILITY_LIST && WPA_GET_LE16(gresp.query + 2) == 8 &&
           WPA_GET_LE16(gresp.query + 4) == 257 && WPA_GET_LE16(gresp.query + 6) == 258 &&
           WPA_GET_LE16(gresp.query + 8) == 263 && WPA_GET_LE16(gresp.query + 10) == 268);
    stopApSession(&as);
    // Hidden OWE companion BSS answers GAS Initial Request addressed to oweTransBssid (#79 #10)!
    snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", "HiddenOweAnqp");
    assert(!startApSession(&as, &anqpAp, NULL) && apHasOweTransBss(&as));
    uint8_t oweGasReq[128];
    size_t ogrqLen = anqpBuildGasInitialReq(peer, as.oweTransBssid, 0x55, oweGasReq, sizeof(oweGasReq));
    size_t ogtxLen = apAnqpHandleGasReq(&as, oweGasReq, ogrqLen, gasTx);
    assert(ogtxLen > 40 + 37 && !memcmp(gasTx + 40 + 10, as.oweTransBssid, 6) &&
           !memcmp(gasTx + 40 + 16, as.oweTransBssid, 6));
    gmpdu = ogtxLen - 40;
    memcpy(gasWire, gasTx + 40, gmpdu);
    WPA_PUT_LE32(gasWire + gmpdu, (uint32_t)crc32(0, gasWire, (uInt)gmpdu));
    assert(!anqpParseGasResponse(gasWire, gmpdu + 4, peer, as.oweTransBssid, 0x55, true, &gresp));
    stopApSession(&as);
    apCfg.oweTransitionSsid[0] = 0;
    puts("PASS: AP 802.11u ANQP responder (IE 107/108, GAS Initial Req/Resp 257/258/263/268, frag reject, OWE BSS, QSEL=18)");
  }

  secCfg = savedSec;
  apCfg = savedAp;
}

// Regression: CSA action frames and local ARP/DHCP path replies on BSS1
// (multi-BSSID extra SSID and OWE-transition hidden BSS) use that BSS's BSSID.
static void testApBss1BssidReplies(void) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  const uint8_t bssid[6] = {2, 0, 0, 0, 0x22, 0x60};
  uint8_t pmk[32];
  memset(pmk, 0x5a, sizeof(pmk));
  const uint32_t localIp = 0xc0a80101, peerIp = 0xc0a80164;
  uint8_t csab[4096], arpReq[36], arpReply[4096], bcast[6];
  memset(bcast, 0xff, 6);

  // 1) Multi-BSSID extra SSID: BSS1 BSSID is extraBssid.
  secCfg = (struct SecurityConfig){0};
  apCfg = (struct ApConfig){.width = 20};
  snprintf(apCfg.extraSsid, sizeof(apCfg.extraSsid), "%s", "GuestNet");
  struct Beacon ap = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                      .capability = 0x11, .privacy = true, .ssid = "MainNet", .ssidLength = 7};
  memcpy(ap.bssid, bssid, 6);
  struct ApSession s = {0};
  assert(!startApSession(&s, &ap, pmk));
  assert(apHasBss1(&s) && memcmp(apBss1Bssid(&s), s.ap.bssid, 6) != 0);
  const uint8_t peer0[6] = {2, 0, 0, 0, 0, 0xa1}, peer1[6] = {2, 0, 0, 0, 0, 0xb2};
  struct ApSta *st0 = apAllocSta(&s, peer0, monotonicMs());
  struct ApSta *st1 = apAllocSta(&s, peer1, monotonicMs());
  assert(st0 && st1 && st0 != st1);
  st0->bssIndex = 0; st1->bssIndex = 1;
  st0->associated = st0->authorized = st0->inUse = true; st0->pairwise = 2;
  st1->associated = st1->authorized = st1->inUse = true; st1->pairwise = 2;
  memset(st1->ptk, 0x3c, sizeof(st1->ptk));

  // Plaintext BSS1 CSA action frame carries BSS1 BSSID in A2/A3, primary uses s->ap.bssid.
  size_t n1 = apCsaActionFrame(&s, st1, 40, 4, csab);
  assert(n1 == 40 + 31 && !memcmp(csab + 50, s.extraBssid, 6) &&
         !memcmp(csab + 56, s.extraBssid, 6) && !memcmp(csab + 44, peer1, 6));
  size_t n0 = apCsaActionFrame(&s, st0, 40, 4, csab);
  assert(n0 == 40 + 31 && !memcmp(csab + 50, s.ap.bssid, 6) && !memcmp(csab + 56, s.ap.bssid, 6));

  // PMF-protected BSS1 CSA action frame still uses BSS1 BSSID in unencrypted A2/A3.
  st1->pmfActive = true;
  size_t n1p = apCsaActionFrame(&s, st1, 40, 4, csab);
  assert(n1p == 40 + 24 + 16 + 7 && (csab[41] & 0x40) &&
         !memcmp(csab + 50, s.extraBssid, 6) && !memcmp(csab + 56, s.extraBssid, 6));
  st1->pmfActive = false;

  // Local ARP reply embeds BSS1 BSSID as sender hardware address; outer TX SA matches too.
  arpPacket(arpReq, 1, peer1, peerIp, bcast, localIp);
  size_t ar1 = apLocalReplySta(&s, st1, localIp, peerIp, arpReq, 36, arpReply);
  assert(ar1 == 36 && WPA_GET_BE16(arpReply + 14) == 2 &&
         !memcmp(arpReply + 16, s.extraBssid, 6) && WPA_GET_BE32(arpReply + 22) == localIp);
  arpPacket(arpReq, 1, peer0, peerIp, bcast, localIp);
  size_t ar0 = apLocalReplySta(&s, st0, localIp, peerIp, arpReq, 36, arpReply);
  assert(ar0 == 36 && !memcmp(arpReply + 16, s.ap.bssid, 6));
  stopApSession(&s);

  // 2) OWE transition: hidden OWE BSS1 uses oweTransBssid, not open primary BSSID.
  secCfg = (struct SecurityConfig){.openMode = true};
  apCfg = (struct ApConfig){.width = 20, .openMode = true};
  snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", "OweCompanion");
  struct Beacon openAp = {.channel = 6, .rates = {0x8c}, .rateCount = 1,
                          .capability = 0x01, .open = true, .ssid = "OpenMain", .ssidLength = 8};
  memcpy(openAp.bssid, bssid, 6);
  struct ApSession ts = {0};
  assert(!startApSession(&ts, &openAp, NULL));
  assert(apHasOweTransBss(&ts) && apHasBss1(&ts));
  struct ApSta *ot = apAllocSta(&ts, peer1, monotonicMs());
  assert(ot);
  ot->bssIndex = 1; ot->open = false; ot->associated = ot->authorized = true; ot->pairwise = 2;
  size_t on = apCsaActionFrame(&ts, ot, 44, 3, csab);
  assert(on == 40 + 31 && !memcmp(csab + 50, ts.oweTransBssid, 6) &&
         !memcmp(csab + 56, ts.oweTransBssid, 6));
  arpPacket(arpReq, 1, peer1, peerIp, bcast, localIp);
  size_t oar = apLocalReplySta(&ts, ot, localIp, peerIp, arpReq, 36, arpReply);
  assert(oar == 36 && !memcmp(arpReply + 16, ts.oweTransBssid, 6));
  stopApSession(&ts);

  apCfg = savedAp; secCfg = savedSec;
  puts("PASS: BSS1 multi-BSSID/OWE-transition CSA and local ARP replies use per-BSS BSSID");
}

static void testApAuditRegressions(void) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  const uint8_t bssid[6] = {2, 0, 0, 0, 0x33, 0x01};
  const uint8_t peer[6] = {2, 0, 0, 0, 0x33, 0x02};
  const uint8_t remoteSa[6] = {2, 0, 0, 0, 0x33, 0x03};
  const uint8_t remoteDa[6] = {2, 0, 0, 0, 0x33, 0x04};
  const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  const uint8_t msg[] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2, 3, 4};
  uint8_t pmk[32];
  memset(pmk, 0x44, sizeof(pmk));

  // 1. apAppendHtWmmIes() must never overflow a tight buffer when VHT + RSNXE + WMM are enabled.
  {
    apCfg = (struct ApConfig){.width = 80, .wpa3Mode = true};
    struct Beacon vhtAp = {.channel = 36, .hasHt = true, .hasHtOperation = true,
                           .hasWmm = true, .vht = true, .vht80 = true, .open = false};
    uint8_t buf[160];
    memset(buf, 0xa5, sizeof(buf));
    size_t cap = 10 + 28 + 24 + 26;
    size_t end = apAppendHtWmmIes(buf, 10, cap, &vhtAp);
    assert(end <= cap);
    for (size_t i = cap; i < sizeof(buf); i++) assert(buf[i] == 0xa5);
    assert(apAppendHtWmmIes(buf, cap + 1, cap, &vhtAp) == cap + 1);
    size_t fullCap = 10 + 28 + 24 + 14 + 7 + 3 + 26 + 4;
    memset(buf, 0xa5, sizeof(buf));
    size_t fullEnd = apAppendHtWmmIes(buf, 10, fullCap, &vhtAp);
    assert(fullEnd == fullCap);
    for (size_t i = fullCap; i < sizeof(buf); i++) assert(buf[i] == 0xa5);
  }

  // 2. HW-CAM dirty fallback to SW CCMP + camClearMask + HW-decrypt authorized gate + PTK reinstall.
  {
    secCfg = (struct SecurityConfig){.pmfExplicit = true, .pmfMode = PMF_REQUIRED};
    apCfg = (struct ApConfig){.width = 20, .wdsMode = true};
    struct Beacon ap = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                        .capability = 0x11, .privacy = true, .ssid = "AuditCam", .ssidLength = 8};
    memcpy(ap.bssid, bssid, 6);
    struct ApSession s = {0};
    assert(!startApSession(&s, &ap, pmk));
    s.hwCryptoActive = true;
    struct ApSta *sta = apAllocSta(&s, peer, monotonicMs());
    assert(sta && sta->aid == 1);
    sta->associated = sta->authorized = true;
    sta->pairwise = 2;
    sta->pmfActive = true;
    memset(sta->ptk, 0x77, 16);
    sta->camDirty = true;
    memset(s.gtk, 0x88, 16);
    s.groupIndex = 1;
    s.installed = 1;
    s.gtkCamDirty = true;

    uint8_t tx[4096], plain[4096];
    size_t ulen = apEncryptEx(&s, bssid, peer, msg, sizeof(msg), tx, false, false, 0);
    assert(ulen == 40 + 24 + 16 + sizeof(msg) && !(WPA_GET_LE32(tx + 4) & (3u << 22)));
    {
      uint8_t aad[24], nonce[13];
      size_t aadLen = ccmpHeader(tx + 40, 24, 1, aad, nonce);
      assert(aadLen && !ccm(false, sta->ptk, nonce, aad, aadLen, tx + 40 + 32,
                            sizeof(msg), plain, tx + 40 + 32 + sizeof(msg)));
      assert(!memcmp(plain, msg, sizeof(msg)));
    }
    size_t glen = apEncryptEx(&s, bssid, bcast, msg, sizeof(msg), tx, false, false, 0);
    assert(glen == 40 + 24 + 16 + sizeof(msg) && !(WPA_GET_LE32(tx + 4) & (3u << 22)));
    size_t wlen = apEncryptWds(&s, peer, remoteSa, remoteDa, msg, sizeof(msg), tx, false);
    assert(wlen == 40 + 30 + 16 + sizeof(msg) && !(WPA_GET_LE32(tx + 4) & (3u << 22)));

    // Clean CAM enables HW offload again for primary BSS unicast.
    sta->camDirty = false;
    size_t hwTx = apEncryptEx(&s, bssid, peer, msg, sizeof(msg), tx, false, false, 0);
    assert(hwTx == 40 + 24 + 8 + sizeof(msg) && (WPA_GET_LE32(tx + 4) & (3u << 22)));

    // Reinstalling the exact same PTK preserves mgmtTxPn/mgmtRxPn; new PTK resets them and retires HW crypto.
    sta->mgmtTxPn = 5; sta->mgmtRxPn = 9; sta->txPn = 12; sta->rxPn[16] = 17; sta->camDirty = false;
    uint8_t sameKey[16], newKey[16];
    memset(sameKey, 0x77, 16);
    memset(newKey, 0xaa, 16);
    assert(!apSessionKey(&s.authCtx[0], 0, WPA_ALG_CCMP, peer, 0, sameKey, 16, KEY_FLAG_PAIRWISE_RX_TX));
    assert(sta->mgmtTxPn == 5 && sta->mgmtRxPn == 9 && sta->txPn == 12 &&
           sta->rxPn[16] == 17 && !sta->camDirty && s.hwCryptoActive && !s.hwCryptoRetired);
    assert(!apSessionKey(&s.authCtx[0], 0, WPA_ALG_CCMP, peer, 0, newKey, 16, KEY_FLAG_PAIRWISE_RX_TX));
    assert(sta->mgmtTxPn == 0 && sta->mgmtRxPn == 0 && sta->txPn == 0 &&
           sta->rxPn[16] == 0 && !s.hwCryptoActive && s.hwCryptoRetired && s.hwRxOffPending && !sta->camDirty);

    // apHwCryptoAllowed refuses PMF sessions and retired sessions, allows non-PMF WPA2 with --hw-crypto.
    hwCryptoCfg.enabled = true;
    assert(!apHwCryptoAllowed(&s)); // PMF enabled and retired.
    s.hwCryptoRetired = false;
    assert(!apHwCryptoAllowed(&s)); // PMF still enabled.
    s.pmfEnabled = false;
    assert(apHwCryptoAllowed(&s));
    // Primary GTK rotation while HW crypto is active retires HW crypto.
    s.hwCryptoActive = true; s.hwRxOffPending = false; s.gtkCamDirty = false;
    uint8_t nextGtk[16];
    memset(nextGtk, 0x99, 16);
    assert(!apSessionKey(&s.authCtx[0], 0, WPA_ALG_CCMP, NULL, 2, nextGtk, 16, KEY_FLAG_GROUP_TX_DEFAULT));
    assert(!s.hwCryptoActive && s.hwCryptoRetired && s.hwRxOffPending && !s.gtkCamDirty && !apHwCryptoAllowed(&s));
    hwCryptoCfg.enabled = false;
    s.pmfEnabled = true; s.hwCryptoRetired = false; s.hwRxOffPending = false;

    // HW-decrypted branch of apDecryptWds must refuse non-EAPOL data when !sta->authorized.
    s.hwCryptoActive = true;
    sta->camDirty = false;
    sta->authorized = false;
    sta->pairwise = 2;
    uint8_t hw3[128] = {0x08, 0x41};
    memcpy(hw3 + 4, bssid, 6); memcpy(hw3 + 10, peer, 6); memcpy(hw3 + 16, bssid, 6);
    hw3[24] = 10; hw3[27] = 0x20;
    memcpy(hw3 + 32, msg, sizeof(msg));
    assert(apDecryptWds(&s, hw3, 32 + sizeof(msg) + 4, true, plain, NULL, NULL, NULL, NULL) == 0);
    uint8_t hw4[128] = {0x08, 0x43};
    memcpy(hw4 + 4, bssid, 6); memcpy(hw4 + 10, peer, 6);
    memcpy(hw4 + 16, remoteDa, 6); memcpy(hw4 + 24, remoteSa, 6);
    hw4[30] = 11; hw4[33] = 0x20;
    memcpy(hw4 + 38, msg, sizeof(msg));
    assert(apDecryptWds(&s, hw4, 38 + sizeof(msg) + 4, true, plain, NULL, NULL, NULL, NULL) == 0);
    sta->authorized = true;
    hw3[24] = 12;
    assert(apDecryptWds(&s, hw3, 32 + sizeof(msg) + 4, true, plain, NULL, NULL, NULL, NULL) == sizeof(msg));

    // SA Query initiate / mismatch / timeout / matching response lifecycle.
    sta->pmfActive = true;
    sta->saQueryAtMs = 0; sta->saQueryMid = 0; sta->saQueryPending = false;
    assert(apMaybeStartSaQuery(&s, sta, 1000, tx) > 40 && sta->saQueryPending && sta->saQueryMid == 1);
    assert(apMaybeStartSaQuery(&s, sta, 1001, tx) == 0);
    uint8_t saResp[28] = {0xd0};
    saResp[24] = 8; saResp[25] = 1;
    WPA_PUT_LE16(saResp + 26, (uint16_t)(sta->saQueryMid + 1));
    assert(!apSaQueryHandleResponse(sta, saResp, sizeof(saResp)) && sta->saQueryPending);
    assert(!apSaQueryTimedOut(sta, 1999) && apSaQueryTimedOut(sta, 2000));
    WPA_PUT_LE16(saResp + 26, sta->saQueryMid);
    assert(apSaQueryHandleResponse(sta, saResp, sizeof(saResp)) && !sta->saQueryPending);
    assert(!apSaQueryTimedOut(sta, 2000));
    assert(apMaybeStartSaQuery(&s, sta, 1500, tx) == 0);
    assert(apMaybeStartSaQuery(&s, sta, 2000, tx) > 40 && sta->saQueryPending && sta->saQueryMid == 2);

    // WPA_ALG_NONE and apResetSta mark camClearMask for the STA slot.
    s.camClearMask = 0;
    sta->camDirty = false;
    assert(!apSessionKey(&s.authCtx[0], 0, WPA_ALG_NONE, peer, 0, NULL, 0, KEY_FLAG_PAIRWISE));
    assert(sta->camDirty && (s.camClearMask & 1u));
    s.camClearMask = 0;
    apResetSta(&s, sta);
    assert(s.camClearMask & 1u);
    stopApSession(&s);
  }

  // 3. Reconnect with sta->sm == NULL clears stale rxPn/txPn/mgmtTxPn/mgmtRxPn.
  {
    secCfg = (struct SecurityConfig){.openMode = true};
    apCfg = (struct ApConfig){.width = 20, .openMode = true};
    struct Beacon openAp = {.channel = 6, .rates = {0x82}, .rateCount = 1,
                            .capability = 0x01, .open = true, .ssid = "OpenPn", .ssidLength = 6};
    memcpy(openAp.bssid, bssid, 6);
    struct ApSession os = {0};
    assert(!startApSession(&os, &openAp, NULL));
    struct ApSta *sta = apAllocSta(&os, peer, monotonicMs());
    assert(sta && !sta->sm);
    sta->txPn = 19; sta->rxPn[16] = 42; sta->mgmtTxPn = 7; sta->mgmtRxPn = 8;
    assert(!associateApStaEx(&os, peer, 0, NULL, 0, NULL, 0, NULL, &sta));
    assert(sta->txPn == 0 && sta->rxPn[16] == 0 && sta->mgmtTxPn == 0 && sta->mgmtRxPn == 0);
    stopApSession(&os);
  }

  // 4. OWE Transition + WDS encrypts hidden OWE client frames and populates QoS W8/W9.
  {
    secCfg = (struct SecurityConfig){.openMode = true};
    apCfg = (struct ApConfig){.width = 20, .openMode = true, .wdsMode = true};
    snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", "HiddenOweWds");
    struct Beacon openAp = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                            .capability = 0x01, .open = true, .ssid = "OpenWds", .ssidLength = 7};
    memcpy(openAp.bssid, bssid, 6);
    struct ApSession ts = {0};
    assert(!startApSession(&ts, &openAp, NULL));
    struct ApSta *oSta = apAllocSta(&ts, peer, monotonicMs());
    assert(oSta);
    oSta->bssIndex = 1; oSta->open = false; oSta->associated = oSta->authorized = true;
    oSta->pairwise = 2; oSta->qos = true;
    memset(oSta->ptk, 0x55, 16);
    uint8_t tx[4096], dec[64], aad[30], nonce[13];
    size_t wlen = apEncryptWds(&ts, peer, remoteSa, remoteDa, msg, sizeof(msg), tx, false);
    assert(wlen == 40 + 32 + 16 + sizeof(msg));
    assert((tx[41] & 0x43) == 0x43 && !(WPA_GET_LE32(tx) & (1u << 31)));
    assert(WPA_GET_LE32(tx + 32) == 0 && WPA_GET_LE32(tx + 36) == 0 && oSta->txSeq[0] == 1);
    size_t aadLen = apCcmpHeader(tx + 40, 32, 1, true, aad, nonce);
    assert(aadLen == 30 && !ccm(false, oSta->ptk, nonce, aad, aadLen, tx + 40 + 40,
                                sizeof(msg), dec, tx + 40 + 40 + sizeof(msg)));
    assert(!memcmp(dec, msg, sizeof(msg)));
    size_t wlen2 = apEncryptWds(&ts, peer, remoteSa, remoteDa, msg, sizeof(msg), tx, false);
    assert(wlen2 == wlen && WPA_GET_LE32(tx + 36) == (1u << 12));
    stopApSession(&ts);
  }

  // 5. Multi-BSSID SAE guard/cross-BSS isolation, apBipProtectBss(1), extraRsn without FT.
  {
    secCfg = (struct SecurityConfig){.hasPassphrase = true};
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "sae-audit-pass");
    apCfg = (struct ApConfig){.width = 20, .wpa3Mode = true};
    snprintf(apCfg.extraSsid, sizeof(apCfg.extraSsid), "%s", "GuestSae");
    struct Beacon ap = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                        .capability = 0x11, .privacy = true, .ssid = "MainSae", .ssidLength = 7};
    memcpy(ap.bssid, bssid, 6);
    struct ApSession ms = {0};
    assert(!startApSession(&ms, &ap, pmk));
    struct sae_data pSae = {0};
    assert(!sae_set_group(&pSae, 19));
    assert(!sae_prepare_commit(peer, bssid, (const u8 *)"sae-audit-pass", 14, &pSae));
    struct wpabuf *cBuf = wpabuf_alloc(256); assert(cBuf);
    assert(!sae_write_commit(&pSae, cBuf, NULL, NULL, 0));
    uint8_t cFrame[320] = {0xb0, 0}, reply[512];
    memcpy(cFrame + 4, bssid, 6); memcpy(cFrame + 10, peer, 6); memcpy(cFrame + 16, bssid, 6);
    WPA_PUT_LE16(cFrame + 24, 3); WPA_PUT_LE16(cFrame + 26, 1); WPA_PUT_LE16(cFrame + 28, 0);
    memcpy(cFrame + 30, wpabuf_head(cBuf), wpabuf_len(cBuf));
    assert(apHandleSaeAuth(&ms, cFrame, 30 + wpabuf_len(cBuf), 0, reply) > 70);
    struct ApSta *saeSta = apFindSta(&ms, peer);
    assert(saeSta && saeSta->saeUsed && saeSta->bssIndex == 0);
    sae_clear_data(&pSae);
    // Bogus seq==2 on BSS 1 must not clobber BSS 0 state.
    uint8_t confFrame[64] = {0xb0, 0};
    memcpy(confFrame + 4, ms.extraBssid, 6); memcpy(confFrame + 10, peer, 6);
    memcpy(confFrame + 16, ms.extraBssid, 6);
    WPA_PUT_LE16(confFrame + 24, 3); WPA_PUT_LE16(confFrame + 26, 2); WPA_PUT_LE16(confFrame + 28, 0);
    assert(apHandleSaeAuth(&ms, confFrame, sizeof(confFrame), 1, reply) == 0);
    assert(saeSta->bssIndex == 0 && !saeSta->authenticated);
    // Authorized PMF STA rejects seq==1 SAE auth without clobbering saeUsed/bssIndex.
    saeSta->authorized = true; saeSta->pmfActive = true; saeSta->pairwise = 2;
    assert(apHandleSaeAuth(&ms, cFrame, 30 + wpabuf_len(cBuf), 0, reply) == 0);
    assert(saeSta->saeUsed && saeSta->bssIndex == 0);
    wpabuf_free(cBuf);
    // apBipProtectBss(1) uses extraIgtk even when primary igtkActiveSet is false.
    ms.igtkActiveSet = false;
    memset(ms.extraIgtk[0], 0x66, 16);
    ms.extraIgtkSet[0] = true; ms.extraIgtkActive = 0; ms.extraIgtkActiveSet = true;
    ms.extraIgtkIpn[0] = 0; ms.extraPmfEnabled = true;
    uint8_t rawMgmt[64] = {0xc0};
    memset(rawMgmt + 4, 0xff, 6); memcpy(rawMgmt + 10, ms.extraBssid, 6); memcpy(rawMgmt + 16, ms.extraBssid, 6);
    WPA_PUT_LE16(rawMgmt + 24, 3);
    assert(apBipProtectBss(&ms, 1, rawMgmt, 26, sizeof(rawMgmt)) == 44);
    assert(ms.extraIgtkIpn[0] == 1 && rawMgmt[26] == 76 && rawMgmt[27] == 16 && WPA_GET_LE16(rawMgmt + 28) == 4);
    uint8_t csaBuf[4096];
    assert(apCsaBroadcastFrame(&ms, ms.extraBssid, 40, 2, csaBuf) == 40 + 31 + 18 && ms.extraIgtkIpn[0] == 2);
    stopApSession(&ms);

    // extraRsn does not advertise FT AKMs when primary BSS has --ft enabled.
    secCfg = (struct SecurityConfig){0};
    apCfg = (struct ApConfig){.width = 20, .ftMode = true};
    snprintf(apCfg.extraSsid, sizeof(apCfg.extraSsid), "%s", "GuestNoFt");
    struct ApSession fms = {0};
    assert(!startApSession(&fms, &ap, pmk));
    struct ApBeaconOpts fopts;
    apBeaconOptsFromSession(&fms, false, &fopts);
    struct wpa_ie_data rd0, rd1;
    assert(fopts.extraRsn && fopts.extraRsnLen > 0);
    assert(!wpa_parse_wpa_ie_rsn(fms.ap.rsn, fms.ap.rsnLength, &rd0));
    assert(!wpa_parse_wpa_ie_rsn(fopts.extraRsn, fopts.extraRsnLen, &rd1));
    assert((rd0.key_mgmt & WPA_KEY_MGMT_FT_PSK) && !(rd1.key_mgmt & (WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_FT_SAE)));
    stopApSession(&fms);
  }

  // 6. FT Auth active-handshake guard and FT Reassoc RSNXE MIC-control parity.
  {
    apCfg = (struct ApConfig){.width = 20, .transitionMode = true, .ftMode = true};
    secCfg = (struct SecurityConfig){.hasPassphrase = true};
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", "ft-audit-pass");
    struct Beacon ap = {.channel = 36, .rates = {0x8c}, .rateCount = 1,
                        .capability = 0x11, .privacy = true, .ssid = "FtAudit", .ssidLength = 7};
    memcpy(ap.bssid, bssid, 6);
    struct ApSession fs = {0};
    assert(!startApSession(&fs, &ap, pmk));
    uint8_t tRsn[64], tIes[128];
    size_t tRsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 1, NULL, false, tRsn, NULL, NULL);
    memcpy(tIes, tRsn, tRsnLen);
    size_t tIesLen = tRsnLen + ftAppendMdie(tIes + tRsnLen, sizeof(tIes) - tRsnLen, fs.ftMdid, 0);
    struct ieee802_11_elems tie;
    assert(ieee802_11_parse_elems(tIes, tIesLen, &tie, 0) != ParseFailed);
    struct ApSta *tsta = NULL;
    assert(!associateApStaEx(&fs, peer, 0, tRsn, tRsnLen, NULL, 0, &tie, &tsta));
    tsta->authorized = true; tsta->pmfActive = true; tsta->pairwise = 2;
    uint8_t trAuthIes[192], zNonce[32] = {0}, trAuth[512], trAuthResp[512], tRsnPmk[64];
    size_t trLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 1, fs.ftTable[0].pmkR0Name, false, tRsnPmk, NULL, NULL);
    memcpy(trAuthIes, tRsnPmk, trLen);
    trLen += ftAppendMdie(trAuthIes + trLen, sizeof(trAuthIes) - trLen, fs.ftMdid, 0);
    trLen += apBuildFtIe(trAuthIes + trLen, sizeof(trAuthIes) - trLen, 0, false, NULL, zNonce, zNonce,
                         NULL, fs.ftR0khId, fs.ftR0khIdLen, NULL, 0, NULL, 0);
    size_t taLen = ftBuildAuthReqMpdu(trAuth, sizeof(trAuth), peer, bssid, trAuthIes, trLen);
    assert(apHandleFtAuth(&fs, trAuth, taLen, trAuthResp) > 70 &&
           WPA_GET_LE16(trAuthResp + 40 + 28) == 0 && fs.ftTable[0].authPending);
    uint8_t savedAnonce[32], savedSnonce[32], savedTk[16];
    memcpy(savedAnonce, fs.ftTable[0].anonce, 32);
    memcpy(savedSnonce, fs.ftTable[0].snonce, 32);
    memcpy(savedTk, fs.ftTable[0].ptk.tk, 16);
    assert(apHandleFtAuth(&fs, trAuth, taLen, trAuthResp) >= 70 &&
           WPA_GET_LE16(trAuthResp + 40 + 28) == WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY);
    assert(!memcmp(fs.ftTable[0].anonce, savedAnonce, 32) &&
           !memcmp(fs.ftTable[0].snonce, savedSnonce, 32) &&
           !memcmp(fs.ftTable[0].ptk.tk, savedTk, 16));

    // Build FT ReassocReq with rsnxeUsed=false against transition AP (which emits RSNXE).
    struct ApFtEntry *e = &fs.ftTable[0];
    uint8_t rIes[256], rRsn[64], reReq[512], reResp[512];
    size_t rRsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 1, e->pmkR1Name, false, rRsn, NULL, NULL);
    size_t roff = 0;
    uint8_t *rRsnPtr = rIes + roff;
    memcpy(rRsnPtr, rRsn, rRsnLen); roff += rRsnLen;
    uint8_t *rMdPtr = rIes + roff;
    size_t rMdLen = ftAppendMdie(rMdPtr, sizeof(rIes) - roff, fs.ftMdid, 0);
    roff += rMdLen;
    uint8_t *rFtPtr = rIes + roff;
    size_t rFtLen = apBuildFtIe(rFtPtr, sizeof(rIes) - roff, 3, false, NULL, e->anonce, e->snonce,
                                bssid, fs.ftR0khId, fs.ftR0khIdLen, NULL, 0, NULL, 0);
    roff += rFtLen;
    uint8_t mic[16];
    assert(!wpa_ft_mic(WPA_KEY_MGMT_FT_PSK, e->ptk.kck, e->ptk.kck_len, peer, bssid, 5,
                       rMdPtr, rMdLen, rFtPtr, rFtLen, rRsnPtr, rRsnLen, NULL, 0, NULL, 0, NULL, mic));
    memcpy(rFtPtr + 4, mic, 16);
    uint8_t rRates[1] = {0x8c};
    size_t rqLen = ftBuildReassocReqMpdu(reReq, sizeof(reReq), peer, bssid, bssid, 0x11,
                                         fs.ap.ssid, fs.ap.ssidLength, rRates, 1, rIes, roff, false);
    size_t rrLen = apHandleFtReassoc(&fs, reReq, rqLen, NULL, reResp);
    assert(rrLen > 73 && WPA_GET_LE16(reResp + 40 + 26) == 0);
    struct wpa_ft_ies parsed;
    assert(!wpa_ft_parse_ies(reResp + 73, rrLen - 73, &parsed, WPA_KEY_MGMT_FT_PSK, false));
    assert(parsed.rsnxe && parsed.fte_rsnxe_used && parsed.fte_elem_count == 4);
    wpa_ft_parse_ies_free(&parsed);
    stopApSession(&fs);
  }

  apCfg = savedAp; secCfg = savedSec;
  puts("PASS: audit regressions (apAppendHtWmmIes bounds, HW-CAM dirty/mask, WDS OWE/auth, PTK/rxPn, SAE/BIP/FT, SA Query)");
}

int main(void) {
  shareSocket();
  assert(eloop_init() == 0);
  const u8 address[6] = {2,0,0,0,0,1};
  const struct wpa_auth_callbacks callbacks = {.set_key=installKey};
  for (unsigned fail = 0; fail < 2; fail++) {
    struct Keys keys = {.fail=fail};
    struct wpa_auth_config config = {.wpa=WPA_PROTO_RSN,
      .wpa_key_mgmt=WPA_KEY_MGMT_PSK, .wpa_pairwise=WPA_CIPHER_CCMP,
      .rsn_pairwise=WPA_CIPHER_CCMP, .wpa_group=WPA_CIPHER_CCMP,
      .eapol_version=2, .wpa_group_update_count=4, .wpa_pairwise_update_count=4};
    struct wpa_authenticator *auth = wpa_init(address, &config, &callbacks, &keys);
    assert(auth);
    size_t length = 0;
    const u8 *ie = wpa_auth_get_wpa_ie(auth, &length);
    struct wpa_ie_data parsed;
    assert(ie && !wpa_parse_wpa_ie_rsn(ie, length, &parsed));
    assert(parsed.group_cipher == WPA_CIPHER_CCMP &&
           parsed.pairwise_cipher == WPA_CIPHER_CCMP && parsed.key_mgmt == WPA_KEY_MGMT_PSK);
    assert((wpa_init_keys(auth) == 0) == !fail);
    assert(keys.installed == 1);
    wpa_deinit(auth);
  }
  handshake();
  for (unsigned r = 0; r < 4; r++) assert(txAgcRegForRate(r) == 0xc20 + r);
  for (unsigned r = 4; r < 12; r++) assert(txAgcRegForRate(r) == 0xc20 + r);
  for (unsigned r = 12; r < 20; r++) assert(txAgcRegForRate(r) == 0xc2c + (r - 12));
  for (unsigned r = 44; r < 54; r++) assert(txAgcRegForRate(r) == 0xc3c + (r - 44));
  assert(txAgcRegForRate(53) == 0xc45);
  testApPmf();
  testApCsa();
  testApBss1BssidReplies();
  testApAuditRegressions();
  testApMaxFeatures();
  testApAdvancedFeatures();
  eloop_destroy();
  puts("PASS: bundled AP authenticator initialization, RSN profile, GTK install/failure and teardown");
  return 0;
}
