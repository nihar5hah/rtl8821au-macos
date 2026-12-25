// Test the real discovery/wait functions without opening USB devices.
#include <poll.h>
#include <sys/socket.h>
static int observedPoll(struct pollfd *fds, nfds_t count, int timeout);
static ssize_t observedSend(int fd, const void *data, size_t length, int flags);
static int observedGetsockopt(int fd, int level, int option, void *value, socklen_t *length);
#define poll observedPoll
#define send observedSend
#define getsockopt observedGetsockopt
#define main driverMain
#include "../src/t2u.c"
#undef main
#undef poll
#undef send
#undef getsockopt
#include <assert.h>
#include "crypto/aes_siv.h"

static int largestPollTimeout;
static int apNativePeer = -1;
static int apNativeControl = -1, apPassedSocket = -1;

struct libusb_device { unsigned index; };
struct libusb_device_handle { bool live, claimed; };
static struct libusb_device nodes[] = {{0}, {1}};
static libusb_device *list[] = {&nodes[0], &nodes[1], NULL};
static struct libusb_device_handle handle;
enum { TUNNEL_REMOVE, TUNNEL_RESUME, TUNNEL_EXPIRE, TUNNEL_CANCEL, TUNNEL_TIMEOUT, TUNNEL_CASES };
static struct {
  unsigned count, targets, absent, claimGone;
  unsigned injectionCase;
  bool joinCase;
  uint8_t joinHt[4]; // HT capability byte 0, then HT Operation bytes 0..2.
  bool joinVht;
  unsigned ftCase, ftPhase;
  uint8_t ftAp1[6], ftAp2[6], ftOwn[6], ftMdid[2], ftR0khId[24], ftR1kh2[6];
  size_t ftR0khIdLen;
  uint8_t ftSnonce[32], ftAnonce[32], ftPmkR0[32], ftPmkR0Name[16];
  uint8_t ftPmkR1[32], ftPmkR1Name[16], ftGtk[16];
  struct wpa_ptk ftApPtk;
  struct Beacon ftAp2Beacon;
  struct WpaSession ftApSession;
  bool ftDataOk, ftFallbackAuthSeen, ftFallbackAssocSeen;
  unsigned beaconCase;
  unsigned apCase, apPhase, apRound;
  uint8_t apPreviousKey[16];
  struct WpaSession apClient;
  struct Beacon apTarget;
  bool apClientLive, apClientComplete;
  bool apM2Sent, apM3Flushed;
  uint8_t injectionToken;
  unsigned controlFailAt;
  unsigned lists, frees, opens, claims, closes, controls, listDelay;
  int listError, descriptorError, openError, claimError;
  bool listLive, cancel;
  struct WpaSession *negotiating;
  unsigned rx, tx, returned;
  bool resume;
  bool established, configured, paused, localPeer, localReply, general;
  int helperPeer, appFd;
  unsigned heartbeats, drops, hostSends;
  unsigned tunnelCase;
  bool rssiCommand;
  unsigned rssiFailAt;
  bool registerIo, iqRestoreMismatch, iqRxWriteMismatch;
  bool filterMismatch;
  unsigned filterFailAt;
  int iqReadError;
  unsigned iqWidth, iqReads;
  unsigned iqFailures[2]; // Failed TX, RX measurements still to report.
  uint8_t registers[4096];
  uint32_t rfRegisters[256];
  struct LeaseState *lease;
  int benchSocket;
  uint64_t benchPn;
  unsigned blockAck, sequence; // bench: 0 off, 1 request due, 2 reply due, 3 agreed.
  unsigned txAsked; // ADDBA requests from the driver; bench answers each one.
  unsigned txAggregates; // Bulk OUTs that carried more than one MPDU (USB TX aggregation).
  bool txAnswerDue, txRefuse, txAgreed;
  const char *ring; // Scripted completions; see ringFinish.
  unsigned ringSerial, ringPolls, submits, submitFailAt, idlePasses;
  uint64_t idleStart;
  bool unplugged, cancelStuck;
  int unplugError, outError; // Codes for control requests after 'U' and for a failing OUT.
  unsigned lastAnswers; // Control requests that still succeed after 'U'.
  unsigned outFailAt;
  uint8_t expected[65], second[65], multicast[65], broadcast[2][65], inbound[6][65];
  unsigned onbCase;
} fake;
static struct libusb_transfer *flying[32];
static unsigned flyingCount, asyncCancels;
static int benchEvents[2] = {-1,-1}, quietEvents[2] = {-1,-1};
static void ringFinish(char step);

static int observedPoll(struct pollfd *fds, nfds_t count, int timeout) {
  if (timeout > largestPollTimeout) largestPollTimeout = timeout;
  if (count > 2) { // Ring wait: a host fd the loop would not drain must not be watched.
    fake.ringPolls++;
    if (fake.apCase)
      assert(fds[0].fd == apShare.fd && fds[1].fd == (apShareMode ? apShare.control : -1));
    if (fake.negotiating) {
      bool forwarding = tunnel.fd >= 0;
      assert(fds[0].fd == (forwarding && fake.negotiating->state == WPA_COMPLETED ? tunnel.fd : -1));
      assert(fds[1].fd == (forwarding ? tunnel.control : -1));
    }
  }
  return poll(fds, count, timeout);
}

static ssize_t observedSend(int fd, const void *data, size_t length, int flags) {
  if ((fake.apCase == 15 || fake.apCase == 19) && fd == apShare.control && length == 1 && *(const char *)data == 'S') {
    assert(!fake.apClientComplete);
    assert(send(fd, data, length, flags) == 1);
    char ready; assert(recv(apNativeControl, &ready, 1, 0) == 1 && ready == 'S');
    return 1;
  }
  if ((fake.apCase == 15 || fake.apCase == 19) && fd == apShare.control && length == 6) {
    assert(send(fd, data, length, flags) == 6);
    uint8_t pin[6]; assert(recv(apNativeControl, pin, 6, MSG_WAITALL) == 6 && !memcmp(pin, data, 6));
    char ready = 'R'; struct iovec iov = {.iov_base=&ready, .iov_len=1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary = {0};
    struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
      .msg_control=ancillary.bytes, .msg_controllen=sizeof(ancillary.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &apPassedSocket, sizeof(int));
    assert(sendmsg(apNativeControl, &message, 0) == 1);
    return 6;
  }
  if ((fake.apCase == 15 || fake.apCase == 19) && fd == apShare.control && length == 7 &&
      (*(const char *)data == 'A' || *(const char *)data == 'D')) {
    assert(send(fd, data, length, flags) == 7);
    uint8_t cmd[7]; assert(recv(apNativeControl, cmd, 7, MSG_WAITALL) == 7 && !memcmp(cmd, data, 7));
    return 7;
  }
  if (fake.established && fd == tunnel.fd && ++fake.hostSends == 6) { errno = ENOBUFS; return -1; }
  if (!fake.established || fd != tunnel.control) return send(fd, data, length, flags);
  const uint8_t *wire = data;
  if (length == 9 && wire[0] == 'C') {
    assert(!fake.configured && WPA_GET_BE32(wire + 1) == 0x0a000002 &&
           WPA_GET_BE32(wire + 5) == (fake.general ? 0 : fake.localPeer ? 0x0a000003u : 0x01010101u));
    char name[IFNAMSIZ] = "utun9999";
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct iovec iov = {.iov_base=name, .iov_len=sizeof(name)};
    struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
      .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fake.appFd, sizeof(int));
    assert(sendmsg(fake.helperPeer, &message, 0) == sizeof(name));
  } else if (length == 1 && wire[0] == 'H') {
    assert(fake.configured); fake.heartbeats++;
  } else {
    assert(length == 1 && wire[0] == 'D' && !flyingCount); // Reads stop before the tunnel.
    fake.drops++;
    assert(send(fake.helperPeer, "C", 1, 0) == 1);
  }
  return (ssize_t)length;
}

static int observedGetsockopt(int fd, int level, int option, void *value, socklen_t *length) {
  if (!fake.established || level != SYSPROTO_CONTROL || option != UTUN_OPT_IFNAME)
    return getsockopt(fd, level, option, value, length);
  assert(fd == tunnel.fd && *length == IFNAMSIZ && !fake.configured);
  memset(value, 0, *length); memcpy(value, "utun9999", 8);
  fake.configured = true;
  wpaState(fake.negotiating, WPA_4WAY_HANDSHAKE);
  return 0;
}

// fw-bench air link: decrypts driver frames, answers ARP and ICMP, and relays UDP
// payloads to the real tests/bench-peer.py over loopback.
static uint8_t waiting[2 * BENCH_WINDOW][1508];
static size_t sizes[2 * BENCH_WINDOW];
static unsigned head, tail;
static size_t benchNext(uint8_t plain[1508]) {
  size_t size;
  memcpy(plain, (uint8_t[]){0xaa,0xaa,3,0,0,0,8,0}, 8);
  if (head != tail) {
    size = sizes[head % COUNT(waiting)]; memcpy(plain, waiting[head++ % COUNT(waiting)], size);
    char event; assert(read(benchEvents[0], &event, 1) == 1);
    return size;
  }
  struct pollfd p = {.fd=fake.benchSocket, .events=POLLIN};
  if (poll(&p, 1, 0) <= 0) return 0; // The driver already waited on benchEvents and benchSocket.
  uint8_t reply[1504] = {0};
  ssize_t n = recv(fake.benchSocket, reply + 32, sizeof(reply) - 32, 0);
  if (n <= 0) return 0;
  WPA_PUT_BE16(reply + 24, BENCH_PORT); WPA_PUT_BE16(reply + 26, BENCH_PORT);
  WPA_PUT_BE16(reply + 28, 8 + n);
  size = benchFrame(reply, 0x0a000003, 0x0a000002, 17, 8 + (size_t)n) + 4;
  memcpy(plain + 8, reply + 4, size - 8);
  return size;
}

static int benchTransfer(unsigned char endpoint, unsigned char *data, int length,
                         int *actual, unsigned timeout) {
  struct WpaSession *w = fake.negotiating;
  uint8_t plain[1508] = {0xaa,0xaa,3,0,0,0,8,0}, frame[4096];
  size_t size = 0;
  *actual = 0;
  if (endpoint == 0x08 && length && data[40] == 0xd0) { // The driver asks after its first data, not before.
    assert(length == 73 && !data[65] && data[66] == ++fake.txAsked && fake.tx && !fake.txAgreed &&
           WPA_GET_LE16(data + 71) == w->txSeq[0] << 4);
    fake.txAnswerDue = true; *actual = length; return 0;
  }
  if (endpoint == 0x08) { // One or more MPDUs packed into a USB TX aggregate (byte 31 = count).
    if (!length) return 0;
    *actual = length;
    unsigned count = data[31] ? data[31] : 1;
    assert(count >= 1 && count <= TX_AGG_MAX_NUM);
    size_t offset = 0;
    for (unsigned sub = 0; sub < count; sub++) {
      const uint8_t *pkt = data + offset;
      size_t pktLength = 40 + WPA_GET_LE16(pkt);
      assert(offset + pktLength <= (size_t)length && pkt[64] == 0);
      fake.tx++;
      assert(WPA_GET_LE32(pkt + 8) == (fake.txAgreed ? 0x00501000u : 0) &&
             WPA_GET_LE32(pkt + 12) == (fake.txAgreed ? 0x002a1000u : 0) &&
             WPA_GET_LE32(pkt + 16) >> 24 == (fake.txAgreed ? 4u : 0)); // RTS at 6M.
      const uint8_t *iv = pkt + 66;
      uint64_t pn = iv[0] | (uint64_t)iv[1] << 8 | (uint64_t)WPA_GET_LE32(iv + 4) << 16;
      uint8_t aad[24], nonce[13], tag[8];
      size = pktLength - 40 - 26 - 16;
      assert(size <= sizeof(plain));
      size_t a = ccmpHeader(pkt + 40, 26, pn, aad, nonce);
      memcpy(tag, pkt + pktLength - 8, 8);
      assert(a && !ccm(false, w->keys[4], nonce, aad, a, iv + 8, size, plain, tag));
      if (WPA_GET_BE16(plain + 6) == 0x0806) {
        uint32_t target = WPA_GET_BE32(plain + 32);
        if (target == 0x0a000002) { // Ownership probe: address is free.
          offset = (offset + pktLength + 7) & ~(size_t)7;
          continue;
        }
        arpPacket(plain, 2, w->ap->bssid, target, w->own, 0x0a000002);
      } else {
        assert(!memcmp(pkt + 56, w->ap->bssid, 6) && WPA_GET_BE32(plain + 24) == 0x0a000003);
        if (plain[17] == 17) {
          if (fake.benchSocket >= 0) (void)send(fake.benchSocket, plain + 36, size - 36, 0);
          offset = (offset + pktLength + 7) & ~(size_t)7;
          continue;
        }
        assert(plain[17] == 1 && plain[28] == 8);
        uint8_t reply[1504]; memcpy(reply + 4, plain + 8, size - 8);
        reply[24] = 0; WPA_PUT_BE16(reply + 26, 0);
        benchFrame(reply, 0x0a000003, 0x0a000002, 1, size - 28);
        memcpy(plain + 8, reply + 4, size - 8);
      }
      assert(tail - head < COUNT(waiting));
      memcpy(waiting[tail % COUNT(waiting)], plain, size); sizes[tail++ % COUNT(waiting)] = size;
      assert(write(benchEvents[1], "", 1) == 1);
      offset = (offset + pktLength + 7) & ~(size_t)7;
    }
    if (count > 1) fake.txAggregates++;
    return 0;
  }
  if (endpoint == 0x09) { // The ADDBA response leaves before any aggregated data arrives.
    assert(fake.blockAck == 2 && length == 73 && data[40] == 0xd0 && data[65] == 1 && data[66] == 7 &&
           !WPA_GET_LE16(data + 67) && WPA_GET_LE16(data + 69) == (2 | 64 << 6));
    fake.blockAck = 3; *actual = length; return 0;
  }
  assert(endpoint == 0x84); fake.rx++;
  (void)timeout;
  if (fake.txAnswerDue) {
    addbaResponseFixture(w, fake.txAsked, fake.txRefuse ? 37 : 0, 2 | 64 << 6, frame);
    *actual = (int)rxFixtureRecord(data, frame, 37);
    fake.txAnswerDue = false; fake.txAgreed = !fake.txRefuse; return 0;
  }
  if (fake.blockAck == 1) {
    size = addbaFixture(w, 7, 2, fake.sequence, frame);
    *actual = (int)rxFixtureRecord(data, frame, size); fake.blockAck = 2; return 0;
  }
  if (fake.blockAck) { // Up to four MPDUs per transfer, newest first: only reordering delivers them all.
    static uint8_t records[4][2048]; size_t lengths[4]; unsigned count = 0;
    while (count < 4 && (size = benchNext(plain))) {
      lengths[count] = qosFixtureRecord(w, fake.sequence++ & 0xfff, ++fake.benchPn, plain, size, records[count]);
      assert(lengths[count++]);
    }
    for (unsigned i = count; i-- > 0; *actual += (int)lengths[i]) memcpy(data + *actual, records[i], lengths[i]);
    return count ? 0 : LIBUSB_ERROR_TIMEOUT;
  }
  if (!(size = benchNext(plain))) return LIBUSB_ERROR_TIMEOUT;
  size = wpaFixtureFrame(w, 4, ++fake.benchPn, plain, size, frame);
  assert(size && size + 24 <= (size_t)length);
  memset(data, 0, 24); WPA_PUT_LE32(data, size);
  memcpy(data + 24, frame, size); *actual = (int)size + 24;
  return 0;
}

static struct {
  struct WpsPeer reg;
  bool regLive, regGotId, regGotStart, sawAuth, sawAssoc, sawWscIe, sawRsnIe, sawDeauth;
  bool sawFragAck, sawWscDone, fragM8, sentM8Frag1, dropAfterId;
  unsigned eapolRetries, authRespCount, assocRespCount, eapIdSeq;
  uint8_t pendingFrag2[2048];
  size_t pendingFrag2Len;
  uint8_t m8OpCode, m8EapId;
  bool regTurn;
  uint8_t rxQueue[8][2200];
  size_t rxQueueLen[8];
  unsigned rxHead, rxTail;
  uint8_t bssid[6], own[6], channel;
  char ssid[33], key[65];
  bool pbc;
  char regPin[9];
  // DPP responder mock
  struct DppBootstrapPeer cfgBoot;
  struct dpp_authentication *cfgAuth;
  bool dppMode, dppDropAll, dppCorruptRAuth, sawDppPa, sawDppAuthReq, sawDppAuthConf, sawDppGasReq;
  char dppConfParams[256];
} onbFake;

static void onbEnqueueRx(const uint8_t *mpdu, size_t mpduLen) {
  assert(onbFake.rxTail - onbFake.rxHead < COUNT(onbFake.rxQueue));
  uint8_t withFcs[2160];
  assert(mpduLen + 4 <= sizeof(withFcs));
  memcpy(withFcs, mpdu, mpduLen);
  WPA_PUT_LE32(withFcs + mpduLen, (uint32_t)crc32(0, withFcs, (uInt)mpduLen));
  size_t idx = onbFake.rxTail % COUNT(onbFake.rxQueue);
  size_t recLen = rxFixtureRecord(onbFake.rxQueue[idx], withFcs, mpduLen + 4);
  assert(recLen > 0 && recLen <= sizeof(onbFake.rxQueue[idx]));
  onbFake.rxQueueLen[idx] = recLen;
  onbFake.rxTail++;
}

static void onbEnqueueBeacon(const char *ssid, const uint8_t bssid[6], uint8_t ch,
                             bool pbc, bool pinActive) {
  uint8_t mpdu[256] = {0};
  mpdu[0] = 0x80;
  memset(mpdu + 4, 0xff, 6);
  memcpy(mpdu + 10, bssid, 6);
  memcpy(mpdu + 16, bssid, 6);
  WPA_PUT_LE16(mpdu + 34, 0x0411);
  size_t p = 36;
  size_t slen = strlen(ssid);
  mpdu[p++] = 0; mpdu[p++] = (uint8_t)slen; memcpy(mpdu + p, ssid, slen); p += slen;
  static const uint8_t rates5[] = {0x8c, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c};
  static const uint8_t rates2[] = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x18, 0x30};
  const uint8_t *rates = ch > 14 ? rates5 : rates2;
  mpdu[p++] = 1; mpdu[p++] = 7; memcpy(mpdu + p, rates, 7); p += 7;
  mpdu[p++] = 3; mpdu[p++] = 1; mpdu[p++] = ch;
  uint8_t uuid[WPS_UUID_LEN] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t wpsIe[128]; size_t wpsIeLen = 0;
  uint16_t pwId = pbc ? DEV_PW_PUSHBUTTON : DEV_PW_DEFAULT;
  uint16_t methods = pbc ? WPS_CONFIG_PUSHBUTTON : (WPS_CONFIG_LABEL | WPS_CONFIG_DISPLAY);
  assert(wpsBuildApIe(WPS_STATE_CONFIGURED, pbc || pinActive, pwId, methods, uuid,
                      WPS_RF_24GHZ | WPS_RF_50GHZ, "MockWpsAp",
                      wpsIe, sizeof(wpsIe), &wpsIeLen) == 0);
  memcpy(mpdu + p, wpsIe, wpsIeLen); p += wpsIeLen;
  onbEnqueueRx(mpdu, p);
}

static void onbEnqueueEapol(const uint8_t *eapol, size_t eapolLen) {
  static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
  uint8_t mpdu[2100] = {0};
  mpdu[0] = 0x08; mpdu[1] = 0x02; // FromDS=1.
  memcpy(mpdu + 4, onbFake.own, 6);
  memcpy(mpdu + 10, onbFake.bssid, 6);
  memcpy(mpdu + 16, onbFake.bssid, 6);
  memcpy(mpdu + 24, snap, sizeof(snap));
  memcpy(mpdu + 32, eapol, eapolLen);
  onbEnqueueRx(mpdu, 32 + eapolLen);
}

static void onbEnqueueAction(const uint8_t *sa, const uint8_t *body, size_t bodyLen) {
  uint8_t mpdu[2100] = {0};
  mpdu[0] = 0xd0;
  memcpy(mpdu + 4, onbFake.own, 6);
  memcpy(mpdu + 10, sa, 6);
  memcpy(mpdu + 16, sa, 6);
  memcpy(mpdu + 24, body, bodyLen);
  onbEnqueueRx(mpdu, 24 + bodyLen);
}

static int onbTransfer(unsigned char endpoint, unsigned char *data, int length,
                       int *actual, unsigned timeout) {
  (void)timeout;
  *actual = 0;
  if (!length && (endpoint == 0x08 || endpoint == 0x09)) return 0;
  if (endpoint == 0x84) {
    if (onbFake.rxHead < onbFake.rxTail) {
      size_t idx = onbFake.rxHead % COUNT(onbFake.rxQueue);
      size_t n = onbFake.rxQueueLen[idx];
      assert((int)n <= length);
      memcpy(data, onbFake.rxQueue[idx], n);
      onbFake.rxHead++;
      *actual = (int)n;
      return 0;
    }
    usleep(5000);
    return LIBUSB_ERROR_TIMEOUT;
  }
  assert(length >= 40);
  size_t mpduLen = WPA_GET_LE16(data);
  assert(40 + mpduLen == (size_t)length);
  unsigned qsel = (WPA_GET_LE32(data + 4) >> 8) & 0x1f;
  const uint8_t *mpdu = data + 40;
  *actual = length;

  if (onbFake.dppMode) {
    assert(endpoint == 0x09 && qsel == 18 && mpdu[0] == 0xd0);
    if (onbFake.dppDropAll) return 0;
    const uint8_t *body = mpdu + 24;
    size_t bodyLen = mpduLen - 24;
    struct DppActionFrame af;
    if (dppUnwrapActionFrame(body, bodyLen, &af) == 0) {
      if (af.frameType == DPP_FRAME_PRESENCE_ANN) {
        onbFake.sawDppPa = true;
        return 0;
      }
      if (af.frameType == DPP_FRAME_AUTH_REQ) {
        onbFake.sawDppAuthReq = true;
        if (onbFake.cfgAuth) { dppAuthFreeClean(onbFake.cfgAuth); onbFake.cfgAuth = NULL; }
        unsigned freq = dppChannelToFreq(onbFake.channel);
        onbFake.cfgAuth = dpp_auth_req_rx(onbFake.cfgBoot.global, NULL,
                                          DPP_CAPAB_CONFIGURATOR, 0, NULL,
                                          onbFake.cfgBoot.bi, freq,
                                          af.hdr6, af.attrs, af.attrsLen);
        assert(onbFake.cfgAuth && onbFake.cfgAuth->resp_msg);
        if (onbFake.dppCorruptRAuth) {
          struct dpp_authentication *a = onbFake.cfgAuth;
          size_t hlen = a->curve->hash_len;
          u8 *hdr = wpabuf_mhead_u8(a->resp_msg);
          size_t mlen = wpabuf_len(a->resp_msg);
          u16 wlen = 0, w2len = 0;
          const u8 *wc = dpp_get_attr(hdr + 8, mlen - 8, DPP_ATTR_WRAPPED_DATA, &wlen);
          assert(wc && wlen > 16 && wlen <= 512);
          const u8 *ad[2] = {hdr + 2, hdr + 8};
          size_t adl[2] = {6, (size_t)((wc - 4) - (hdr + 8))};
          u8 clear[512], clear2[128];
          size_t clen = wlen - 16;
          assert(aes_siv_decrypt(a->k2, hlen, wc, wlen, 2, ad, adl, clear) == 0);
          const u8 *w2c = dpp_get_attr(clear, clen, DPP_ATTR_WRAPPED_DATA, &w2len);
          assert(w2c && w2len > 16 && w2len <= sizeof(clear2));
          size_t c2len = w2len - 16;
          assert(aes_siv_decrypt(a->ke, hlen, w2c, w2len, 0, NULL, NULL, clear2) == 0);
          assert(c2len >= 4 + hlen);
          clear2[4] ^= 1; // Corrupt R-auth tag while keeping outer/inner AES-SIV valid.
          assert(aes_siv_encrypt(a->ke, hlen, clear2, c2len, 0, NULL, NULL,
                                 clear + (size_t)(w2c - clear)) == 0);
          assert(aes_siv_encrypt(a->k2, hlen, clear, clen, 2, ad, adl,
                                 hdr + (size_t)(wc - hdr)) == 0);
        } else {
          assert(dpp_set_configurator(onbFake.cfgAuth, onbFake.dppConfParams) == 0);
        }
        onbEnqueueAction(onbFake.bssid, wpabuf_head_u8(onbFake.cfgAuth->resp_msg),
                         wpabuf_len(onbFake.cfgAuth->resp_msg));
        return 0;
      }
      if (af.frameType == DPP_FRAME_AUTH_CONF) {
        onbFake.sawDppAuthConf = true;
        if (!onbFake.dppCorruptRAuth)
          assert(onbFake.cfgAuth && dpp_auth_conf_rx(onbFake.cfgAuth, af.hdr6, af.attrs, af.attrsLen) == 0);
        return 0;
      }
    }
    uint8_t dtok = 0; const uint8_t *reqAttrs = NULL; size_t reqAttrsLen = 0;
    if (dppUnwrapGasConfigReq(body, bodyLen, &dtok, &reqAttrs, &reqAttrsLen) == 0) {
      onbFake.sawDppGasReq = true;
      assert(onbFake.cfgAuth);
      struct wpabuf *resp = dpp_conf_req_rx(onbFake.cfgAuth, reqAttrs, reqAttrsLen);
      assert(resp);
      uint8_t gasResp[2048]; size_t gasRespLen = 0;
      assert(dppWrapGasConfigResp(dtok, 0, wpabuf_head_u8(resp), wpabuf_len(resp),
                                  gasResp, sizeof(gasResp), &gasRespLen) == 0);
      wpabuf_clear_free(resp);
      onbEnqueueAction(onbFake.bssid, gasResp, gasRespLen);
    }
    return 0;
  }

  // WPS mode
  if (endpoint == 0x09) {
    assert(qsel == 18);
    if (mpdu[0] == 0xb0) {
      onbFake.sawAuth = true;
      uint8_t resp[30] = {0};
      resp[0] = 0xb0;
      memcpy(resp + 4, onbFake.own, 6);
      memcpy(resp + 10, onbFake.bssid, 6);
      memcpy(resp + 16, onbFake.bssid, 6);
      WPA_PUT_LE16(resp + 26, 2);
      onbEnqueueRx(resp, sizeof(resp));
      return 0;
    }
    if (mpdu[0] == 0x00) {
      onbFake.sawAssoc = true;
      // Verify WSC Request IE is present and NO RSN IE (48) is sent.
      for (size_t off = 28; off + 2 <= mpduLen; ) {
        uint8_t eid = mpdu[off], elen = mpdu[off + 1];
        assert(off + 2 + elen <= mpduLen);
        if (eid == 48) onbFake.sawRsnIe = true;
        if (eid == WLAN_EID_VENDOR_SPECIFIC && elen >= 4 &&
            mpdu[off + 2] == 0x00 && mpdu[off + 3] == 0x50 &&
            mpdu[off + 4] == 0xf2 && mpdu[off + 5] == 0x04)
          onbFake.sawWscIe = true;
        off += 2 + elen;
      }
      uint8_t resp[36] = {0};
      resp[0] = 0x10;
      memcpy(resp + 4, onbFake.own, 6);
      memcpy(resp + 10, onbFake.bssid, 6);
      memcpy(resp + 16, onbFake.bssid, 6);
      WPA_PUT_LE16(resp + 28, 0xc001); // AID=1.
      onbEnqueueRx(resp, sizeof(resp));
      return 0;
    }
    if (mpdu[0] == 0xc0) {
      onbFake.sawDeauth = true;
      return 0;
    }
    assert(!"unexpected mgmt subtype");
  }

  assert(endpoint == 0x08 && qsel == 0 && mpdu[0] == 0x08 && mpdu[1] == 0x01);
  assert(mpduLen >= 36);
  const uint8_t *eapol = mpdu + 32;
  size_t eapolLen = mpduLen - 32;
  if (eapolLen == 4 && eapol[1] == 1) { // EAPOL-Start.
    onbFake.regGotStart = true;
    onbFake.eapolRetries++;
    if (onbFake.dropAfterId && onbFake.eapolRetries > 1) return 0;
    uint8_t idReq[32]; size_t idLen = 0;
    assert(wpsWrapEapolWscIdentity(WSC_EAP_CODE_REQUEST, ++onbFake.reg.eapId, NULL, 0,
                                   idReq, sizeof(idReq), &idLen) == 0);
    onbEnqueueEapol(idReq, idLen);
    return 0;
  }
  struct EapWscFrame wf;
  assert(wpsUnwrapEapolWsc(eapol, eapolLen, &wf) == 0);
  if (wf.isIdentity) {
    assert(wf.payloadLen == WSC_ID_ENROLLEE_LEN &&
           memcmp(wf.payload, WSC_ID_ENROLLEE, WSC_ID_ENROLLEE_LEN) == 0);
    onbFake.regGotId = true;
    if (onbFake.dropAfterId) return 0;
    assert(wpsProcessFrame(&onbFake.reg, eapol, eapolLen) == 0);
    uint8_t startFrame[128]; size_t startLen = 0;
    assert(wpsNextFrame(&onbFake.reg, startFrame, sizeof(startFrame), &startLen) == 1);
    onbEnqueueEapol(startFrame, startLen);
    return 0;
  }
  if (wf.opCode == WSC_FRAG_ACK) {
    onbFake.sawFragAck = true;
    assert(onbFake.pendingFrag2Len > 0);
    onbEnqueueEapol(onbFake.pendingFrag2, onbFake.pendingFrag2Len);
    onbFake.pendingFrag2Len = 0;
    return 0;
  }
  if (wf.opCode == WSC_Done) {
    onbFake.sawWscDone = true;
    (void)wpsProcessFrame(&onbFake.reg, eapol, eapolLen);
    return 0;
  }
  if (wpsProcessFrame(&onbFake.reg, eapol, eapolLen) != 0) return 0;
  if (onbFake.reg.failed || onbFake.reg.done) return 0;
  uint8_t nextFrame[2048]; size_t nextLen = 0;
  if (wpsNextFrame(&onbFake.reg, nextFrame, sizeof(nextFrame), &nextLen) != 1) return 0;
  struct EapWscFrame nwf;
  assert(wpsUnwrapEapolWsc(nextFrame, nextLen, &nwf) == 0);
  if (onbFake.fragM8 && !onbFake.sentM8Frag1 && onbFake.reg.wps && nwf.payloadLen > 120 &&
      onbFake.reg.wps->state == RECV_DONE) {
    // Split M8 across two fragments with MF|LF on fragment 1 to prove WSC_FRAG_ACK + reassembly.
    size_t half = nwf.payloadLen / 2;
    uint8_t f1[2048]; size_t f1Len = 0;
    assert(wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, nwf.eapId, nwf.opCode,
                           WSC_FLAGS_MF | WSC_FLAGS_LF, (uint16_t)nwf.payloadLen,
                           nwf.payload, half, f1, sizeof(f1), &f1Len) == 0);
    assert(wpsWrapEapolWsc(WSC_EAP_CODE_REQUEST, (uint8_t)(nwf.eapId + 1), nwf.opCode,
                           0, 0, nwf.payload + half, nwf.payloadLen - half,
                           onbFake.pendingFrag2, sizeof(onbFake.pendingFrag2),
                           &onbFake.pendingFrag2Len) == 0);
    onbFake.reg.eapId++;
    onbFake.sentM8Frag1 = true;
    onbEnqueueEapol(f1, f1Len);
    return 0;
  }
  onbEnqueueEapol(nextFrame, nextLen);
  return 0;
}

static void reset(void);
static void onbFakeReset(bool dppMode, const uint8_t bssid[6], const uint8_t own[6], uint8_t ch) {
  dppAuthFreeClean(onbFake.cfgAuth);
  dppBootstrapDeinit(&onbFake.cfgBoot);
  wpsPeerDeinit(&onbFake.reg);
  memset(&onbFake, 0, sizeof(onbFake));
  onbFake.dppMode = dppMode;
  memcpy(onbFake.bssid, bssid, 6);
  memcpy(onbFake.own, own, 6);
  onbFake.channel = ch;
  reset();
  fake.registerIo = true;
  fake.iqWidth = 20;
  fake.registers[0x41a] = 0x30;
  fake.registers[0x522] = 0xff;
  fake.onbCase = 1;
}

int LIBUSB_CALL libusb_bulk_transfer(libusb_device_handle *usb, unsigned char endpoint,
                                    unsigned char *data, int length, int *actual,
                                    unsigned int timeout) {
  if (fake.onbCase) return onbTransfer(endpoint, data, length, actual, timeout);
  if (fake.benchSocket) return benchTransfer(endpoint, data, length, actual, timeout);
  if (fake.ring) { // OUT with reads in flight: the failing one runs the next scripted step.
    assert(!usb && endpoint == 0x08 && timeout);
    *actual = 0;
    if (++fake.tx == fake.outFailAt && *fake.ring) ringFinish(*fake.ring++);
    if (fake.unplugged || fake.tx == fake.outFailAt) return fake.outError;
    *actual = length; return 0;
  }
  if (fake.apCase) {
    const uint8_t station[6] = {2,0,0,0,0,2};
    assert(!usb); *actual = 0;
    if (!length && (endpoint == 0x08 || endpoint == 0x09)) return 0;
    if (endpoint == 0x05) {
      assert(!fake.apClientLive && length > 40 && fake.registers[0x522] == 0xff);
      assert(!decodeBeacon(data + 40, length - 40 + 4, &fake.apTarget));
      uint8_t pmk[32]; memset(pmk, 0x11, sizeof(pmk));
      assert(!startWpa(&fake.apClient, &fake.apTarget, station, pmk, monotonicMs()));
      fake.apClientLive = true; fake.registers[0x20a] |= 1;
      *actual = length; return 0;
    }
    if (endpoint == 0x09) {
      if (fake.apCase == 17 && data[40] == 0x50) {
        assert(fake.apM2Sent && fake.apClient.state == WPA_COMPLETED && !fake.apM3Flushed);
        fake.apM3Flushed = true;
        *actual = length; return 0;
      }
      uint16_t status;
      assert(fake.apPhase == 1 || fake.apPhase == 3);
      if (fake.apCase == 16 && !fake.apRound && fake.apPhase == 3) {
        assert(managementResponse(data + 40, length - 40 + 4, station,
               fake.apTarget.bssid, true, &status) == -1 && status == 40);
        fake.apPhase = 0; fake.apRound = 1;
        *actual = length; return 0;
      }
      assert(managementResponse(data + 40, length - 40 + 4, station,
             fake.apTarget.bssid, fake.apPhase == 3, &status) == 1);
      if (fake.apCase == 4) {
        stopWpa(&fake.apClient); fake.apClientLive = false;
        *actual = length - 1; return 0;
      }
      fake.apPhase++; *actual = length; return 0;
    }
    if (endpoint == 0x08) {
      uint8_t plain[4096];
      assert(fake.apPhase >= 4 && (fake.apPhase <= 7 ||
             (fake.apCase == 13 && fake.apPhase == 8)) && fake.apClientLive);
      if (fake.apPhase == 4) {
        assert((data[16] & 127) == 0 && !receiveWpa(&fake.apClient, data + 40, length - 40 + 4, plain));
      } else {
        size_t size = ccmpDecrypt(&fake.apClient, data + 40, length - 40 + 4, plain);
        // Unicast starts at the 54M the client listed; broadcast stays at the 1M basic rate.
        assert(size && (data[16] & 127) == (data[44] & 1 ? 0 : 11));
        if (fake.apCase == 15 || fake.apCase == 19) {
          const uint8_t native[6] = {2,0,0,0,0,9};
          assert(fake.apPhase == 5 && validArp(plain, size, native) && WPA_GET_BE16(plain + 14) == 2);
        } else if (fake.apPhase < 7) {
          struct DhcpLease lease;
          assert(!decodeDhcp(plain, size, station, 42, &lease));
          assert(lease.type == (fake.apPhase == 5 ? 2 : 5));
          assert(lease.address == 0xc0a84d02 && lease.server == 0xc0a84d01 &&
                 !lease.router && !lease.dns);
          assert(is_broadcast_ether_addr(data + 44));
          if (fake.apCase == 6 && fake.apPhase == 6) {
            stopWpa(&fake.apClient); fake.apClientLive = false;
            *actual = length - 1; return 0;
          }
        } else {
          assert(validArp(plain, size, fake.apTarget.bssid) && WPA_GET_BE16(plain + 14) == 2);
          assert(WPA_GET_BE32(plain + 22) == 0xc0a84d01 && WPA_GET_BE32(plain + 32) == 0xc0a84d02);
          if (fake.apCase != 13 && fake.apCase != 14 && fake.apCase != 18) {
            stopWpa(&fake.apClient); fake.apClientLive = false;
          }
          if (fake.apCase == 10) { *actual = length - 1; return 0; }
        }
        fake.apPhase++;
      }
      *actual = length; return 0;
    }
    assert(endpoint == 0x84 && length >= 4096 && timeout <= 100);
    if ((fake.apCase == 15 || fake.apCase == 19) && fake.apPhase == 5) {
      uint8_t ethernet[1514];
      ssize_t n = recv(apNativePeer, ethernet, sizeof(ethernet), MSG_DONTWAIT);
      if (n >= 0) {
        const uint8_t native[6] = {2,0,0,0,0,9};
        assert(n == 42 && !memcmp(ethernet, native, 6) && !memcmp(ethernet + 6, station, 6));
        if (fake.apCase == 19) {
          // Unsupported EtherType (LLDP 0x88cc) must be dropped without tearing down the AP.
          uint8_t lldp[42] = {0};
          memcpy(lldp, station, 6); memcpy(lldp + 6, native, 6);
          lldp[12] = 0x88; lldp[13] = 0xcc;
          assert(send(apNativePeer, lldp, sizeof(lldp), 0) == sizeof(lldp));
        }
        uint8_t arp[36]; arpPacket(arp, 2, native, 0xc0a84d01, station, 0xc0a84d02);
        assert(apEthernet(native, station, arp, sizeof(arp), ethernet) == 42);
        assert(send(apNativePeer, ethernet, 42, 0) == 42);
        return LIBUSB_ERROR_TIMEOUT;
      }
      assert(errno == EAGAIN || errno == EWOULDBLOCK);
    }
    if (fake.apCase == 19 && fake.apPhase == 6) {
      stopWpa(&fake.apClient); fake.apClientLive = false;
      interrupted = 1; return LIBUSB_ERROR_TIMEOUT;
    }
    if (fake.apCase == 15 && fake.apPhase == 6) {
      if (!fake.apClientLive) { interrupted = 1; return LIBUSB_ERROR_TIMEOUT; }
      uint8_t goodbye[512], stale[4096], arp[36];
      size_t n = managementFrame(goodbye, &fake.apTarget, station, 0xc0), raw = n - 40 + 4;
      *actual = (24 + raw + 7) & ~(size_t)7;
      memset(data, 0, *actual); WPA_PUT_LE32(data, raw); memcpy(data + 24, goodbye + 40, n - 40);
      arpPacket(arp, 1, station, 0xc0a84d02, fake.apTarget.bssid, 0xc0a84d01);
      n = ccmpEncrypt(&fake.apClient, fake.apTarget.bssid, arp, sizeof(arp), -1, stale);
      raw = n - 40 + 4; size_t record = (24 + raw + 7) & ~(size_t)7;
      memset(data + *actual, 0, record); WPA_PUT_LE32(data + *actual, raw);
      memcpy(data + *actual + 24, stale + 40, n - 40); *actual += record;
      stopWpa(&fake.apClient); fake.apClientLive = false;
      return 0;
    }
    if (fake.apCase == 18 && fake.apPhase == 8) {
      if (fake.apRound) {
        assert(memcmp(fake.apPreviousKey, fake.apClient.keys[4], 16));
        stopWpa(&fake.apClient); fake.apClientLive = false;
        interrupted = 1; return LIBUSB_ERROR_TIMEOUT;
      }
      // Repeat Open Auth after authorization must clear keys/lease and allow a fresh join.
      uint8_t auth[512];
      size_t size = managementFrame(auth, &fake.apTarget, station, 0xb0);
      size_t raw = size - 40 + 4;
      *actual = (24 + raw + 7) & ~(size_t)7;
      memset(data, 0, *actual); WPA_PUT_LE32(data, raw);
      memcpy(data + 24, auth + 40, size - 40);
      memcpy(fake.apPreviousKey, fake.apClient.keys[4], 16);
      stopWpa(&fake.apClient); fake.apClientLive = false;
      uint8_t pmk[32]; memset(pmk, 0x11, sizeof(pmk));
      assert(!startWpa(&fake.apClient, &fake.apTarget, station, pmk, monotonicMs()));
      fake.apClientLive = true; fake.apPhase = 1; fake.apRound++;
      return 0;
    }
    if (fake.apCase == 14 && fake.apPhase == 8) {
      if (fake.apRound) {
        assert(memcmp(fake.apPreviousKey, fake.apClient.keys[4], 16));
        stopWpa(&fake.apClient); fake.apClientLive = false;
        interrupted = 1; return LIBUSB_ERROR_TIMEOUT;
      }
      uint8_t goodbye[512];
      size_t size = managementFrame(goodbye, &fake.apTarget, station, 0xc0);
      size_t raw = size - 40 + 4;
      *actual = (24 + raw + 7) & ~(size_t)7;
      memset(data, 0, *actual); WPA_PUT_LE32(data, raw);
      memcpy(data + 24, goodbye + 40, size - 40);
      uint8_t arp[36], stale[4096];
      arpPacket(arp, 1, station, 0xc0a84d02, fake.apTarget.bssid, 0xc0a84d01);
      size_t old = ccmpEncrypt(&fake.apClient, fake.apTarget.bssid, arp, sizeof(arp), -1, stale);
      size_t oldRaw = old - 40 + 4, record = (24 + oldRaw + 7) & ~(size_t)7;
      memset(data + *actual, 0, record); WPA_PUT_LE32(data + *actual, oldRaw);
      memcpy(data + *actual + 24, stale + 40, old - 40); *actual += record;
      memcpy(fake.apPreviousKey, fake.apClient.keys[4], 16);
      stopWpa(&fake.apClient); fake.apClientLive = false;
      uint8_t pmk[32]; memset(pmk, 0x11, sizeof(pmk));
      assert(!startWpa(&fake.apClient, &fake.apTarget, station, pmk, monotonicMs()));
      fake.apClientLive = true; fake.apPhase = 0; fake.apRound++;
      return 0;
    }
    if (fake.apCase == 15 && fake.apPhase == 4 && !fake.apRound && fake.apClient.pendingLength) {
      // Mistyped phone password: the station answers M1 by leaving, then rejoins.
      uint8_t goodbye[512];
      size_t n = managementFrame(goodbye, &fake.apTarget, station, 0xc0), raw = n - 40 + 4;
      *actual = (24 + raw + 7) & ~(size_t)7;
      memset(data, 0, *actual); WPA_PUT_LE32(data, raw); memcpy(data + 24, goodbye + 40, n - 40);
      stopWpa(&fake.apClient);
      uint8_t pmk[32]; memset(pmk, 0x11, sizeof(pmk));
      assert(!startWpa(&fake.apClient, &fake.apTarget, station, pmk, monotonicMs()));
      fake.apPhase = 0; fake.apRound++;
      return 0;
    }
    if (fake.apCase == 13 && fake.apPhase == 9) {
      stopWpa(&fake.apClient); fake.apClientLive = false;
      interrupted = 1; return LIBUSB_ERROR_TIMEOUT;
    }
    if (fake.apCase == 9 && fake.apPhase == 8) {
      stopWpa(&fake.apClient); fake.apClientLive = false;
      return LIBUSB_ERROR_NO_DEVICE;
    }
    if (fake.apCase == 2 || fake.apCase == 3) {
      stopWpa(&fake.apClient); fake.apClientLive = false;
      if (fake.apCase == 3) interrupted = 1;
      return fake.apCase == 2 ? LIBUSB_ERROR_NO_DEVICE : LIBUSB_ERROR_TIMEOUT;
    }
    uint8_t packet[4096]; size_t size;
    if (fake.apPhase == 0 || fake.apPhase == 2) {
      size = managementFrame(packet, &fake.apTarget, station, fake.apPhase == 0 ? 0xb0 : 0);
      if (fake.apPhase == 0) {
        // Optional authentication IE: same extra length observed from the real iPhone.
        memset(packet + size, 0, 25);
        packet[size] = 221; packet[size + 1] = 23;
        size += 25;
      } else if (fake.apCase == 16 && !fake.apRound) {
        packet[size - 10] ^= 1; // Corrupt RSN pairwise cipher suite.
      }
      fake.apPhase++;
    } else if (fake.apPhase >= 5) {
      uint8_t payload[336]; size_t payloadLength;
      const struct DhcpLease lease = {.address=0xc0a84d02, .server=0xc0a84d01};
      if (fake.apCase == 15 || fake.apCase == 19) {
        const uint8_t native[6] = {2,0,0,0,0,9};
        arpPacket(payload, 1, station, lease.address, native, lease.server);
        payloadLength = 36;
      } else if (fake.apPhase < 7)
        payloadLength = dhcpPacket(payload, station, 42, fake.apPhase == 5 ? 1 : 3, &lease);
      else {
        assert(fake.apPhase == 7 || (fake.apCase == 13 && fake.apPhase == 8));
        if (fake.apCase == 8 || fake.apCase == 9) {
          payloadLength = dhcpPacket(payload, station, 43, fake.apCase == 8 ? 3 : 7, &lease);
          if (fake.apCase == 8) {
            payload[36 + 242] = 4; WPA_PUT_BE16(payload + 34, 0); // DECLINE.
          }
        } else {
          arpPacket(payload, 1, station, lease.address, fake.apTarget.bssid, lease.server);
          payloadLength = 36;
        }
      }
      const uint8_t native[6] = {2,0,0,0,0,9};
      size = ccmpEncrypt(&fake.apClient, (fake.apCase == 15 || fake.apCase == 19) ? native : fake.apTarget.bssid,
                         payload, payloadLength, -1, packet);
    } else {
      assert(fake.apPhase == 4 && fake.apClient.pendingLength);
      size = fake.apClient.pendingLength;
      memcpy(packet, fake.apClient.pending, size); fake.apClient.pendingLength = 0;
    }
    assert(size >= 40);
    size_t rawLength = size - 40 + 4;
    *actual = (int)((24 + rawLength + 7) & ~(size_t)7);
    memset(data, 0, *actual); WPA_PUT_LE32(data, rawLength);
    memcpy(data + 24, packet + 40, size - 40);
    if (fake.apPhase == 7 && (fake.apCase == 11 || fake.apCase == 12)) {
      uint8_t arp[36];
      arpPacket(arp, 1, station, 0xc0a84d02, fake.apTarget.bssid, 0xc0a84d01);
      size_t second = fake.apCase == 12 ? managementFrame(packet, &fake.apTarget, station, 0xc0) :
        ccmpEncrypt(&fake.apClient, fake.apTarget.bssid, arp, sizeof(arp), -1, packet);
      size_t raw = second - 40 + 4, record = (24 + raw + 7) & ~(size_t)7;
      uint8_t *extra = data + *actual;
      memset(extra, 0, record); WPA_PUT_LE32(extra, raw);
      memcpy(extra + 24, packet + 40, second - 40); *actual += record;
      // First response moves to phase8; any second TX fails the phase guard.
    }
    if (fake.apCase == 17 && fake.apPhase == 4 && !fake.apM2Sent) {
      fake.apM2Sent = true;
      uint8_t probe[26] = {0x40};
      memset(probe + 4, 255, 6); memcpy(probe + 10, station, 6); memset(probe + 16, 255, 6);
      size_t raw = sizeof(probe) + 4, record = (24 + raw + 7) & ~(size_t)7;
      uint8_t *extra = data + *actual;
      memset(extra, 0, record); WPA_PUT_LE32(extra, raw);
      memcpy(extra + 24, probe, sizeof(probe)); *actual += record;
    }
    if (fake.apPhase == 7 && fake.apCase == 8) {
      stopWpa(&fake.apClient); fake.apClientLive = false;
    }
    if (fake.apPhase == 7 && fake.apCase == 9) {
      uint8_t arp[36];
      arpPacket(arp, 1, station, 0xc0a84d02, fake.apTarget.bssid, 0xc0a84d01);
      size_t late = ccmpEncrypt(&fake.apClient, fake.apTarget.bssid, arp, sizeof(arp), -1, packet);
      size_t raw = late - 40 + 4, record = (24 + raw + 7) & ~(size_t)7;
      uint8_t *extra = data + *actual;
      memset(extra, 0, record); WPA_PUT_LE32(extra, raw);
      memcpy(extra + 24, packet + 40, late - 40); *actual += record;
      fake.apPhase = 8; // Any response to RELEASE or subsequent ARP is an error.
    }
    if (fake.apPhase == 4 && fake.apClient.state == WPA_COMPLETED) {
      fake.apClientComplete = true;
      if (fake.apCase == 5) {
        size_t goodbye = managementFrame(packet, &fake.apTarget, station, 0xc0);
        uint8_t *extra = data + *actual;
        memset(extra, 0, 56); WPA_PUT_LE32(extra, goodbye - 40 + 4);
        memcpy(extra + 24, packet + 40, goodbye - 40); *actual += 56;
      }
      if (fake.apCase == 7) {
        uint8_t arp[36];
        arpPacket(arp, 1, station, 0xc0a84d02, fake.apTarget.bssid, 0xc0a84d01);
        size_t early = ccmpEncrypt(&fake.apClient, fake.apTarget.bssid, arp, sizeof(arp), -1, packet);
        size_t raw = early - 40 + 4, record = (24 + raw + 7) & ~(size_t)7;
        uint8_t *extra = data + *actual;
        memset(extra, 0, record); WPA_PUT_LE32(extra, raw);
        memcpy(extra + 24, packet + 40, early - 40); *actual += record;
        // Any response before DHCP would fail the phase5 DHCP decoder above.
      }
      if (fake.apCase == 5) { stopWpa(&fake.apClient); fake.apClientLive = false; }
      else fake.apPhase = 5;
    }
    return 0;
  }
  if (fake.beaconCase) {
    assert(!usb && endpoint == 0x05 && data && length > 40 && timeout == 1000);
    assert(fake.registers[0x522] == 0xff && !(fake.registers[0x550] & 8));
    assert((fake.registers[0x101] & 1) && (fake.registers[0x550] & 16));
    assert(!(WPA_GET_LE32(fake.registers + 0x208) & 0x10000));
    assert(WPA_GET_LE32(data) == ((unsigned)length - 40 | 40u << 16 | 1u << 26));
    assert(WPA_GET_LE32(data + 4) == 16u << 8 && data[40] == 0x80);
    for (unsigned i = 8; i < 40; i++)
      if (i != 28 && i != 29 && i != 36) assert(data[i] == 0); // Only checksum and W9 TIM_EN/TIM_OFFSET may be nonzero.
    assert((data[36] & 0x80) && (data[36] & 0x7f) >= 12);
    uint16_t checksum = 0;
    for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(data + i);
    assert(!checksum);
    fake.tx++;
    *actual = length - (fake.beaconCase == 2);
    if (fake.beaconCase == 3) return LIBUSB_ERROR_NO_DEVICE;
    if (fake.beaconCase == 4) interrupted = 1;
    if (fake.beaconCase != 5) fake.registers[0x20a] |= 1;
    return 0;
  }
  if (fake.ftCase) {
    assert(!usb && data && length > 0 && timeout);
    uint8_t ftRsnR0[64], ftRsnR1[64];
    size_t ftRsnR0Len = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, fake.ftPmkR0Name, false,
                                     ftRsnR0, NULL, NULL);
    size_t ftRsnR1Len = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, fake.ftPmkR1Name, false,
                                     ftRsnR1, NULL, NULL);
    if (fake.ftPhase == 0) {
      assert(endpoint == 0x09 && data[40] == 0xb0 &&
             WPA_GET_LE16(data + 40 + 24) == WLAN_AUTH_FT &&
             WPA_GET_LE16(data + 40 + 26) == 1);
      struct FtParsedIes parsed;
      assert(ftParseFtie(data + 40 + 30, length - 40 - 30, WPA_KEY_MGMT_FT_PSK, &parsed) == 1);
      assert(parsed.mdie.present && !memcmp(parsed.mdie.mdid, fake.ftMdid, 2));
      assert(parsed.hasRsnPmkid && !memcmp(parsed.rsnPmkid, fake.ftPmkR0Name, 16));
      assert(parsed.r0khIdLen == fake.ftR0khIdLen &&
             !memcmp(parsed.r0khId, fake.ftR0khId, fake.ftR0khIdLen));
      memcpy(fake.ftSnonce, parsed.snonce, 32);
      fake.tx++; fake.ftPhase = 1; *actual = length; return 0;
    }
    if (fake.ftPhase == 1) {
      assert(endpoint == 0x84);
      uint8_t resp[512] = {0};
      resp[0] = 0xb0;
      memcpy(resp + 4, fake.ftOwn, 6);
      memcpy(resp + 10, fake.ftAp2, 6);
      memcpy(resp + 16, fake.ftAp2, 6);
      WPA_PUT_LE16(resp + 24, WLAN_AUTH_FT);
      WPA_PUT_LE16(resp + 26, 2);
      WPA_PUT_LE16(resp + 28, fake.ftCase == 2 ? 1 : WLAN_STATUS_SUCCESS);
      size_t rp = 30;
      if (fake.ftCase != 2) {
        memcpy(resp + rp, ftRsnR0, ftRsnR0Len); rp += ftRsnR0Len;
        rp += ftAppendMdie(resp + rp, sizeof(resp) - rp, fake.ftMdid, 0);
        rp += ftTestBuildFtieIe(resp + rp, 0, NULL, fake.ftAnonce, fake.ftSnonce,
                                fake.ftR1kh2, fake.ftR0khId, fake.ftR0khIdLen,
                                NULL, 0, NULL, 0);
      }
      WPA_PUT_LE32(resp + rp, (uint32_t)crc32(0, resp, (uInt)rp));
      rp += 4;
      memset(data, 0, 24 + rp); WPA_PUT_LE32(data, rp); memcpy(data + 24, resp, rp);
      *actual = 24 + (int)rp; fake.ftPhase = 2; return 0;
    }
    if (fake.ftPhase == 2 && (fake.ftCase == 1 || fake.ftCase == 3)) {
      assert(endpoint == 0x09 && data[40] == 0x20 &&
             !memcmp(data + 40 + 28, fake.ftAp1, 6));
      assert(wpa_derive_pmk_r1(fake.ftPmkR0, 32, fake.ftPmkR0Name, fake.ftR1kh2,
                               fake.ftOwn, fake.ftPmkR1, fake.ftPmkR1Name) == 0);
      uint8_t ptkName[16];
      assert(wpa_pmk_r1_to_ptk(fake.ftPmkR1, 32, fake.ftSnonce, fake.ftAnonce,
                               fake.ftOwn, fake.ftAp2, fake.ftPmkR1Name,
                               &fake.ftApPtk, ptkName, WPA_KEY_MGMT_FT_PSK,
                               WPA_CIPHER_CCMP, 0) == 0);
      size_t ieOff = 40 + 34 + 2 + fake.ftAp2Beacon.ssidLength + 2 + fake.ftAp2Beacon.rateCount;
      struct FtParsedIes req;
      assert(ftParseFtie(data + ieOff, length - ieOff, WPA_KEY_MGMT_FT_PSK, &req) == 1);
      assert(req.hasRsnPmkid && !memcmp(req.rsnPmkid, fake.ftPmkR1Name, 16) && req.elemCount == 3);
      const uint8_t *reqMdie = data + ieOff + req.rsnLen;
      const uint8_t *reqFtie = reqMdie + FT_MDIE_TLV_LEN;
      uint8_t expMic[16];
      assert(wpa_ft_mic(WPA_KEY_MGMT_FT_PSK, fake.ftApPtk.kck, fake.ftApPtk.kck_len,
                        fake.ftOwn, fake.ftAp2, 5, reqMdie, FT_MDIE_TLV_LEN,
                        reqFtie, reqFtie[1] + 2, data + ieOff, req.rsnLen,
                        NULL, 0, NULL, 0, NULL, expMic) == 0);
      assert(!memcmp(expMic, req.mic, 16));
      fake.tx++; fake.ftPhase = 3; *actual = length; return 0;
    }
    if (fake.ftPhase == 3 && (fake.ftCase == 1 || fake.ftCase == 3)) {
      assert(endpoint == 0x84);
      uint8_t resp[512] = {0};
      resp[0] = 0x30;
      memcpy(resp + 4, fake.ftOwn, 6);
      memcpy(resp + 10, fake.ftAp2, 6);
      memcpy(resp + 16, fake.ftAp2, 6);
      WPA_PUT_LE16(resp + 26, fake.ftCase == 3 ? 1 : WLAN_STATUS_SUCCESS);
      WPA_PUT_LE16(resp + 28, fake.ftCase == 3 ? 0 : 0xc007);
      size_t rp = 30;
      if (fake.ftCase == 1) {
        uint8_t gtkSub[11 + 24] = {1, 0, 16, 0};
        assert(aes_wrap(fake.ftApPtk.kek, fake.ftApPtk.kek_len, 2, fake.ftGtk, gtkSub + 11) == 0);
        memcpy(resp + rp, ftRsnR1, ftRsnR1Len); rp += ftRsnR1Len;
        uint8_t *rrMdie = resp + rp;
        rp += ftAppendMdie(resp + rp, sizeof(resp) - rp, fake.ftMdid, 0);
        uint8_t *rrFtie = resp + rp;
        size_t rrFtieLen = ftTestBuildFtieIe(resp + rp, 3, NULL, fake.ftAnonce, fake.ftSnonce,
                                             fake.ftR1kh2, fake.ftR0khId, fake.ftR0khIdLen,
                                             gtkSub, sizeof(gtkSub), NULL, 0);
        rp += rrFtieLen;
        assert(wpa_ft_mic(WPA_KEY_MGMT_FT_PSK, fake.ftApPtk.kck, fake.ftApPtk.kck_len,
                          fake.ftOwn, fake.ftAp2, 6, rrMdie, FT_MDIE_TLV_LEN,
                          rrFtie, rrFtieLen, resp + 30, ftRsnR1Len,
                          NULL, 0, NULL, 0, NULL, rrFtie + 4) == 0);
        memset(&fake.ftApSession, 0, sizeof(fake.ftApSession));
        fake.ftApSession.ap = &fake.ftAp2Beacon;
        memcpy(fake.ftApSession.own, fake.ftOwn, 6);
        memcpy(fake.ftApSession.keys[4], fake.ftApPtk.tk, 16);
        fake.ftApSession.keyCipher[4] = WPA_CIPHER_CCMP;
        fake.ftApSession.keySet[4] = true;
        fake.ftApSession.state = WPA_COMPLETED;
      }
      WPA_PUT_LE32(resp + rp, (uint32_t)crc32(0, resp, (uInt)rp));
      rp += 4;
      memset(data, 0, 24 + rp); WPA_PUT_LE32(data, rp); memcpy(data + 24, resp, rp);
      *actual = 24 + (int)rp; fake.ftPhase = 4; return 0;
    }
    if (fake.ftCase == 1 && fake.ftPhase == 4) {
      // Must go straight to encrypted CCMP data (ep 0x08), zero 4-way EAPOL frames!
      assert(endpoint == 0x08 && length > 40 + 44 && (data[40] == 0x08 || data[40] == 0x88) &&
             (data[41] & 0x47) == 0x41);
      const uint8_t *mpdu = data + 40;
      size_t mlen = length - 40, hdr = dataHeaderLength(mpdu, mlen);
      assert(hdr && mlen > hdr + 16 && !memcmp(mpdu + 4, fake.ftAp2, 6) &&
             !memcmp(mpdu + 10, fake.ftOwn, 6));
      const uint8_t *iv = mpdu + hdr;
      assert(!iv[2] && iv[3] == 0x20);
      uint64_t pn = iv[0] | (uint64_t)iv[1] << 8;
      for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
      uint8_t aad[24], nonce[13], tag[8], plain[4096];
      size_t aadLen = ccmpHeader(mpdu, mlen, pn, aad, nonce);
      assert(aadLen);
      size_t plen = mlen - hdr - 16;
      memcpy(tag, mpdu + mlen - 8, 8);
      assert(ccm(false, fake.ftApPtk.tk, nonce, aad, aadLen,
                 mpdu + hdr + 8, plen, plain, tag) == 0);
      assert(plen >= 36 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x08\x00", 8));
      assert(activeFtCache.valid && !memcmp(activeFtCache.currentAp, fake.ftAp2, 6) &&
             !activeFtCache.ptkValid);
      fake.ftDataOk = true;
      fake.tx++; fake.ftPhase = 5; *actual = length; return 0;
    }
    if (fake.ftCase == 1 && fake.ftPhase == 5) {
      if (endpoint == 0x09 && data[40] == 0xc0) return LIBUSB_ERROR_NO_DEVICE;
      assert(endpoint == 0x84);
      return LIBUSB_ERROR_NO_DEVICE;
    }
    // Fallback path for ftCase 2 (Auth rejected) and ftCase 3 (Reassoc rejected).
    unsigned fbStep = fake.ftCase == 2 ? fake.ftPhase - 2 : fake.ftPhase - 4;
    if (fbStep == 0) {
      assert(endpoint == 0x09 && data[40] == 0xb0 &&
             WPA_GET_LE16(data + 40 + 24) == 0 && WPA_GET_LE16(data + 40 + 26) == 1);
      assert(!activeFtCache.ptkValid);
      fake.ftFallbackAuthSeen = true;
      fake.tx++; fake.ftPhase++; *actual = length; return 0;
    }
    if (fbStep == 1) {
      assert(endpoint == 0x84);
      uint8_t resp[64] = {0};
      resp[0] = 0xb0;
      memcpy(resp + 4, fake.ftOwn, 6);
      memcpy(resp + 10, fake.ftAp2, 6);
      memcpy(resp + 16, fake.ftAp2, 6);
      WPA_PUT_LE16(resp + 26, 2);
      size_t rp = 30;
      WPA_PUT_LE32(resp + rp, (uint32_t)crc32(0, resp, (uInt)rp)); rp += 4;
      memset(data, 0, 24 + rp); WPA_PUT_LE32(data, rp); memcpy(data + 24, resp, rp);
      *actual = 24 + (int)rp; fake.ftPhase++; return 0;
    }
    if (fbStep == 2) {
      assert(endpoint == 0x09 && data[40] == 0x00);
      fake.ftFallbackAssocSeen = true;
      fake.tx++; fake.ftPhase++; *actual = length; return 0;
    }
    if (fbStep == 3) {
      assert(endpoint == 0x84);
      uint8_t resp[256] = {0};
      resp[0] = 0x10;
      memcpy(resp + 4, fake.ftOwn, 6);
      memcpy(resp + 10, fake.ftAp2, 6);
      memcpy(resp + 16, fake.ftAp2, 6);
      WPA_PUT_LE16(resp + 28, 0xc009);
      size_t rp = 30;
      uint8_t z[32] = {0};
      size_t rsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, NULL, false, resp + rp, NULL, NULL);
      rp += rsnLen;
      rp += ftAppendMdie(resp + rp, sizeof(resp) - rp, fake.ftMdid, 0);
      rp += ftTestBuildFtieIe(resp + rp, 0, NULL, z, z, fake.ftR1kh2,
                              fake.ftR0khId, fake.ftR0khIdLen, NULL, 0, NULL, 0);
      WPA_PUT_LE32(resp + rp, (uint32_t)crc32(0, resp, (uInt)rp)); rp += 4;
      memset(data, 0, 24 + rp); WPA_PUT_LE32(data, rp); memcpy(data + 24, resp, rp);
      *actual = 24 + (int)rp; fake.ftPhase++; return 0;
    }
    assert(endpoint == 0x09 && data[40] == 0xc0);
    fake.tx++; *actual = length; return 0;
  }
  if (fake.joinCase) { // Open AP answers for authentication, then WMM/HT association.
    assert(!usb && data && length > 0 && timeout);
    if (endpoint == 0x09) {
      const uint8_t subtypes[] = {0xb0, 0, 0xc0};
      assert(fake.tx < 3 && data[40] == subtypes[fake.tx++]);
      *actual = length; return 0;
    }
    assert(endpoint == 0x84 && (fake.tx == 1 || fake.tx == 2));
    static const uint8_t elements[] = {
      221,24,0,0x50,0xf2,2,1,1,0,0, 3,0xa4,0,0, 0x27,0xa4,0,0, 0x42,0x43,0x5e,0, 0x62,0x32,0x2f,0,
      45,26,0,0,0,255, [54]=61,22, [77]=0};
    uint8_t vht[] = {191,12,0x20,0,0,0,0xea,0xff,0,0,0xea,0xff,0,0, 192,5,1,fake.joinHt[1] < 149 ? 42 : 155,0,0xfc,0xff};
    size_t size = fake.tx == 1 ? 34 : 30 + sizeof(elements) + (fake.joinVht ? sizeof(vht) : 0) + 4;
    memset(data, 0, 24 + size); WPA_PUT_LE32(data, size);
    uint8_t *frame = data + 24;
    memcpy(frame + 4, (uint8_t[]){2,0,0,0,0,1, 2,0,0,0,0,2, 2,0,0,0,0,2}, 18);
    if (fake.tx == 1) { frame[0] = 0xb0; frame[26] = 2; }
    else {
      frame[0] = 0x10; frame[28] = 1; memcpy(frame + 30, elements, sizeof(elements));
      frame[58] = fake.joinHt[0]; memcpy(frame + 86, fake.joinHt + 1, 3);
      if (fake.joinVht) memcpy(frame + 30 + sizeof(elements), vht, sizeof(vht));
    }
    *actual = 24 + (int)size; return 0;
  }
  if (fake.injectionCase) {
    assert(!usb && data && length > 0 && timeout);
    *actual = 0;
    if (endpoint == 0x09) {
      fake.tx++;
      if (fake.injectionCase == 11) {
        assert(length >= 50 && !(WPA_GET_LE32(data + 8) & (1u << 19)) && data[24] == 0);
      } else {
        assert(length == 70 && data[64] == 0xa5 && data[24] == fake.tx * 4);
      }
      fake.injectionToken = data[24];
      *actual = length - (fake.injectionCase == 5);
      return fake.injectionCase == 6 ? LIBUSB_ERROR_NO_DEVICE : 0;
    }
    assert(endpoint == 0x84 && timeout <= 100);
    fake.rx++;
    if (fake.injectionCase == 10) usleep(2100000); // Final read returned after its deadline.
    if (fake.injectionCase == 7) { interrupted = 1; return 0; }
    if (fake.injectionCase == 8) { *actual = length + 1; return 0; }
    if (fake.injectionCase == 4) { usleep(timeout * 1000); return LIBUSB_ERROR_TIMEOUT; }
    memset(data, 0, 40); WPA_PUT_LE32(data, fake.injectionCase == 3 ? 8 : 9);
    WPA_PUT_LE32(data + 8, 0x10000000); data[24] = 3;
    data[26] = fake.injectionCase == 2 || (fake.injectionCase == 9 && fake.tx == 2) ? 0x40 : 0;
    data[32] = fake.rx & 1 ? (fake.injectionToken == 4 ? 8 : 4) : fake.injectionToken;
    if (fake.injectionCase == 10) data[32] = fake.injectionToken;
    *actual = 40;
    return fake.injectionCase == 10 ? LIBUSB_ERROR_TIMEOUT : 0;
  }
  assert(!usb && fake.negotiating && data && length > 0 && timeout);
  *actual = 0;
  if (fake.established) {
    if (endpoint == 0x08 && data[40] == 0xd0) { // Never answered here: data must stay unaggregated.
      assert(fake.negotiating->ap->htFirmware && length == 73 && data[65] == 0 && ++fake.txAsked <= 3);
      *actual = length; return 0;
    }
    if (endpoint == 0x08) { // One or more MPDUs packed into a USB TX aggregate (byte 31 = count).
      unsigned count = data[31] ? data[31] : 1;
      assert(count >= 1 && count <= TX_AGG_MAX_NUM);
      size_t offset = 0;
      for (unsigned sub = 0; sub < count; sub++) {
        const uint8_t *pkt = data + offset;
        size_t pktLength = 40 + WPA_GET_LE16(pkt);
        assert(offset + pktLength <= (size_t)length);
        fake.tx++;
        assert(fake.negotiating->state == WPA_COMPLETED);
        bool qos = fake.negotiating->ap->qosEnabled;
        if (fake.negotiating->ap->htFirmware) {
          assert(WPA_GET_LE32(pkt + 20) == 0x20 && !WPA_GET_LE32(pkt + 8) &&
                 !WPA_GET_LE32(pkt + 12));
        }
        if (fake.configured) {
          bool arp = fake.localPeer && fake.tx == 5;
          unsigned payloadLength = arp ? 36 : 65;
          bool second = fake.general && !fake.localPeer && fake.tx == 6;
          bool group = fake.general && !fake.localPeer && fake.tx == 7;
          bool broadcast = fake.general && !fake.localPeer && fake.tx >= 8 && fake.tx <= 9;
          assert(fake.paused && fake.resume && (broadcast || group || second || fake.tx == (fake.localPeer && !arp ? 6u : 5u)) &&
                 pktLength == (size_t)(40 + (qos ? 26 : 24) + 16 + payloadLength));
          uint8_t aad[24], nonce[13], tag[8], plain[65];
          size_t a = ccmpHeader(pkt + 40, qos ? 26 : 24, fake.tx, aad, nonce);
          memcpy(tag, pkt + pktLength - 8, 8);
          assert(a && ccm(false, fake.negotiating->keys[4], nonce, aad, a,
            pkt + (qos ? 74 : 72), payloadLength, plain, tag) == 0);
          if (arp) assert(WPA_GET_BE16(plain + 14) == 1 && WPA_GET_BE32(plain + 32) == 0x0a000003);
          else {
            assert(!memcmp(plain, broadcast ? fake.broadcast[fake.tx - 8] :
              group ? fake.multicast : second ? fake.second : fake.expected, 65));
            const uint8_t *destination = broadcast ? (uint8_t[]){255,255,255,255,255,255} :
              group ? (uint8_t[]){1,0,0x5e,0,0,0xfb} :
              (uint8_t[]){2,0,0,0,0,fake.localPeer ? 3 : 1};
            assert(!memcmp(pkt + 56, destination, 6));
          }
        } else assert(fake.tx <= 4 && pktLength == (size_t)(qos ? 118 : 116));
        offset = (offset + pktLength + 7) & ~(size_t)7;
      }
      if (count > 1) fake.txAggregates++;
      *actual = length;
      return 0;
    }
    assert(endpoint == 0x84); fake.rx++;
    if (fake.configured) {
      if (fake.paused) {
        if (fake.general && !fake.localPeer && fake.tx == 9 && fake.returned < 6) {
          uint8_t frame[4096];
          bool group = fake.returned >= 2;
          size_t size = wpaFixtureFrame(fake.negotiating, group ? 1 : 4, 2 + fake.returned,
            fake.inbound[fake.returned], 65, frame);
          if (group) {
            uint8_t aad[24], nonce[13];
            if (fake.returned == 2) memcpy(frame + 4, (uint8_t[]){1,0,0x5e,0,0,0xfb}, 6);
            size_t a = ccmpHeader(frame, 24, 2 + fake.returned, aad, nonce);
            assert(a && !ccm(true, fake.negotiating->keys[1], nonce, aad, a,
              fake.inbound[fake.returned], 65, frame + 32, frame + 97));
          }
          assert(size && size + 24 <= (size_t)length);
          memset(data, 0, 24); WPA_PUT_LE32(data, size);
          memcpy(data + 24, frame, size); *actual = (int)size + 24;
          fake.returned++; return 0;
        }
        if (fake.localPeer && fake.resume && fake.tx == 4) return LIBUSB_ERROR_TIMEOUT;
        if (fake.localPeer && fake.resume && fake.tx == 5 && !fake.localReply) {
          uint8_t arp[36], frame[4096], aad[24], nonce[13];
          const uint8_t peer[6] = {2,0,0,0,0,3};
          arpPacket(arp, 2, peer, 0x0a000003, fake.negotiating->own, 0x0a000002);
          size_t size = wpaFixtureFrame(fake.negotiating, 4, 2, arp, sizeof(arp), frame);
          memcpy(frame + 16, peer, 6);
          size_t a = ccmpHeader(frame, 24, 2, aad, nonce);
          assert(size && a && !ccm(true, fake.negotiating->keys[4], nonce, aad, a,
                                  arp, sizeof(arp), frame + 32, frame + 68));
          memset(data, 0, 24); WPA_PUT_LE32(data, size);
          memcpy(data + 24, frame, size); *actual = (int)size + 24;
          fake.localReply = true; return 0;
        }
        return LIBUSB_ERROR_NO_DEVICE;
      }
      uint8_t queued[61];
      assert(fake.negotiating->state == WPA_4WAY_HANDSHAKE &&
             fake.heartbeats == 1 && fake.tx == 4 &&
             recv(fake.appFd, queued, sizeof(queued), MSG_PEEK | MSG_DONTWAIT) == sizeof(queued));
      if (fake.tunnelCase == TUNNEL_CANCEL) { // The queued host packet must not spin a paused loop.
        if (!fake.idlePasses++) fake.idleStart = monotonicMs();
        if (fake.idlePasses <= 3) return LIBUSB_ERROR_TIMEOUT;
        assert(monotonicMs() - fake.idleStart >= 250);
      }
      assert(WPA_GET_BE32(queued) == AF_INET && !memcmp(queued + 4, fake.expected + 8, 57));
      fake.paused = true;
      if (fake.tunnelCase == TUNNEL_EXPIRE) {
        uint64_t now = monotonicMs();
        assert(now != UINT64_MAX && now >= 120000);
        fake.lease->start = now - 120000;
        return LIBUSB_ERROR_TIMEOUT;
      }
      if (fake.tunnelCase == TUNNEL_CANCEL) {
        interruptTest(SIGINT);
        return LIBUSB_ERROR_TIMEOUT;
      }
      if (fake.tunnelCase == TUNNEL_TIMEOUT) {
        wpaHandshakeTimeout(fake.negotiating, NULL);
        return LIBUSB_ERROR_TIMEOUT;
      }
      if (!fake.resume) return LIBUSB_ERROR_NO_DEVICE;
      wpaState(fake.negotiating, WPA_COMPLETED);
      return LIBUSB_ERROR_TIMEOUT;
    }
    if (fake.tx == 4) {
      uint8_t arp[36], frame[4096];
      arpPacket(arp, 2, fake.negotiating->ap->bssid, 0x0a000001,
                fake.negotiating->own, 0x0a000002);
      size_t size = wpaFixtureFrame(fake.negotiating, 4, 1, arp, sizeof(arp), frame);
      assert(size && length >= (int)(size + 24));
      memset(data, 0, 24); WPA_PUT_LE32(data, size);
      memcpy(data + 24, frame, size); *actual = (int)size + 24;
      return 0;
    }
    usleep(10000); // Bounded fake RX wait while real probe-spacing time advances.
    return LIBUSB_ERROR_TIMEOUT;
  }
  if (endpoint == 0x84) {
    fake.rx++;
    if (fake.resume) {
      wpaState(fake.negotiating, WPA_COMPLETED);
      return LIBUSB_ERROR_TIMEOUT;
    }
  } else {
    assert(endpoint == 0x08);
    fake.tx++;
  }
  return LIBUSB_ERROR_NO_DEVICE; // End after the observed RX or resumed TX.
}

// Async reads drive the synchronous fake in lockstep: one attempt per event call.
// fake.ring instead scripts them: each event call runs the steps up to a space.
int LIBUSB_CALL libusb_submit_transfer(struct libusb_transfer *t) {
  assert(t->endpoint == 0x84 && !t->timeout && flyingCount < COUNT(flying));
  if (++fake.submits == fake.submitFailAt || fake.unplugged) return LIBUSB_ERROR_OTHER;
  flying[flyingCount++] = t; return 0;
}
int LIBUSB_CALL libusb_cancel_transfer(struct libusb_transfer *t) {
  for (unsigned i = 0; i < flyingCount; i++) if (flying[i] == t) { asyncCancels++; return 0; }
  return LIBUSB_ERROR_NOT_FOUND;
}
static void finishRead(enum libusb_transfer_status status, int actual) {
  assert(flyingCount);
  struct libusb_transfer *t = flying[0];
  memmove(flying, flying + 1, --flyingCount * sizeof(*flying));
  t->status = status; t->actual_length = actual; t->callback(t);
}
static void abortPipe(void) { // Darwin aborts every read, also on removal.
  asyncCancels = 0;
  while (flyingCount) finishRead(LIBUSB_TRANSFER_CANCELLED, 0);
}
static void ringFinish(char step) {
  if (step == 'U') { fake.unplugged = true; abortPipe(); return; }
  if (step == 'I') { interrupted = 1; return; }
  if (step == 'D') { // One management frame with a serial number.
    uint8_t *data = flying[0]->buffer;
    memset(data, 0, 56); WPA_PUT_LE32(data, 30); data[12] = 4; data[24] = 0x80;
    WPA_PUT_LE32(data + 48, fake.ringSerial++);
  }
  finishRead(step == 'D' ? LIBUSB_TRANSFER_COMPLETED : step == 'C' ? LIBUSB_TRANSFER_CANCELLED :
             LIBUSB_TRANSFER_ERROR, step == 'D' ? 56 : 0);
}
int LIBUSB_CALL libusb_handle_events_timeout_completed(libusb_context *ctx, struct timeval *tv, int *completed) {
  assert(!ctx && !completed);
  if (fake.cancelStuck) { usleep((useconds_t)tv->tv_usec); return 0; }
  if (asyncCancels) { abortPipe(); return 0; }
  assert(!tv->tv_sec && !tv->tv_usec);
  if (fake.ring) {
    while (*fake.ring) { char step = *fake.ring++; if (step == ' ') break; ringFinish(step); }
    return 0;
  }
  assert(flyingCount);
  struct libusb_transfer *t = flying[0]; int actual = 0;
  int result = libusb_bulk_transfer(t->dev_handle, t->endpoint, t->buffer, t->length, &actual, 100);
  if (result == LIBUSB_ERROR_NO_DEVICE) { fake.unplugged = true; abortPipe(); }
  else if (result != LIBUSB_ERROR_TIMEOUT || actual)
    finishRead(result ? LIBUSB_TRANSFER_ERROR : LIBUSB_TRANSFER_COMPLETED, actual);
  return 0;
}
const struct libusb_pollfd **LIBUSB_CALL libusb_get_pollfds(libusb_context *ctx) {
  assert(!ctx);
  static int ready[2] = {-1,-1};
  static struct libusb_pollfd watched[2]; static const struct libusb_pollfd *fds[3];
  if (ready[0] < 0) assert(!pipe(ready) && write(ready[1], "", 1) == 1 && !pipe(quietEvents) && !pipe(benchEvents));
  bool quiet = fake.established || fake.ring; // Otherwise lockstep: always readable.
  watched[0] = (struct libusb_pollfd){.fd=fake.benchSocket ? benchEvents[0] : quiet ? quietEvents[0] : ready[0], .events=POLLIN};
  watched[1] = (struct libusb_pollfd){.fd=fake.benchSocket, .events=POLLIN};
  fds[0] = &watched[0]; fds[1] = fake.benchSocket > 0 ? &watched[1] : NULL;
  return fds;
}
void LIBUSB_CALL libusb_free_pollfds(const struct libusb_pollfd **fds) { (void)fds; }

ssize_t LIBUSB_CALL libusb_get_device_list(libusb_context *ctx, libusb_device ***out) {
  assert(!ctx && !fake.listLive);
  fake.lists++;
  if (fake.listDelay) usleep(fake.listDelay);
  if (fake.listError) return fake.listError;
  *out = list; fake.listLive = true;
  if (fake.cancel) interrupted = 1;
  if (fake.absent) { fake.absent--; return 0; }
  return fake.count;
}

void LIBUSB_CALL libusb_free_device_list(libusb_device **devices, int unref) {
  assert(devices == list && unref == 1 && fake.listLive);
  fake.frees++; fake.listLive = false;
}

int LIBUSB_CALL libusb_get_device_descriptor(libusb_device *device,
                                            struct libusb_device_descriptor *out) {
  assert(fake.listLive);
  if (fake.descriptorError) return fake.descriptorError;
  *out = (struct libusb_device_descriptor){
    .idVendor=(fake.targets & (1u << device->index)) ? 0x2357 : 1, .idProduct=0x0120};
  return 0;
}

int LIBUSB_CALL libusb_open(libusb_device *device, libusb_device_handle **out) {
  assert(fake.listLive && !handle.live && (fake.targets & (1u << device->index)));
  fake.opens++;
  if (fake.openError) return fake.openError;
  handle = (struct libusb_device_handle){.live=true}; *out = &handle;
  return 0;
}

int LIBUSB_CALL libusb_claim_interface(libusb_device_handle *usb, int number) {
  assert(usb == &handle && handle.live && !handle.claimed && number == 0);
  fake.claims++;
  if (fake.claimGone) { fake.claimGone--; return LIBUSB_ERROR_NO_DEVICE; }
  if (fake.claimError) return fake.claimError;
  handle.claimed = true;
  return 0;
}

int LIBUSB_CALL libusb_release_interface(libusb_device_handle *usb, int number) {
  assert(usb == &handle && handle.live && handle.claimed && number == 0);
  handle.claimed = false;
  return 0;
}

void LIBUSB_CALL libusb_close(libusb_device_handle *usb) {
  assert(usb == &handle && handle.live && !handle.claimed);
  handle.live = false; fake.closes++;
}

int LIBUSB_CALL libusb_control_transfer(libusb_device_handle *usb, uint8_t type,
  uint8_t request, uint16_t value, uint16_t index, unsigned char *data,
  uint16_t length, unsigned int timeout) {
  if (fake.apCase && value == 0x522 && !(type & LIBUSB_ENDPOINT_IN) && data[0] == 0xff)
    assert(!flyingCount); // Reads stop before beacon and queue teardown.
  if (fake.unplugged && !(fake.lastAnswers && fake.lastAnswers--))
    return fake.unplugError ? fake.unplugError : LIBUSB_ERROR_OTHER;
  if (fake.registerIo) {
    assert(!usb && length <= 4 && value + length <= sizeof(fake.registers));
    fake.controls++;
    if (fake.controlFailAt && fake.controls == fake.controlFailAt) return LIBUSB_ERROR_IO;
    if (value == 0x608 && fake.controls == fake.filterFailAt) return LIBUSB_ERROR_IO;
    if (type & LIBUSB_ENDPOINT_IN) {
      if (value == 0xd04 || value == 0xd08) {
        WPA_PUT_LE32(data, fake.rfRegisters[fake.registers[0x8b0]]);
      } else if (value == 0xd00) {
        fake.iqReads++;
        if (fake.iqReadError && fake.iqReads == 1) return fake.iqReadError;
        assert((fake.rfRegisters[0x18] & 0xc00) == (fake.iqWidth == 80 ? 0 : fake.iqWidth == 40 ? 0x400u : 0xc00u));
        uint32_t selector = WPA_GET_LE32(fake.registers + 0xcb8);
        bool receive = WPA_GET_LE32(fake.registers + 0xc88) == 0x02140119;
        bool failed = selector == 0 && fake.iqFailures[receive] && fake.iqFailures[receive]--;
        if (fake.iqWidth == 80 && !receive) { // VDF: tone bit 28 set, then clear, then the phase step between them.
          uint32_t tone = WPA_GET_LE32(fake.registers + 0xc80), phase = WPA_GET_LE32(fake.registers + 0xce8);
          static const uint32_t tones[] = {0x18008c38, 0x08008c38, 0x18008c20};
          unsigned shot = (fake.iqReads - 1) % 12 / 3; // Three shots of three reads, then one receive shot.
          assert(shot < 3 && tone == tones[shot] && WPA_GET_LE32(fake.registers + 0xc84) == (tone ^ 0x20000000) &&
                 (shot < 2 ? !(phase & 0x80000000) : phase == 0x80660000));
          if (selector == 0x04000000) { WPA_PUT_LE32(data, shot == 1 ? 10u << 16 : 0); return length; }
        }
        if (failed) fake.iqReads--; // The retry repeats this shot.
        WPA_PUT_LE32(data, failed ? (receive ? 0xc00 : 0x1400) : selector == 0 ? 0x400 :
          selector == 0x02000000 ? 512u << 16 : selector == 0x06000000 ? 511u << 16 :
          selector == 0x08000000 ? 0x7fbu << 16 : 0); // RX=(511,-5), tests signed packing.
      } else memcpy(data, fake.registers + value, length);
      if (value == 0x608 && fake.filterMismatch) data[0] ^= 4;
    } else {
      if (value == 0xc90 && !(WPA_GET_LE32(fake.registers + 0x82c) & 0x80000000)) {
        uint32_t wire = WPA_GET_LE32(data);
        fake.rfRegisters[(wire >> 20) & 255] = wire & 0xfffff;
        if (((wire >> 20) & 255) == 0x18 && fake.iqRestoreMismatch &&
            (fake.iqReads == (fake.iqWidth == 80 ? 36 : 18) || (fake.iqReadError && fake.iqReads)))
          fake.rfRegisters[0x18] ^= 1; // Write succeeded but restore did not stick.
      }
      memcpy(fake.registers + value, data, length);
      if (fake.joinCase && value >= 0x1d0 && value < 0x1e0) // Rate task clock on, beacon queue paused.
        assert((fake.registers[0x550] & 8) && (fake.registers[0x522] & 0x40));
      if ((fake.beaconCase || fake.apCase) && value == 0x208) fake.registers[0x20a] &= ~1u;
      // Accepted restore writes may still fail to stick on real hardware.
      if (fake.tx && ((fake.beaconCase == 11 && value == 0x550 && data[0] == 2) ||
                      (fake.beaconCase == 12 && value == 0x101 && data[0] == 0xa0)))
        fake.registers[value] ^= 1;
      if (value == 0xc10 && fake.iqRxWriteMismatch && fake.iqReads >= (fake.iqWidth == 80 ? 36 : 18))
        fake.registers[0xc10] ^= 1; // Accepted write, corrupted coefficient.
    }
    return length;
  }
  if (fake.rssiCommand) {
    assert(!usb);
    unsigned step = ++fake.controls;
    assert(step <= 4);
    if (step == fake.rssiFailAt) return LIBUSB_ERROR_IO;
    if (step == 1 || step == 4) {
      assert((type & LIBUSB_ENDPOINT_IN) && value == 0x1cc && length == 1);
      data[0] = 0;
    } else {
      assert(!(type & LIBUSB_ENDPOINT_IN) && length == 4);
      assert(value == (step == 2 ? 0x1f8 : 0x1d8));
      assert(WPA_GET_LE32(data) == (step == 2 ? 0 : 0x28000042));
    }
    return length;
  }
  if (fake.negotiating) {
    assert(!usb && value == 0x680 && length == 2);
    if (type & LIBUSB_ENDPOINT_IN) memset(data, 0, length);
    fake.controls++;
    return length;
  }
  assert(usb == &handle && handle.live);
  (void)type; (void)request; (void)value; (void)index; (void)data; (void)length; (void)timeout;
  // Disconnected at first cleanup step, different error at the next step.
  return ++fake.controls == 2 ? LIBUSB_ERROR_IO : LIBUSB_ERROR_NO_DEVICE;
}

static void reset(void) {
  assert(!handle.live && !fake.listLive && !flyingCount);
  memset(&fake, 0, sizeof(fake));
  fake.count = fake.targets = 1;
  largestPollTimeout = 0;
  interrupted = 0; removed = false;
  memset(&injection, 0, sizeof(injection));
}

static void finish(libusb_device_handle **usb) {
  assert(*usb == &handle && !fake.listLive);
  assert(libusb_release_interface(*usb, 0) == 0);
  libusb_close(*usb); *usb = NULL;
}

static unsigned ringSerial(const uint8_t *data, int received) {
  assert(received == 56);
  return WPA_GET_LE32(data + 48);
}

static void ringReset(const char *script) {
  reset(); fake.registerIo = true; fake.ring = script;
}

static void testRing(void) {
  uint8_t *data = NULL; int received, host[2];
  assert(!pipe(host));
  // Several slots complete together: order survives two trips around the ring.
  ringReset("");
  assert(!rxStart(NULL) && flyingCount == RX_SLOTS && !rxPending());
  for (unsigned i = 0; i < 35; i++) {
    unsigned submits = fake.submits;
    fake.ring = i == 0 ? "DDD" : i == 3 || i == 19 ? "DDDDDDDDDDDDDDDD" : "";
    assert(!rxRead(NULL, &data, &received, -1, -1, 100) && ringSerial(data, received) == i);
    assert(fake.submits == submits + (i > 0)); // The returned slot is still ours.
    if (i < 3) assert(rxPending() == (i < 2));
  }
  // An event handled inside another libusb call is returned without a wait.
  fake.ring = "D";
  struct timeval none = {0};
  assert(!libusb_handle_events_timeout_completed(NULL, &none, NULL) && rxPending());
  unsigned polls = fake.ringPolls;
  assert(!rxRead(NULL, &data, &received, -1, -1, 100) && ringSerial(data, received) == 35 && fake.ringPolls == polls);
  // Idle: a waiting host packet ends the wait, an unwatched one does not.
  assert(write(host[1], "", 1) == 1);
  for (unsigned watched = 0; watched < 3; watched++) {
    uint64_t start = monotonicMs();
    assert(rxRead(NULL, &data, &received, watched == 1 ? host[0] : -1, watched == 2 ? host[0] : -1, 100) ==
           LIBUSB_ERROR_TIMEOUT && !received);
    uint64_t elapsed = monotonicMs() - start;
    assert(watched ? elapsed < 90 : elapsed >= 95);
  }
  assert(!rxStop() && !flyingCount && !rxStop()); // Repeated stop is harmless.
  for (unsigned i = 0; i < RX_SLOTS; i++) assert(!rxRing[i].transfer && !rxRing[i].data[48]);
  close(host[0]); close(host[1]);
  puts("PASS: USB receive ring keeps order across batches, wakes for host packets and otherwise sleeps");

  removalGraceMs = 0; // Most cases below keep the adapter attached; do not wait each time.
  // Darwin reports removal as CANCELLED or ERROR: only a dead control pipe means unplug.
  const char *failures[] = {"D C", "D E", "D U", "DU"};
  for (unsigned i = 0; i < COUNT(failures); i++) {
    ringReset(failures[i]);
    assert(!rxStart(NULL) && !rxRead(NULL, &data, &received, -1, -1, 100));
    int expected = i < 2 ? LIBUSB_ERROR_IO : LIBUSB_ERROR_NO_DEVICE;
    assert(rxRead(NULL, &data, &received, -1, -1, 100) == expected);
    assert(afterCleanup(expected, rxStop()) == expected && !flyingCount);
  }
  ringReset("D"); fake.submitFailAt = RX_SLOTS + 1; // Resubmission fails, adapter still present.
  assert(!rxStart(NULL) && !rxRead(NULL, &data, &received, -1, -1, 100));
  assert(rxRead(NULL, &data, &received, -1, -1, 100) == LIBUSB_ERROR_OTHER && !rxStop() && !flyingCount);
  for (unsigned at = 1; at <= RX_SLOTS; at++) {
    ringReset(""); fake.submitFailAt = at;
    assert(rxStart(NULL) == LIBUSB_ERROR_OTHER && fake.submits == at && !flyingCount && !rxRing[0].transfer);
  }
  ringReset(""); fake.unplugged = true;
  assert(rxStart(NULL) == LIBUSB_ERROR_NO_DEVICE && !flyingCount);
  removalGraceMs = 100; // Seen on macOS: reads are cancelled while the control pipe still answers.
  ringReset("U"); fake.lastAnswers = 2;
  assert(!rxStart(NULL) && rxRead(NULL, &data, &received, -1, -1, 100) == LIBUSB_ERROR_NO_DEVICE);
  assert(afterCleanup(LIBUSB_ERROR_NO_DEVICE, rxStop()) == LIBUSB_ERROR_NO_DEVICE && !fake.lastAnswers);
  removalGraceMs = 0;
  puts("PASS: USB receive ring unplug mapping, failed resubmission and every partial start");

  // Unplug while idle, during an OUT frame or during its zero-length packet: teardown fails
  // with other codes, but the session must still wait for the adapter. A hung one must not.
  const int codes[] = {LIBUSB_ERROR_OTHER, LIBUSB_ERROR_IO, LIBUSB_ERROR_NO_DEVICE,
                       LIBUSB_ERROR_TIMEOUT, LIBUSB_ERROR_PIPE};
  uint8_t frame[512] = {0};
  for (unsigned failAt = 0; failAt < 3; failAt++) {
    for (unsigned i = 0; i < COUNT(codes); i++) {
      bool hung = i >= 3;
      ringReset("U"); fake.unplugError = codes[i]; fake.outError = LIBUSB_ERROR_IO; fake.outFailAt = failAt;
      assert(!rxStart(NULL));
      int result = failAt ? transmitFrame(NULL, 0x08, frame, sizeof(frame)) :
        rxRead(NULL, &data, &received, -1, -1, 100);
      assert(result == (hung ? LIBUSB_ERROR_IO : LIBUSB_ERROR_NO_DEVICE) && fake.tx == failAt);
      result = afterCleanup(result, rxStop());
      if (!hung) result = afterCleanup(result, transmitFrame(NULL, 0x08, frame, 64)); // RELEASE, deauth.
      result = afterCleanup(result, writeReg(NULL, 0x522, 1, 0xff));
      result = afterCleanup(result, powerOff(NULL));
      assert(result == (hung ? SESSION_CLEANUP_FAILED : LIBUSB_ERROR_NO_DEVICE));
      assert(reconnectAgain(result, false, 1, 0, false, true, true) == !hung);
    }
    // Same failure with the adapter still answering: the original code survives.
    for (unsigned i = 0; failAt && i < 2; i++) {
      ringReset(""); fake.outError = i ? LIBUSB_ERROR_TIMEOUT : LIBUSB_ERROR_IO; fake.outFailAt = failAt;
      assert(transmitFrame(NULL, 0x08, frame, sizeof(frame)) == fake.outError && fake.controls == 1);
      fake.controlFailAt = 2;
      assert(writeReg(NULL, 0x522, 1, 0xff) == LIBUSB_ERROR_IO);
    }
  }
  // An answer or a reopened adapter ends the removal: later errors are real again.
  libusb_device_handle *usb = NULL;
  for (unsigned reopen = 0; reopen < 2; reopen++) {
    ringReset("");
    assert(rxFailure(NULL, LIBUSB_ERROR_NO_DEVICE) == LIBUSB_ERROR_NO_DEVICE);
    if (reopen) { assert(!openAdapter(NULL, &usb)); finish(&usb); }
    else assert(!writeReg(NULL, 0x522, 1, 0xff));
    fake.controlFailAt = fake.controls + 1;
    assert(writeReg(NULL, 0x522, 1, 0xff) == LIBUSB_ERROR_IO);
  }
  puts("PASS: unplug while idle or during bulk OUT stays a removal through teardown; a hung adapter fails closed");

  // Reads the OS never returns: bounded stop, no reuse, no reconnect; a late return is harmless.
  for (unsigned partial = 0; partial < 2; partial++) {
    ringReset(""); fake.cancelStuck = true; fake.submitFailAt = partial ? 5 : 0;
    uint64_t start = monotonicMs();
    int result = rxStart(NULL);
    if (!partial) result = afterCleanup(LIBUSB_ERROR_NO_DEVICE, rxStop());
    assert(result == SESSION_CLEANUP_FAILED && monotonicMs() - start < 2000);
    assert(!reconnectAgain(result, true, 1, 0, false, true, true));
    assert(flyingCount == (partial ? 4 : RX_SLOTS) && rxStart(NULL) == LIBUSB_ERROR_BUSY);
    fake.cancelStuck = false;
    assert(!rxStop() && !flyingCount);
    for (unsigned i = 0; i < RX_SLOTS; i++) assert(!rxRing[i].busy && !rxRing[i].transfer);
    assert(!rxHead && !rxHeld && !rxFdCount);
    fake.submitFailAt = 0;
    assert(!rxStart(NULL) && flyingCount == RX_SLOTS && !rxStop() && !flyingCount);
  }
  puts("PASS: USB receive ring stop is bounded and fails closed when cancellation never completes");
  puts("PASS: receive ring busy/held state is cleared after a stuck stop recovers, so the next session starts");

  char directory[] = "/tmp/t2u-ring.XXXXXX", path[64];
  assert(mkdtemp(directory)); snprintf(path, sizeof(path), "%s/capture", directory);
  for (unsigned canceled = 0; canceled < 2; canceled++) {
    ringReset(canceled ? "DD I" : "D U");
    fake.registers[0x41a] = 0x30; fake.registers[0x100] = 0x80;
    struct Monitor m = {.channel=36, .width=20, .seconds=5};
    assert(capturePlan(36, 20, &m.center, &m.subchannel) && !captureOpen(&m, path, "type mgt"));
    assert(monitorRadio(NULL, (uint8_t[512]){0}, &m) ==
           (canceled ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_NO_DEVICE));
    assert(WPA_GET_LE16(fake.registers + 0x280) == 0x2005); // USB receive aggregation.
    assert(m.saved == (canceled ? 2 : 1) && !flyingCount && !captureClose(&m) && !unlink(path));
  }
  assert(!rmdir(directory));
  // Passive read-only survey: DFS channel 52 (20 MHz) and VHT80 channel 36 work without
  // calibrateRadio/IQK, TX queues stay paused, and FA/CCA reset registers are untouched.
  for (unsigned wide = 0; wide < 2; wide++) {
    ringReset("DD I");
    fake.registers[0x41a] = 0x30; fake.registers[0x100] = 0x80;
    fake.registers[0x9a4] = 0xaa; fake.registers[0xa2c] = 0x55; fake.registers[0xb58] = 0x77;
    unsigned ch = wide ? 36 : 52, width = wide ? 80 : 20;
    struct Monitor m = {.channel=ch, .width=width, .seconds=5, .survey=true, .hopCount=1, .hopChannels={ch}};
    assert(capturePlan(ch, width, &m.center, &m.subchannel));
    assert(surveyRadio(NULL, (uint8_t[512]){0}, &m) == LIBUSB_ERROR_INTERRUPTED);
    assert(fake.registers[0x522] == 0xff && !fake.tx && !fake.iqReads && !flyingCount);
    assert(fake.registers[0x9a4] == 0xaa && fake.registers[0xa2c] == 0x55 && fake.registers[0xb58] == 0x77);
  }
  reset();
  puts("PASS: actual monitor and passive survey loops end cleanly without TX or counter resets");
}

static void testReconnectBackoff(void) {
  const unsigned bases[] = {1000, 1000, 2000, 4000, 8000, 16000, 16000, 16000, 16000};
  for (unsigned i = 0; i < COUNT(bases); i++) {
    unsigned base = bases[i];
    assert(reconnectBackoffMs(i, 0) == base);
    const uint64_t jitters[] = {1, 249, 250, 251, 999, 1000, UINT64_MAX, 987654321};
    for (unsigned j = 0; j < COUNT(jitters); j++) {
      unsigned delay = reconnectBackoffMs(i, jitters[j]);
      assert(delay >= base && delay <= base + base / 4);
      assert(delay == reconnectBackoffMs(i, jitters[j]));
    }
  }
  // A maintained connect keeps retrying after many good sessions; bounded tests do not.
  assert(reconnectAgain(SESSION_LINK_LOST, true, 100, 100, false, false, true));
  assert(!reconnectAgain(SESSION_LINK_LOST, true, 100, 100, false, false, false));
  assert(reconnectAgain(SESSION_LEASE_LOST, true, 100, 100, false, false, true));
  assert(!reconnectAgain(SESSION_LEASE_LOST, true, 100, 100, false, false, false));
  assert(!reconnectAgain(LIBUSB_ERROR_ACCESS, true, 1, 0, false, true, true));
  assert(!reconnectAgain(SESSION_LINK_LOST, false, 1, 0, false, true, true));
  assert(reconnectAgain(LIBUSB_ERROR_NO_DEVICE, false, 100, 100, false, true, true));
  assert(reconnectAgain(0, true, 1, 0, false, false, true));
  assert(!reconnectAgain(0, true, 1, 0, true, false, true));
  puts("PASS: capped reconnect backoff with jitter and maintained-session retry table");
}

int main(int argc, char **argv) {
  bool apOnly = argc == 2 && !strcmp(argv[1], "--ap-only");
  assert(argc == 1 || apOnly);
  libusb_device_handle *usb = NULL;
  if (!apOnly) { testRing(); testReconnectBackoff(); }
  for (unsigned scenario = 1; scenario <= 19; scenario++) {
    reset(); fake.apCase = scenario; fake.registerIo = true; fake.iqWidth = 20;
    apLocalMode = scenario == 13 || scenario == 14 || scenario == 18;
    apShareMode = scenario == 15 || scenario == 19;
    int control[2] = {-1,-1}, packets[2] = {-1,-1};
    if (apShareMode) {
      assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, control));
      assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, packets));
      apShare.control = control[0]; apNativeControl = control[1];
      apShare.fd = -1; apPassedSocket = packets[0]; apNativePeer = packets[1];
      apShare.outbound = apShare.inbound = 0;
    }
    fake.registers[0x522] = 0xff;
    uint8_t efuse[512] = {0}, pmk[32]; memset(pmk, 0x11, sizeof(pmk));
    efuse[0x10] = efuse[0x16] = 32;
    efuse[0x107] = 2; efuse[0x10c] = 1;
    const int expected[] = {0,0,LIBUSB_ERROR_NO_DEVICE,LIBUSB_ERROR_INTERRUPTED,
      LIBUSB_ERROR_IO,SESSION_LINK_LOST,LIBUSB_ERROR_IO,0,LIBUSB_ERROR_IO,
      LIBUSB_ERROR_NO_DEVICE,LIBUSB_ERROR_IO,0,SESSION_LINK_LOST,LIBUSB_ERROR_INTERRUPTED,
      LIBUSB_ERROR_INTERRUPTED,LIBUSB_ERROR_INTERRUPTED,0,0,LIBUSB_ERROR_INTERRUPTED,
      LIBUSB_ERROR_INTERRUPTED};
    assert(apRadioTest(NULL, efuse, "test", 1, pmk) == expected[scenario]);
    assert(WPA_GET_LE16(fake.registers + 0x42a) == 0x3030); // Retries must reach the low rates.
    assert(!fake.apClientLive && fake.apClientComplete == (scenario == 1 || scenario >= 5));
    if (scenario == 1 || scenario == 7 || scenario == 11 || scenario == 16 || scenario == 17)
      assert(fake.apPhase == 8);
    if (scenario == 16) assert(fake.apRound == 1);
    if (scenario == 17) assert(fake.apM3Flushed);
    if (scenario == 13) assert(fake.apPhase == 9); // Two protected replies, then cancellation.
    if (scenario == 14 || scenario == 18) assert(fake.apRound == 1 && fake.apPhase == 8);
    if (scenario == 15 || scenario == 19) {
      assert(apShare.outbound == 1 && apShare.inbound == 1 && fake.apPhase == 6);
      if (scenario == 15) assert(fake.apRound == 1);
      uint8_t stale[1514];
      assert(recv(apNativePeer, stale, sizeof(stale), MSG_DONTWAIT) == -1 && errno == EAGAIN);
      close(control[0]); close(control[1]); close(packets[0]); close(packets[1]);
      close(apShare.fd); apShare.requested = false;
      apShare.control = apShare.fd = apNativePeer = -1;
    }
    if (!fake.unplugged)
      assert(fake.registers[0x522] == 0xff && !(fake.registers[0x550] & 8) &&
             !(fake.registers[0x422] & 0x40));
  }
  reset();
  apLocalMode = false;
  apShareMode = false;
  puts("PASS: actual AP radio loop with simulated station WPA, disconnect, cancellation and short TX cleanup");
  if (apOnly) return 0;
  assert(eloop_init() == 0);
  unsigned beaconControls = 0;
  for (unsigned scenario = 1; scenario <= 12; scenario++) {
    unsigned failures = scenario == 6 ? beaconControls : 1;
    for (unsigned failure = 1; failure <= failures; failure++) {
      reset(); fake.registerIo = true; fake.beaconCase = scenario;
      fake.registers[0x522] = scenario == 7 ? 0 : 0xff;
      fake.registers[0x101] = 0xa0;
      fake.registers[0x550] = scenario == 8 ? 8 : 2;
      fake.registers[0x20a] = 1; // Stale BCN_VALID must be cleared before upload.
      fake.controlFailAt = scenario == 6 ? failure : 0;
      monitorOnly = scenario == 9;
      interrupted = scenario == 10;
      struct Beacon ap = {.bssid={2,0,0,0,0,2}, .channel=1, .capability=1,
        .privacy=true, .rates={2}, .rateCount=1, .ssid="test", .ssidLength=4,
        .rsnLength=22};
      const uint8_t rsn[22] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
      memcpy(ap.rsn, rsn, sizeof(rsn));
      int result = beaconUpload(NULL, &ap);
      if (scenario == 1) { assert(!result && fake.tx == 1); beaconControls = fake.controls; }
      else assert(result < 0);
      if (scenario >= 7 && scenario <= 10) assert(!fake.tx);
      // Only failure of that restore write may leave its register changed.
      if (scenario != 12 && !(scenario == 6 && failure == beaconControls - 2))
        assert(fake.registers[0x101] == 0xa0);
      if (scenario != 11 && !(scenario == 6 && failure == beaconControls - 3))
        assert(fake.registers[0x550] == (scenario == 8 ? 8 : 2));
      if (scenario == 11 || scenario == 12)
        assert(result == SESSION_CLEANUP_FAILED && fake.tx == 1);
      assert(fake.registers[0x522] == (scenario == 7 ? 0 : 0xff));
      monitorOnly = false;
    }
  }
  reset();
  puts("PASS: reserved beacon upload descriptor, guards, stale status, USB failures and register cleanup");
  unsigned scheduleControls = 0;
  for (unsigned failure = 0; !failure || failure <= scheduleControls; failure++) {
    reset(); fake.registerIo = true; fake.controlFailAt = failure;
    struct Beacon ap = {.bssid={2,0,0,0,0,2}, .channel=1, .capability=1,
      .privacy=true, .rates={2}, .rateCount=1, .ssid="test", .ssidLength=4,
      .rsnLength=22};
    const uint8_t rsn[22] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
    memcpy(ap.rsn, rsn, sizeof(rsn));
    fake.registers[0x522] = 0xff; fake.registers[0x102] = 3;
    fake.registers[0x20a] = 1;
    memcpy(fake.registers + 0x610, ap.bssid, 6);
    if (!failure) {
      const uint16_t guards[] = {0x522, 0x550, 0x102, 0x20a, 0x610};
      const uint8_t bad[] = {0, 8, 0, 0, 4};
      for (unsigned i = 0; i < COUNT(guards); i++) {
        uint8_t saved = fake.registers[guards[i]];
        fake.registers[guards[i]] = bad[i];
        assert(beaconStart(NULL, &ap) == LIBUSB_ERROR_ACCESS);
        fake.registers[guards[i]] = saved;
      }
      monitorOnly = true;
      assert(beaconStart(NULL, &ap) == LIBUSB_ERROR_ACCESS);
      monitorOnly = false; interrupted = 1;
      assert(beaconStart(NULL, &ap) == LIBUSB_ERROR_INTERRUPTED);
      interrupted = 0; fake.controls = 0;
    }
    int result = beaconStart(NULL, &ap);
    if (!failure) {
      assert(!result); scheduleControls = fake.controls;
      assert(fake.registers[0x522] == 0xdf && (fake.registers[0x550] & 0x1e) == 0x1e);
      assert((fake.registers[0x422] & 0x40) && (fake.registers[0x542] & 1));
      assert(WPA_GET_LE16(fake.registers + 0x554) == 100);
      assert(fake.registers[0x558] == 5 && fake.registers[0x559] == 2);
      assert(beaconStop(NULL) == 0);
    } else assert(result < 0);
    assert(fake.registers[0x522] == 0xff && !(fake.registers[0x550] & 8) &&
           !(fake.registers[0x422] & 0x40));
  }
  reset();
  for (unsigned failure = 1; failure <= 8; failure++) {
    reset(); fake.registerIo = true; fake.controlFailAt = failure;
    fake.registers[0x522] = 0xdf; fake.registers[0x550] = 0x1e;
    fake.registers[0x422] = 0x40;
    assert(beaconStop(NULL) == SESSION_CLEANUP_FAILED);
    // A failed RMW read skips only its dependent write, never later cleanup.
    assert(fake.controls == (failure == 2 || failure == 4 ? 7 : 8));
    assert(fake.registers[0x522] == (failure == 1 ? 0xdf : 0xff));
    assert((fake.registers[0x550] & 8) == (failure == 2 || failure == 3 ? 8 : 0));
    assert((fake.registers[0x422] & 0x40) == (failure == 4 || failure == 5 ? 0x40 : 0));
  }
  reset();
  puts("PASS: staged beacon scheduler timing, guards, start failure sweep and explicit stop failure sweep");
  for (unsigned scenario = 1; scenario <= 10; scenario++) {
    if (scenario == 9) continue; // Multi-frame failure is exercised below.
    reset(); fake.injectionCase = scenario;
    uint8_t frame[30] = {0xd0}, own[6] = {2,0,0,0,0,1}, peer[6] = {2,0,0,0,0,2};
    memcpy(frame + 4, peer, 6); memcpy(frame + 10, own, 6); frame[24] = 0xa5;
    const int expected[] = {0,0,LIBUSB_ERROR_IO,LIBUSB_ERROR_IO,LIBUSB_ERROR_TIMEOUT,
      LIBUSB_ERROR_IO,LIBUSB_ERROR_NO_DEVICE,LIBUSB_ERROR_INTERRUPTED,LIBUSB_ERROR_IO,0,0};
    assert(injectionExchange(NULL, frame, sizeof(frame), 1, 20, 0, 4) == expected[scenario]);
    assert(fake.tx == 1);
    if (scenario == 1) assert(fake.rx == 2);
    if (scenario == 5 || scenario == 6) assert(!fake.rx);
  }
  // No-ACK raw TX (broadcast/control/arbitrary addresses) sends without waiting for RX report.
  reset(); fake.injectionCase = 11;
  {
    uint8_t bcast[24] = {0x80}; memset(bcast + 4, 0xff, 6);
    assert(injectionExchange(NULL, bcast, sizeof(bcast), 36, 20, 4, 0) == 0 && fake.tx == 1 && !fake.rx);
    uint8_t ctrl[10] = {0xd4}; memset(ctrl + 4, 0x22, 6);
    assert(injectionExchange(NULL, ctrl, sizeof(ctrl), 36, 20, 4, 0) == 0 && fake.tx == 2 && !fake.rx);
  }
  reset();
  puts("PASS: raw injection exchange ACK correlation, no-ACK/broadcast/control, malformed/late reports, USB errors and cancellation");
  unsigned injectionControls = 0;
  for (unsigned scenario = 0; scenario < 4; scenario++) {
    unsigned failures = scenario == 2 ? injectionControls : 1;
    for (unsigned failure = 1; failure <= failures; failure++) {
      reset(); fake.registerIo = true; fake.injectionCase = scenario == 1 ? 2 : 1;
      if (scenario == 3) fake.injectionCase = 9;
      fake.registers[0x522] = 0xff;
      fake.controlFailAt = scenario == 2 ? failure : 0;
      struct Beacon ap = {.bssid={2,0,0,0,0,2}, .channel=1, .capability=1,
        .privacy=true, .rates={2}, .rateCount=1, .rsnLength=22};
      const uint8_t rsn[22] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
      memcpy(ap.rsn, rsn, sizeof(rsn));
      uint8_t efuse[512] = {0}; efuse[0x10] = efuse[0x16] = 32;
      efuse[0x107] = 2; efuse[0x10c] = 1;
      injection.length = 30; injection.count = scenario == 0 || scenario == 3 ? 3 : 1;
      injection.width = 20; injection.intervalMs = 0; injection.rate = 0;
      injection.frame[0] = 0xd0;
      memcpy(injection.frame + 4, ap.bssid, 6);
      memcpy(injection.frame + 10, efuse + 0x107, 6); injection.frame[24] = 0xa5;
      int result = joinTest(NULL, efuse, &ap, NULL, 0);
      if (!scenario) { assert(!result && fake.tx == 3 && fake.rx == 6); injectionControls = fake.controls; }
      else assert(result < 0);
      if (scenario == 3) assert(fake.tx == 2);
      // A failed final pause is reported; outer firmwareTest must still power down.
      if (scenario != 2 || failure != injectionControls) assert(fake.registers[0x522] == 0xff);
      if (scenario == 2 && failure < injectionControls) assert(!fake.tx);
    }
  }
  // Direct injectRadio (no SSID/BSSID scan): burst > 63 broadcast/HT/VHT frames and cleanup.
  reset(); fake.registerIo = true; fake.iqWidth = 20; fake.injectionCase = 11;
  {
    uint8_t efuse[512] = {0};
    for (unsigned g = 0; g < 5; g++) efuse[0x10 + g] = efuse[0x16 + g] = 32;
    efuse[0x22] = efuse[0x23] = 25; efuse[0x107] = 2; efuse[0x10c] = 1;
    fake.registers[0x522] = 0xff; fake.registers[0x41a] = 0x30;
    memset(&injection, 0, sizeof(injection));
    injection.direct = true; injection.width = 20; injection.rate = 12; injection.count = 70;
    injection.length = 24; injection.frame[0] = 0x40;
    memset(injection.frame + 4, 0xff, 6); memset(injection.frame + 10, 0xaa, 6);
    assert(injectRadio(NULL, efuse, 36) == 0 && fake.tx == 70 && !fake.rx && fake.registers[0x522] == 0xff);
  }
  reset();
  puts("PASS: actual injection setup branch, direct inject >63 burst, ACK/failure cleanup and register sweep");
  for (unsigned group = 0; group < 4; group++) {
    for (unsigned failure = 0; failure < 4; failure++) {
      reset(); fake.registerIo = true;
      fake.filterFailAt = failure < 3 ? failure : 0;
      fake.filterMismatch = failure == 3;
      assert(managedReceiveFilter(NULL, group & 1, group & 2) == (failure ? LIBUSB_ERROR_IO : 0));
      assert(fake.controls == (failure == 1 ? 1u : failure ? 2u : 6u));
      if (failure != 1)
        assert(WPA_GET_LE32(fake.registers + 0x608) ==
               (0x900038ca | (group & 1 ? 4u : 0) | (group & 2 ? 0x04000000u : 0))); // BIT_VHT_DACK.
      if (!failure) // Action (13) and BlockAckReq (8) subtypes reach the host.
        assert(WPA_GET_LE16(fake.registers + 0x6a0) == 0x3d02 && WPA_GET_LE16(fake.registers + 0x6a2) == 0x100);
    }
  }
  puts("PASS: managed multicast receive filter preserves BSSID checks and verifies register readback");
  for (unsigned width = 20; width <= 80; width *= 2) {
    const int errors[] = {0, LIBUSB_ERROR_IO, LIBUSB_ERROR_TIMEOUT, LIBUSB_ERROR_NO_DEVICE};
    for (unsigned scenario = 0; scenario < 2 * COUNT(errors); scenario++) {
      int error = errors[scenario / 2];
      bool mismatch = scenario & 1;
      reset(); fake.registerIo = true; fake.iqWidth = width; fake.iqReadError = error;
      fake.iqRestoreMismatch = mismatch;
      unsigned channel = width == 80 ? (scenario & 2 ? 155 : 42) : width == 40 ? (scenario & 2 ? 46 : scenario & 4 ? 159 : 38) :
        scenario & 2 ? 165 : 36;
      uint32_t original = 0x10000 | channel | (width == 80 ? 0 : width == 40 ? 0x400 : 0xc00);
      fake.rfRegisters[0x18] = original;
      int result = calibrateRadio(NULL, channel, width);
      assert(result == (mismatch ? SESSION_CLEANUP_FAILED : error));
      assert(fake.iqReads && fake.rfRegisters[0x18] == (original ^ (mismatch ? 1u : 0u)));
      if (mismatch) assert(!reconnectAgain(result, true, 1, 0, false, true, true));
    }
  }
  reset(); fake.registerIo = true;
  assert(calibrateRadio(NULL, 36, 80) == LIBUSB_ERROR_INVALID_PARAM && !fake.controls);
  assert(calibrateRadio(NULL, 1, 40) == LIBUSB_ERROR_INVALID_PARAM && !fake.controls);
  assert(calibrateRadio(NULL, 36, 40) == LIBUSB_ERROR_INVALID_PARAM && !fake.controls);
  const unsigned receiveOnly[][2] = {{52,20}, {54,40}, {58,80}, {142,40}, {138,80}, {167,40}, {171,80}, {42,40}, {0,80}};
  for (unsigned i = 0; i < COUNT(receiveOnly); i++)
    assert(calibrateRadio(NULL, receiveOnly[i][0], receiveOnly[i][1]) == LIBUSB_ERROR_INVALID_PARAM && !fake.controls);
  reset();
  puts("PASS: IQ width and 80 MHz VDF tones/phase during measurement, RF channel restoration after success/error, invalid-profile preflight");
  for (unsigned width = 20; width <= 80; width *= 2) {
    for (unsigned mismatch = 0; mismatch < 2; mismatch++) {
      reset(); fake.registerIo = true; fake.iqWidth = width;
      fake.iqRxWriteMismatch = mismatch;
      WPA_PUT_LE32(fake.registers + 0xc10, 0xfc00fc00);
      unsigned channel = width == 80 ? 42 : width == 40 ? 38 : 36;
      fake.rfRegisters[0x18] = channel | (width == 80 ? 0 : width == 40 ? 0x400 : 0xc00);
      assert(calibrateRadio(NULL, channel, width) == (mismatch ? LIBUSB_ERROR_IO : 0));
      assert(WPA_GET_LE32(fake.registers + 0xc10) == (0xfffdfcffu ^ mismatch));
    }
  }
  reset();
  puts("PASS: RX IQ signed coefficient packing, preserved bits and rejected readback mismatch");
  for (unsigned samples = 0; samples <= 3; samples++) { // Ten failed attempts use up one sample.
    reset(); fake.registerIo = true; fake.iqWidth = 20; fake.iqFailures[1] = 10 * samples;
    WPA_PUT_LE32(fake.registers + 0xc10, 0x100); fake.rfRegisters[0x18] = 1 | 0xc00;
    assert(calibrateRadio(NULL, 1, 20) == 0 && !fake.iqFailures[1]);
    assert(WPA_GET_LE32(fake.registers + 0xc10) == (samples < 2 ? 0x03fd00ffu : 0x100u));
  }
  reset(); fake.registerIo = true; fake.iqWidth = 20; fake.iqFailures[0] = 10; fake.rfRegisters[0x18] = 1 | 0xc00;
  assert(calibrateRadio(NULL, 1, 20) == LIBUSB_ERROR_NOT_SUPPORTED);
  reset();
  puts("PASS: failed RX IQ measurements keep the neutral correction; failed TX measurement refuses transmit");
  for (unsigned width = 20; width <= 80; width *= 2) {
    for (unsigned primary = 36; primary <= 161; primary += primary == 64 ? 36 : primary == 144 ? 5 : 4) {
      for (unsigned indication = 0; indication <= 4; indication += 4) {
        reset(); fake.registerIo = true; fake.registers[0x837] = indication;
        fake.registers[0x41a] = 0x30; // TX empty before the reference band switch.
        WPA_PUT_LE32(fake.registers + 0x100, 0xc0);
        fake.registers[0x522] = 0xff;
        WPA_PUT_LE32(fake.registers + 0x608, 0x90003b2f);
        struct Monitor m = {.channel=primary, .width=width};
        assert(capturePlan(primary, width, &m.center, &m.subchannel));
        assert(setRadioChannel(NULL, (uint8_t[512]){0}, primary, width, &m.l1Threshold) == 0);
        assert(monitorReadback(NULL, &m) == 0);
        assert((fake.rfRegisters[0x18] & 0xcff) == (m.center | (width == 20 ? 0xc00 : width == 40 ? 0x400 : 0)));
        assert(m.l1Threshold == (width == 20 ? 8u : width == 40 ? (indication ? 6u : 8u) : (indication ? 5u : 7u)));
        const unsigned corrupt[][2] = {{0x668,0x80},{0x483,1},{0x8ac,1},{0x8c7,0x40},
          {0x84a,0x40},{0x8ac,4},{0x83b,0x10},{0xa00,0x10}};
        unsigned cases = width == 20 ? 5 : width == 40 ? 8 : 7;
        for (unsigned i = 0; i < cases; i++) {
          fake.registers[corrupt[i][0]] ^= corrupt[i][1];
          assert(monitorReadback(NULL, &m) == LIBUSB_ERROR_IO);
          fake.registers[corrupt[i][0]] ^= corrupt[i][1];
        }
        fake.rfRegisters[0x18] ^= 1;
        assert(monitorReadback(NULL, &m) == LIBUSB_ERROR_IO);
        fake.rfRegisters[0x18] ^= 1;
        fake.registers[0x522] = 0;
        assert(radioChannelReadback(NULL, primary, width, m.l1Threshold) == 0);
        assert(monitorReadback(NULL, &m) == LIBUSB_ERROR_IO);
      }
    }
  }
  reset();
  fake.registerIo = true;
  unsigned threshold = 99;
  assert(setRadioChannel(NULL, (uint8_t[512]){0}, 1, 80, &threshold) == LIBUSB_ERROR_INVALID_PARAM);
  assert(radioChannelReadback(NULL, 1, 80, threshold) == LIBUSB_ERROR_INVALID_PARAM);
  assert(setRadioChannel(NULL, (uint8_t[512]){0}, 36, 10, &threshold) == LIBUSB_ERROR_INVALID_PARAM);
  assert(!fake.controls && threshold == 99);
  reset();
  puts("PASS: channel20/40/80 register plans, threshold branches, corrupt readbacks and monitor TX guard");
  struct Beacon wide = {.ht40=true, .channel=36, .hasHt=true, .hasHtOperation=true,
    .hasWmm=true, .htCapabilities=2, .htMcs={255}, .htOperation={36,5}};
  uint8_t wideEfuse[512] = {0};
  wideEfuse[0x22] = wideEfuse[0x23] = wideEfuse[0x2c] = wideEfuse[0x2d] = wideEfuse[0x2e] = 25;
  const int wideErrors[] = {0, LIBUSB_ERROR_IO, LIBUSB_ERROR_TIMEOUT, LIBUSB_ERROR_NO_DEVICE};
  for (unsigned i = 0; i < 18 * COUNT(wideErrors); i++) {
    reset(); fake.registerIo = true; fake.iqWidth = 40;
    wide.channel = wide.htOperation[0] = (const uint8_t[]){36,40,44,48,149,161}[i / COUNT(wideErrors) / 3];
    wide.htOperation[1] = wide.channel % 8 == 4 || wide.channel == 149 ? 5 : 7;
    wide.htOperation[2] = i & 3; // Protection does not stop HT40.
    wide.htAdaptive = i / COUNT(wideErrors) % 3 == 1;
    wide.htFirmware = i / COUNT(wideErrors) % 3 == 2;
    int error = wideErrors[i % COUNT(wideErrors)];
    fake.iqReadError = error;
    fake.registers[0x41a] = 0x30;
    assert(prepareWide(NULL, wideEfuse, &wide) == error);
    assert(fake.iqReads && fake.registers[0x522] == 0xff);
    assert((fake.rfRegisters[0x18] & 0xcff) == ((wide.channel < 44 ? 38u : wide.channel < 149 ? 46u : wide.channel == 149 ? 151u : 159u) | 0x400));
    if (!error) assert(radioChannelReadback(NULL, wide.channel, 40, 8) == 0);
  }
  wide.channel = wide.htOperation[0] = 36; wide.htOperation[1] = 5; wide.htOperation[2] = 0;
  for (unsigned invalid = 0; invalid < 8; invalid++) {
    reset(); fake.registerIo = true;
    struct Beacon badWide = wide;
    uint8_t invalidEfuse[512]; memcpy(invalidEfuse, wideEfuse, sizeof(invalidEfuse));
    if (invalid == 0) badWide.ht40 = false;
    if (invalid == 1) badWide.htShortGi = true;
    if (invalid == 2) badWide.htCapabilities = 0;
    if (invalid == 3) { badWide.htShortGi = true; badWide.htCapabilities = 0x20; } // SGI20 only, no SGI40.
    if (invalid == 4) badWide.channel = 40;
    if (invalid == 5) badWide.htOperation[1] = 0;
    if (invalid == 6) badWide.htOperation[1] = 7; // Secondary on the wrong side.
    if (invalid == 7) invalidEfuse[0x22] = 255;
    assert(prepareWide(NULL, invalidEfuse, &badWide) == LIBUSB_ERROR_NOT_SUPPORTED);
    assert(!fake.controls);
  }
  // Firmware rate control with the adaptive flag and HT40 short GI (AP SGI40) is accepted on the wide path.
  reset(); fake.registerIo = true; fake.iqWidth = 40; fake.registers[0x41a] = 0x30;
  struct Beacon wideSgi = wide;
  wideSgi.htShortGi = true; wideSgi.htCapabilities = 0x42; wideSgi.htFirmware = wideSgi.htAdaptive = true;
  assert(prepareWide(NULL, wideEfuse, &wideSgi) == 0 && fake.registers[0x522] == 0xff);
  reset();
  struct Beacon wider = wide;
  wider.vht = wider.vht80 = wider.hasVht = wider.hasVhtOperation = wider.htFirmware = true; wider.vhtRxMap = 0xffea;
  memcpy(wider.vhtOperation, (uint8_t[5]){1,42,0,0xfc,0xff}, 5);
  for (unsigned i = 0; i < COUNT(wideErrors); i++) {
    reset(); fake.registerIo = true; fake.iqWidth = 80; fake.iqReadError = wideErrors[i];
    fake.registers[0x41a] = 0x30;
    assert(prepareWide(NULL, wideEfuse, &wider) == wideErrors[i]);
    assert(fake.iqReads && fake.registers[0x522] == 0xff && (fake.rfRegisters[0x18] & 0xcff) == 42);
    if (!wideErrors[i]) assert(radioChannelReadback(NULL, 36, 80, 7) == 0);
  }
  // Ten failed TX shots at 80 MHz: transmit stays paused, the channel is restored and connect tries a simpler mode.
  reset(); fake.registerIo = true; fake.iqWidth = 80; fake.iqFailures[0] = 10; fake.registers[0x41a] = 0x30;
  int calibration = prepareWide(NULL, wideEfuse, &wider);
  assert(calibration == LIBUSB_ERROR_NOT_SUPPORTED && !fake.iqFailures[0] && !fake.tx);
  assert(fake.registers[0x522] == 0xff && (fake.rfRegisters[0x18] & 0xcff) == 42);
  memset(autoChosen, 2, sizeof(autoChosen));
  assert(autoFallback(calibration, true, 1000) && !reconnectAgain(calibration, true, 1, 0, false, true, true));
  assert(!autoFallback(0, true, 1000)); memset(autoChosen, 0, sizeof(autoChosen));
  reset(); fake.registerIo = true;
  wider.vhtOperation[1] = 50;
  assert(prepareWide(NULL, wideEfuse, &wider) == LIBUSB_ERROR_NOT_SUPPORTED && !fake.controls);
  reset();
  puts("PASS: managed HT40/VHT80 channel/calibration integration, paused TX, measurement failures and preflight");
  qosTest = htTest = fwRateTest = true;
  const struct { uint8_t channel, width, ht[4], basic; uint32_t response; uint8_t ra[2], mcs0, vht[2]; } joins[] = {
    // Channel, width, AP HT fields, one basic rate, 0x440, RA_INFO bytes 2-3, MCS0 power (base 25);
    // VHT MCS0 power when we ask for VHT, and whether the AP agrees.
    {36,20,{0x02,36,5,0x00},0x8c,0x150,{0x25,0x40},31,{0}}, {44,20,{0x22,44,5,0x05},0x8c,0x150,{0xa5,0x40},31,{0}},
    {36,40,{0x42,36,5,0x03},0x8c,0x150,{0xa5,0x41},27,{0}}, {40,40,{0x22,40,7,0x00},0x8c,0x150,{0x25,0x41},27,{0}},
    {44,40,{0x62,44,5,0x11},0x8c,0x150,{0xa5,0x41},31,{0}}, {48,40,{0x42,48,7,0x02},0x8c,0x150,{0xa5,0x41},31,{0}},
    {1,20,{0x20,1,0,0x11},0x82,0xf,{0xa3,0x40},25,{0}}, {6,20,{0x20,6,0,0x11},0x82,0xf,{0xa3,0x40},31,{0}},
    {11,20,{0x20,11,0,0x05},0x98,0x15f,{0xa3,0x40},25,{0}},
    {44,40,{0x42,44,5,0x00},0x8c,0x150,{0xaa,0x51},31,{31,1}}, {36,40,{0x42,36,5,0x00},0x8c,0x150,{0xaa,0x51},27,{27,1}},
    {44,80,{0x02,44,5,0x00},0x8c,0x150,{0xaa,0x52},31,{23,1}}, {48,80,{0x42,48,7,0x00},0x8c,0x150,{0xa5,0x41},31,{0,0}},
    {161,80,{0x42,161,7,0x00},0x8c,0x150,{0xaa,0x52},31,{29,1}}, {165,20,{0x20,165,0,0x00},0x8c,0x150,{0xa5,0x40},31,{0}},
  };
  for (unsigned g = 0; g < 5; g++) wideEfuse[0x10 + g] = wideEfuse[0x16 + g] = 25;
  for (unsigned i = 0; i < COUNT(joins); i++) {
    unsigned width = joins[i].width;
    reset(); fake.registerIo = fake.joinCase = true; fake.iqWidth = width;
    memcpy(fake.joinHt, joins[i].ht, 4);
    fake.registers[0x41a] = 0x30; fake.registers[0x550] = fake.registers[0x551] = 0x10;
    struct Beacon ap = wide;
    if (i >= 9 && width > 20) ap = wider;
    ap.vhtOperation[1] = joins[i].channel < 149 ? 42 : 155; ap.vht80 = width == 80; fake.joinVht = joins[i].vht[1];
    ap.ht40 = width >= 40; ap.htAdaptive = ap.htFirmware = false;
    ap.channel = joins[i].channel; ap.htCapabilities = joins[i].ht[0];
    memcpy(ap.htOperation, joins[i].ht + 1, 3);
    ap.bssid[0] = ap.bssid[5] = 2; ap.capability = 1; ap.privacy = true;
    ap.rates[0] = band24(ap.channel) ? 0x82 : 12; ap.rates[1] = joins[i].basic; ap.rateCount = 2; ap.rsnLength = 22;
    memcpy(ap.rsn, (uint8_t[]){48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0}, 22);
    wideEfuse[0x107] = 2; wideEfuse[0x10c] = 1;
    assert(!joinTest(NULL, wideEfuse, &ap, NULL, 0) && fake.tx == 3);
    assert(WPA_GET_LE16(fake.registers + 0x1d0) == 0x101 && fake.registers[0x1d4] == 0x40 &&
           WPA_GET_LE16(fake.registers + 0x1d8) == 1); // Connect, rate setup, disconnect.
    assert(!memcmp(fake.registers + 0x1d6, joins[i].ra, 2) && fake.registers[0xc2c] == joins[i].mcs0 &&
           (WPA_GET_LE32(fake.registers + 0x440) & 0xfffff) == joins[i].response);
    assert(fake.registers[0x550] == 0x18 && fake.registers[0x522] == 0xff);
    assert(WPA_GET_LE32(fake.registers + 0x458) == 0xffffffff && (fake.registers[0x4c7] & 0x80) &&
           WPA_GET_LE16(fake.registers + 0x4ca) == 0x1f1f && WPA_GET_LE32(fake.registers + 0x4cc) == 0x0201ffff &&
           WPA_GET_LE16(fake.registers + 0x42a) == 0x3030);
    assert(fake.registers[0xc3c] == joins[i].vht[0] && // MCS9 is 5 dB below the 15 dBm cap; rate table 10.
           fake.registers[0xc45] == (joins[i].vht[1] ? 21 : 0) && !fake.registers[0xc46] &&
           WPA_GET_LE32(fake.registers + 0x450) == (joins[i].vht[1] ? 0x003ff000u : 0));
  }
  qosTest = htTest = fwRateTest = false;
  reset();
  puts("PASS: firmware rate control join enables the beacon function before every firmware command; HT20/HT40/VHT40/VHT80 on 36-48 and 149-165, HT40 when the AP drops VHT, protected 2.4 GHz, short GI, power and response rates");
  for (unsigned failAt = 0; failAt <= 4; failAt++) {
    reset(); fake.rssiCommand = true; fake.rssiFailAt = failAt;
    unsigned box = 2;
    struct Beacon ap = {.htFirmware=true};
    struct WpaSession signal = {.ap=&ap, .state=WPA_COMPLETED, .firmwareBox=&box,
      .rssiValid=true, .rssiAverage=40u << 10, .rssiSampledAt=monotonicMs()};
    assert(flushFirmwareRssi(NULL, &signal) == (failAt ? LIBUSB_ERROR_IO : 0));
    assert(signal.rssiReports == !failAt);
    assert(failAt ? signal.rssiReportedAt == 0 : signal.rssiReportedAt >= signal.rssiSampledAt);
    assert(box == (!failAt || failAt == 4 ? 3 : 2));
    assert(fake.controls == (failAt ? failAt : 4));
    if (!failAt) {
      assert(flushFirmwareRssi(NULL, &signal) == 0 && fake.controls == 4);
    }
  }
  reset();
  puts("PASS: RSSI mailbox bytes/order, rate limit and failure-without-report-state-advance");
  for (unsigned phase = 0; phase < 2; phase++) {
    for (unsigned resume = 0; resume < 2; resume++) {
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession negotiating = {.ap=&ap, .own={2,0,0,0,0,2},
        .state=phase ? WPA_GROUP_HANDSHAKE : WPA_4WAY_HANDSHAKE,
        .lastLinkMs=monotonicMs(), .keySet={[4]=true}};
      struct LeaseState lease = {.start=monotonicMs(),
        .lease={.address=0x0a000002, .router=0x0a000001, .mask=0xffffff00,
                .server=0x0a000001, .seconds=120, .renew=60, .rebind=105}};
      reset(); fake.negotiating = &negotiating; fake.resume = resume;
      assert(ipTest(NULL, &negotiating, &lease, 2, NULL) == LIBUSB_ERROR_NO_DEVICE);
      assert(fake.rx == 1 && fake.tx == resume && negotiating.txPn == resume);
      negotiating.state = phase ? WPA_GROUP_HANDSHAKE : WPA_4WAY_HANDSHAKE;
      negotiating.txPn = 0;
      reset(); fake.negotiating = &negotiating; fake.resume = resume;
      assert(dataTest(NULL, &negotiating, 1, NULL) == LIBUSB_ERROR_NO_DEVICE);
      assert(fake.rx == 1 && fake.tx == resume && negotiating.txPn == resume);
    }
  }
  reset(); eloop_destroy();
  puts("PASS: DHCP/IP setup pause TX during pairwise/group handshake and resume after completion");
  assert(eloop_init() == 0);
  for (unsigned profile = 0; profile < 3 * TUNNEL_CASES + 2; profile++) {
    bool general = profile >= 3 * TUNNEL_CASES;
    unsigned scenario = general ? TUNNEL_RESUME : profile % TUNNEL_CASES;
    bool wide = profile >= TUNNEL_CASES;
    bool resume = scenario == TUNNEL_RESUME;
    int control[2], app[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, control) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, app) == 0);
    struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
    if (wide) {
      ap.ht40 = ap.htFirmware = ap.htEnabled = ap.qosEnabled = true;
      ap.hasHt = ap.hasHtOperation = ap.hasWmm = true;
      ap.htCapabilities = 2; ap.htMcs[0] = 255;
      ap.htOperation[0] = 36; ap.htOperation[1] = 5;
    }
    unsigned firmwareBox = 0;
    struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                          .keySet={[4]=true}, .lastLinkMs=monotonicMs(), .firmwareBox=&firmwareBox};
    struct LeaseState lease = {.start=monotonicMs(),
      .lease={.address=0x0a000002, .router=0x0a000001, .mask=0xffffff00,
              .server=0x0a000001, .seconds=120, .renew=60, .rebind=105}};
    reset(); fake.negotiating = &w; fake.resume = resume; fake.established = true;
    fake.general = general;
    fake.localPeer = general ? profile == 3 * TUNNEL_CASES + 1 : profile >= 2 * TUNNEL_CASES;
    fake.tunnelCase = scenario; fake.lease = &lease;
    fake.helperPeer = control[1]; fake.appFd = app[0];
    tunnel = (struct Tunnel){.control=control[0], .fd=-1, .launcher=-1,
                             .reuse=true, .remote=general ? 0 : fake.localPeer ? 0x0a000003 : 0x01010101,
                             .seconds=wide ? 0 : 30};
    const uint8_t nonce[4] = {1,2,3,4};
    dnsPacket(fake.expected, lease.lease.address, fake.localPeer ? 0x0a000003 : 0x01010101, nonce);
    uint8_t queued[61]; WPA_PUT_BE32(queued, AF_INET);
    memcpy(queued + 4, fake.expected + 8, 57);
    assert(send(app[1], queued, sizeof(queued), 0) == sizeof(queued));
    if (general && !fake.localPeer) {
      w.keySet[1] = true;
      dnsPacket(fake.second, lease.lease.address, 0x08080808, nonce);
      dnsPacket(fake.inbound[0], 0x01010101, lease.lease.address, nonce);
      dnsPacket(fake.inbound[1], 0x08080808, lease.lease.address, nonce);
      dnsPacket(fake.inbound[2], lease.lease.router, 0xe00000fb, nonce);
      memcpy(queued + 4, fake.second + 8, 57);
      assert(send(app[1], queued, sizeof(queued), 0) == sizeof(queued));
      dnsPacket(fake.multicast, lease.lease.address, 0xe00000fb, nonce);
      memcpy(queued + 4, fake.multicast + 8, 57);
      assert(send(app[1], queued, sizeof(queued), 0) == sizeof(queued));
      const uint32_t destinations[] = {UINT32_MAX,0x0a0000ff};
      for (unsigned i = 0; i < 2; i++) {
        dnsPacket(fake.broadcast[i], lease.lease.address, destinations[i], nonce);
        dnsPacket(fake.inbound[i + 3], lease.lease.router, destinations[i], nonce);
        memcpy(queued + 4, fake.broadcast[i] + 8, 57);
        assert(send(app[1], queued, sizeof(queued), 0) == sizeof(queued));
      }
      // Sixth delivery meets a full host queue: one drop, session continues.
      memcpy(fake.inbound[5], fake.inbound[4], sizeof(fake.inbound[5]));
    }
    const int expected[] = {LIBUSB_ERROR_NO_DEVICE, LIBUSB_ERROR_NO_DEVICE,
      SESSION_LEASE_LOST, LIBUSB_ERROR_INTERRUPTED, LIBUSB_ERROR_ACCESS};
    assert(ipTest(NULL, &w, &lease, 3, NULL) == expected[scenario]);
    if (scenario == TUNNEL_TIMEOUT)
      assert(w.failure == LIBUSB_ERROR_TIMEOUT && w.state == WPA_DISCONNECTED && !w.keySet[4]);
    assert(fake.configured && fake.paused && fake.heartbeats == 1 && fake.drops == 1 &&
           fake.tx == 4 + resume * (general && !fake.localPeer ? 5 : fake.localPeer ? 2 : 1) &&
           tunnel.fd == -1 && !tunnel.requested);
    assert(wide ? fake.txAsked && fake.txAsked == w.baStats.txRequests : !fake.txAsked);
    if (fake.localPeer && resume) assert(fake.localReply);
    if (general && !fake.localPeer) {
      assert(fake.returned == 6 && fake.hostSends == 6);
      for (unsigned i = 0; i < 5; i++) {
        assert(recv(app[1], queued, sizeof(queued), MSG_DONTWAIT) == sizeof(queued));
        assert(WPA_GET_BE32(queued) == AF_INET && !memcmp(queued + 4, fake.inbound[i] + 8, 57));
      }
    }
    assert(recv(app[0], queued, sizeof(queued), MSG_DONTWAIT) == (resume ? -1 : (ssize_t)sizeof(queued)));
    if (resume) assert(errno == EAGAIN || errno == EWOULDBLOCK);
    wpaState(&w, WPA_DISCONNECTED);
    close(control[0]); close(control[1]); close(app[0]); close(app[1]);
    tunnel = (struct Tunnel){.control=-1, .fd=-1, .launcher=-1, .remote=0x01010101, .seconds=30};
  }
  for (unsigned udpPeer = 0; udpPeer < 2; udpPeer++) {
    int output[2]; pid_t server = -1;
    reset(); fake.benchSocket = -1;
    if (udpPeer) {
      assert(!pipe(output));
      server = fork(); assert(server >= 0);
      if (!server) {
        dup2(output[1], 1); close(output[0]); close(output[1]);
        execlp("python3", "python3", "tests/bench-peer.py", "0", "127.0.0.1", (char *)NULL);
        _exit(127);
      }
      close(output[1]);
      FILE *lines = fdopen(output[0], "r"); unsigned port = 0;
      assert(lines && fscanf(lines, "bench peer ready on UDP port %u", &port) == 1 && port);
      struct sockaddr_in address = {.sin_family=AF_INET, .sin_port=htons((uint16_t)port),
        .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
      const int buffer = 4 << 20;
      fake.benchSocket = socket(AF_INET, SOCK_DGRAM, 0);
      assert(fake.benchSocket > 0 &&
             !setsockopt(fake.benchSocket, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) &&
             !connect(fake.benchSocket, (struct sockaddr *)&address, sizeof(address)));
      output[1] = -1;
    }
    struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .htAmpdu=0x17, .htFirmware=true, .htEnabled=true, .qosEnabled=true};
    unsigned firmwareBox = 0;
    struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                          .keySet={[4]=true}, .lastLinkMs=monotonicMs(), .firmwareBox=&firmwareBox};
    struct LeaseState lease = {.start=monotonicMs(),
      .lease={.address=0x0a000002, .router=udpPeer ? 0x0a000001 : 0x0a000003, .mask=0xffffff00,
              .server=0x0a000001, .seconds=120, .renew=60, .rebind=105}};
    fake.negotiating = &w;
    fake.blockAck = udpPeer; fake.sequence = 4090; // Wraps during the run.
    fake.txRefuse = !udpPeer;
    tunnel = (struct Tunnel){.control=-1, .fd=-1, .launcher=-1, .bench=true, .gateway=!udpPeer,
                             .remote=udpPeer ? 0x0a000003 : 0x01010101};
    bench.probes = 5; bench.durationUs = 300000; bench.waitUs = 1000000;
    assert(!tunnelStart());
    assert(ipTest(NULL, &w, &lease, 3, NULL) == 0);
    assert(tunnel.fd == -1 && tunnel.control == -1 && bench.fd == -1 && !bench.running && bench.done);
    assert(bench.peer == 0x0a000003 && bench.udp == udpPeer && bench.rttCount == 5);
    if (udpPeer) {
      assert(bench.up.measured && bench.up.received && bench.up.received <= bench.up.sent);
      assert(bench.down.measured && bench.down.received && bench.down.received <= bench.down.sent);
      assert(!bench.echo.measured && usbOut.frames && fake.txAggregates); // Upload used packed USB OUTs.
      assert(fake.blockAck == 3 && w.baStats.accepted == 1 && w.baStats.held && !w.baStats.missing &&
             !w.baStats.timeouts && !w.baStats.late && !w.baStats.discarded &&
             w.baStats.mpdus == fake.sequence - 4090 && w.rxPn[4][0] == fake.benchPn);
      kill(server, SIGTERM); assert(waitpid(server, NULL, 0) == server);
      close(fake.benchSocket); close(output[0]);
    } else assert(bench.echo.measured && bench.echo.received == bench.echo.sent && !bench.up.measured);
    if (udpPeer) assert(fake.txAsked == 1 && w.baStats.txAccepted == 1 && w.baStats.txMpdus > bench.up.received);
    else assert(fake.txAsked == 3 && !w.baStats.txAccepted && !w.baStats.txMpdus);
    benchReport();
    assert(bench.rttUs[2] < 20000); // Sorted; an idle loop that ignores the host adds about 50 ms.
    wpaState(&w, WPA_DISCONNECTED); stopRxBa(&w);
  }
  tunnel = (struct Tunnel){.control=-1, .fd=-1, .launcher=-1, .remote=0x01010101, .seconds=30};
  puts("PASS: real tunnel loop answers ADDBA and restores multi-record BlockAck transfers across sequence wrap");
  puts("PASS: real tunnel loop asks for a transmit BlockAck agreement, aggregates after acceptance and sends plain frames after refusal or silence");
  puts("PASS: fw-bench through the real tunnel loop with fake USB: bench-peer.py UDP and gateway ICMP-only runs");
  reset(); eloop_destroy();
  puts("PASS: established tunnel negotiation: heartbeat, queued/resumed TX, lease expiry, cancellation, timeout and cleanup");
  puts("PASS: one general-mode session forwards two IPv4 peers bidirectionally with exact payload and gateway MAC checks");
  puts("PASS: multicast TX uses mapped MAC and RX authenticates GTK before exact host delivery");
  puts("PASS: limited/subnet broadcast uses all-ones MAC without ARP, with GTK-authenticated host delivery");
  struct WpaSession lost = {.state=WPA_DISCONNECTED, .failure=SESSION_LINK_LOST};
  struct LeaseState retained = {.start=monotonicMs(), .lease={.seconds=120}};
  assert(releaseDhcp(NULL, &lost, &retained, 1, 3, LIBUSB_ERROR_ACCESS) == LIBUSB_ERROR_ACCESS);
  assert(reconnectAgain(lost.failure, true, UINT_MAX, 0, false, true, true));
  const int releaseOutcomes[] = {0, LIBUSB_ERROR_ACCESS, LIBUSB_ERROR_NO_DEVICE,
    LIBUSB_ERROR_INTERRUPTED, SESSION_CLEANUP_FAILED, SESSION_LINK_LOST};
  for (unsigned i = 0; i < COUNT(releaseOutcomes); i++) {
    assert(releaseDhcp(NULL, &lost, &retained, 1, 3, releaseOutcomes[i]) ==
      (releaseOutcomes[i] ? releaseOutcomes[i] : LIBUSB_ERROR_ACCESS));
  }
  assert(!fake.controls); // No protected TX or other USB access after lost keys.
  struct WpaSession connected = {.state=WPA_COMPLETED};
  retained.phase = LEASE_EXPIRED;
  uint8_t noPacket[1] = {0};
  assert(sendLeased(NULL, &connected, &retained, noPacket, noPacket, 0) == SESSION_LEASE_LOST);
  assert(releaseDhcp(NULL, &connected, &retained, 1, 3, 0) == SESSION_LEASE_LOST);
  assert(releaseDhcp(NULL, &connected, &retained, 1, 3, SESSION_CLEANUP_FAILED) == SESSION_CLEANUP_FAILED);
  retained.start = UINT64_MAX;
  assert(releaseDhcp(NULL, &connected, &retained, 1, 3, SESSION_LEASE_LOST) == SESSION_CLEANUP_FAILED);
  assert(!fake.controls && !connected.txPn); // Expired address never reaches encryption/USB.
  reset();
  assert(openAdapter(NULL, &usb) == 0 && fake.frees == 1 && fake.claims == 1);
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_BUSY && fake.lists == 1);
  finish(&usb);
  reset(); fake.count = 2; fake.targets = 2; // Ignore an unrelated USB device.
  assert(openAdapter(NULL, &usb) == 0 && fake.opens == 1); finish(&usb);
  reset(); fake.count = 2; fake.targets = 3;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_BUSY && !usb && !fake.opens && fake.frees == 1);
  reset(); fake.targets = 0;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_NO_DEVICE && !usb && fake.frees == 1);
  reset(); fake.listError = LIBUSB_ERROR_IO;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_IO && !usb && !fake.frees);
  reset(); fake.descriptorError = LIBUSB_ERROR_IO;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_IO && !usb && fake.frees == 1);
  reset(); fake.descriptorError = LIBUSB_ERROR_NO_DEVICE;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_NO_DEVICE && !usb && fake.frees == 1);
  reset(); fake.openError = LIBUSB_ERROR_ACCESS;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_ACCESS && !usb && !fake.closes && fake.frees == 1);
  reset(); fake.claimError = LIBUSB_ERROR_BUSY;
  assert(openAdapter(NULL, &usb) == LIBUSB_ERROR_BUSY && !usb && fake.closes == 1 && fake.frees == 1);
  reset();
  assert(openAdapter(NULL, &usb) == 0);
  int cleanup = powerOff(usb);
  assert(!reconnectAgain(cleanup, false, 1, 0, false, true, false));
  assert(!reconnectAgain(cleanup, false, 1, 0, false, true, true));
  assert(afterCancellation(cleanup, true) == SESSION_CLEANUP_FAILED);
  finish(&usb);

  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  tunnel.control = pair[0];
  reset(); fake.absent = 2;
  assert(waitForAdapter(NULL, &usb, 2000) == 0 && fake.lists == 3 && fake.frees == 3);
  char heartbeat[3];
  assert(recv(pair[1], heartbeat, 3, MSG_WAITALL) == 3 && !memcmp(heartbeat, "HHH", 3));
  finish(&usb);
  reset(); fake.claimGone = 1;
  assert(waitForAdapter(NULL, &usb, 2000) == 0 && fake.lists == 2 && fake.closes == 1);
  finish(&usb);
  reset(); fake.count = 0;
  assert(waitForAdapter(NULL, &usb, 20) == LIBUSB_ERROR_TIMEOUT && !usb && fake.frees == 1);
  assert(largestPollTimeout <= 20);
  reset(); fake.listDelay = 5000;
  assert(waitForAdapter(NULL, &usb, 1) == LIBUSB_ERROR_TIMEOUT && !usb && fake.closes == 1);
  reset(); interrupted = 1;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_INTERRUPTED && !fake.lists);
  reset(); fake.cancel = true; fake.count = 0;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_INTERRUPTED && fake.frees == 1);
  reset(); fake.cancel = true;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_INTERRUPTED && !usb && fake.closes == 1);
  reset(); fake.openError = LIBUSB_ERROR_ACCESS;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_ACCESS && fake.lists == 1);
  reset(); fake.count = 0;
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    close(pair[0]); usleep(20000);
    _exit(send(pair[1], "E", 1, 0) == 1 ? 0 : 1);
  }
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && fake.lists == 1);
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  char error;
  assert(recv(pair[0], &error, 1, 0) == 1 && error == 'E');
  reset(); tunnel.requested = true;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && !fake.lists);
  tunnel.requested = false; tunnel.fd = pair[1];
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && !fake.lists);
  tunnel.fd = -1;
  assert(send(pair[1], "E", 1, 0) == 1);
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && !fake.lists);
  close(pair[1]);
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && !fake.lists);
  close(pair[0]); tunnel.control = -1;
  assert(waitForAdapter(NULL, &usb, 2000) == LIBUSB_ERROR_IO && !fake.lists);
  puts("PASS: real USB discovery/wait with fake transport: ownership, duplicates, removal races, timeout, cancellation and cleanup/helper gates");
  // Fake-USB STA CSA integration tests: countdown, immediate, quiet TX pause, readback failure,
  // VHT80->HT20 downgrade, invalid/disallowed target abort, and opt-in DFS client switch.
  {
    uint8_t csaEfuse[512] = {0};
    for (unsigned g = 0; g < 12; g++) csaEfuse[0x22 + g] = 24;
    csaEfuse[0x2d] = csaEfuse[0x2e] = 24;
    uint64_t t0 = monotonicMs();
    assert(t0 != UINT64_MAX);
    // 1. Non-quiet countdown (mode=0, count=4): no pause/retune before due, switches once due.
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .hasWmm=true, .qosEnabled=true,
                          .htOperation={36,0,0}};
      unsigned fwBox = 0;
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                             .lastLinkMs=t0, .firmwareBox=&fwBox,
                             .activeWmmAc={{0x03,0xa4,0,0},{0x27,0xa4,0,0},{0x42,0x43,0,0},{0x62,0x32,0,0}}};
      assert(staCsaObserve(&w.csa, 0, 44, 4, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0 + 100) == 0);
      assert(fake.registers[0x522] == 0x6b && (fake.rfRegisters[0x18] & 0xff) == 36 && !w.csaPaused);
      assert(serviceStaCsa(NULL, csaEfuse, &w, w.csa.switchAtMs) == 0);
      assert(fake.registers[0x522] == 0x6b && (fake.rfRegisters[0x18] & 0xff) == 44);
      assert(ap.channel == 44 && !w.csa.pending && !w.csaPaused && w.csa.events == 1);
    }
    // 2. Immediate switch (mode=0, count=0).
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .lastLinkMs=t0};
      assert(staCsaObserve(&w.csa, 0, 40, 0, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0) == 0);
      assert((fake.rfRegisters[0x18] & 0xff) == 40 && ap.channel == 40 &&
             fake.registers[0x522] == 0x6b && w.csa.events == 1);
    }
    // 3. Quiet mode (mode=1, count=4): pauses 0x522=0xff immediately, blocks flushEapol TX,
    //    then resumes oldPaused only after retune + readback succeed.
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                             .lastLinkMs=t0, .pendingLength=64};
      assert(staCsaObserve(&w.csa, 1, 44, 4, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0 + 10) == 0);
      assert(w.csaPaused && w.csaOldPaused == 0x6b && fake.registers[0x522] == 0xff);
      assert((fake.rfRegisters[0x18] & 0xff) == 36);
      assert(flushEapol(NULL, &w) == 0 && fake.tx == 0 && w.pendingLength == 64);
      assert(serviceStaCsa(NULL, csaEfuse, &w, w.csa.switchAtMs) == 0);
      assert(!w.csaPaused && fake.registers[0x522] == 0x6b &&
             (fake.rfRegisters[0x18] & 0xff) == 44 && ap.channel == 44 && w.csa.events == 1);
    }
    // 4. Quiet mode expiry without switching restores oldPaused on the original channel.
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .lastLinkMs=t0};
      assert(staCsaObserve(&w.csa, 1, 44, 4, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0 + 10) == 0 && w.csaPaused && fake.registers[0x522] == 0xff);
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0 + 3500) == 0);
      assert(!w.csa.pending && !w.csaPaused && fake.registers[0x522] == 0x6b &&
             (fake.rfRegisters[0x18] & 0xff) == 36);
    }
    // 5. Retune/readback failure leaves 0x522=0xff paused (never resumes TX on unverified channel).
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20; fake.iqRestoreMismatch = true;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .lastLinkMs=t0};
      assert(staCsaObserve(&w.csa, 1, 44, 0, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0) < 0);
      assert(fake.registers[0x522] == 0xff && w.csaPaused && !w.csa.pending && ap.channel == 36);
    }
    // 6. VHT80 -> HT20 fallback when target channel cannot keep 80 MHz operation params (36 -> 149).
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 42;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .ht40=true, .vht=true, .vht80=true,
                          .hasHt=true, .hasHtOperation=true, .hasVht=true, .hasVhtOperation=true,
                          .hasWmm=true, .htFirmware=true, .htEnabled=true, .qosEnabled=true,
                          .htCapabilities=2, .htMcs={255}, .htOperation={36,5,0},
                          .vhtRxMap=0xffea, .vhtOperation={1,42,0,0xfc,0xff}};
      unsigned fwBox = 0;
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                             .lastLinkMs=t0, .firmwareBox=&fwBox,
                             .activeWmmAc={{0x03,0xa4,0,0},{0x27,0xa4,0,0},{0x42,0x43,0,0},{0x62,0x32,0,0}}};
      assert(staCsaObserve(&w.csa, 0, 149, 0, 80, 1, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0) == 0);
      assert(ap.channel == 149 && !ap.ht40 && !ap.vht && !ap.vht80 && (ap.htOperation[1] & 7) == 0);
      assert(fake.registers[0x522] == 0x6b && (fake.rfRegisters[0x18] & 0xff) == 149);
    }
    // 7. Invalid/disallowed targets (ch 14, cross-band, DFS without opt-in, bad DFS EFUSE)
    //    abort cleanly before touching RF 0x18 and leave 0x522=0xff.
    for (unsigned bad = 0; bad < 4; bad++) {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      uint8_t badEfuse[512]; memcpy(badEfuse, csaEfuse, sizeof(badEfuse));
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .lastLinkMs=t0};
      w.csa = (struct StaCsa){.pending=true, .mode=0, .switchAtMs=t0, .lastSeenMs=t0,
        .targetChannel=bad == 0 ? 14 : bad == 1 ? 6 : 52};
      if (bad == 3) { dfsClientOptIn = true; badEfuse[0x24] = 0xff; }
      assert(serviceStaCsa(NULL, badEfuse, &w, t0) == LIBUSB_ERROR_NOT_SUPPORTED);
      dfsClientOptIn = false;
      assert((fake.rfRegisters[0x18] & 0xff) == 36 && fake.registers[0x522] == 0xff);
      assert(w.csaPaused && !w.csa.pending && w.state == WPA_DISCONNECTED && w.failure == SESSION_LINK_LOST);
    }
    // 8. Valid opt-in DFS client CSA (36 -> 52) switches with capped DFS TXAGC (<= 30 = 15 dBm)
    //    and keeps TX paused (listen-before-talk) until a valid AP beacon is heard on ch 52.
    {
      reset(); fake.registerIo = true; fake.iqWidth = 20;
      fake.registers[0x41a] = 0x30; fake.registers[0x522] = 0x6b;
      fake.rfRegisters[0x18] = 36 | 0xc00;
      struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .ssid="DfsAp", .ssidLength=5};
      struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .lastLinkMs=t0};
      dfsClientOptIn = true;
      assert(staCsaObserve(&w.csa, 1, 52, 0, 20, 0, t0));
      assert(serviceStaCsa(NULL, csaEfuse, &w, t0) == 0);
      dfsClientOptIn = false;
      assert((fake.rfRegisters[0x18] & 0xff) == 52 && ap.channel == 52 &&
             fake.registers[0x522] == 0xff && w.csaPaused && w.dfsBeaconWait && w.csa.events == 1);
      for (unsigned reg = 0xc24; reg <= 0xc33; reg++) assert(fake.registers[reg] <= 30);
      // Hearing a valid AP beacon on ch 52 clears dfsBeaconWait and resumes TX queues.
      uint8_t bcn[64] = {0x80, 0, 0, 0, 0xff,0xff,0xff,0xff,0xff,0xff,
                         2,0,0,0,0,1, 2,0,0,0,0,1};
      size_t blen = 36;
      bcn[blen++] = 0; bcn[blen++] = 5; memcpy(bcn + blen, "DfsAp", 5); blen += 5;
      bcn[blen++] = 3; bcn[blen++] = 1; bcn[blen++] = 52;
      WPA_PUT_LE32(bcn + blen, (uint32_t)crc32(0, bcn, (uInt)blen));
      blen += 4;
      uint8_t plain[4096];
      (void)receiveWpa(&w, bcn, blen, plain);
      assert(w.dfsBeaconReady && serviceStaCsa(NULL, csaEfuse, &w, t0 + 100) == 0);
      assert(fake.registers[0x522] == 0x6b && !w.csaPaused && !w.dfsBeaconWait);
    }
    puts("PASS: fake-USB STA CSA countdown, immediate, quiet TX pause/expiry, readback abort, VHT80 downgrade, invalid target rejection and DFS cap");
  }

  // Sidecar capture + keylog integration: real flushEapol/sendProtected/dataTest tap,
  // 0600 permissions, TSFT stability, independent verify-monitor.py & tcpdump checks.
  {
    char pcapPath[] = "/tmp/t2u-sidecar-it.XXXXXX";
    char keylogPath[] = "/tmp/t2u-sidecar-kl.XXXXXX";
    int pfd = mkstemp(pcapPath), kfd = mkstemp(keylogPath);
    assert(pfd >= 0 && kfd >= 0);
    close(pfd); close(kfd);
    assert(chmod(pcapPath, 0644) == 0 && chmod(keylogPath, 0644) == 0);
    sidecar = (struct SidecarState){.fd = sidecarOpenOutput(pcapPath)};
    sidecarKeylogFd = sidecarOpenOutput(keylogPath);
    struct stat stP, stK;
    assert(sidecar.fd >= 0 && sidecarKeylogFd >= 0);
    assert(fstat(sidecar.fd, &stP) == 0 && (stP.st_mode & 0777) == 0600);
    assert(fstat(sidecarKeylogFd, &stK) == 0 && (stK.st_mode & 0777) == 0600);
    assert(sidecarPcapInitFd(sidecar.fd) == 0);

    // Emit realistic mixed frames (legacy, HT, VHT, bad FCS, TSFT wrap, TX data).
    uint8_t mgmt[64] = {0x80, 0x00, 0, 0, 0xff,0xff,0xff,0xff,0xff,0xff,
                        2,0,0,0,0,1, 2,0,0,0,0,1};
    WPA_PUT_LE32(mgmt + sizeof(mgmt) - 4, (uint32_t)crc32(0, mgmt, sizeof(mgmt) - 4));
    uint8_t dataBody[80] = {0x08, 0x41, 0, 0, 2,0,0,0,0,1, 2,0,0,0,0,2, 2,0,0,0,0,1};
    WPA_PUT_LE32(dataBody + sizeof(dataBody) - 4, (uint32_t)crc32(0, dataBody, sizeof(dataBody) - 4));
    uint8_t badBody[64];
    memcpy(badBody, mgmt, sizeof(badBody));
    badBody[sizeof(badBody) - 1] ^= 0xff;
    struct RxRecord leg = {.frame=mgmt, .length=sizeof(mgmt), .rate=4, .tsf=0xfffffff0u,
                           .hasSignal=true, .signalDbm=-58};
    struct RxRecord ht = {.frame=dataBody, .length=sizeof(dataBody), .rate=19, .bandwidth=1,
                          .codingFlags=1, .tsf=10u, .hasSignal=true, .signalDbm=-62};
    struct RxRecord vht = {.frame=dataBody, .length=sizeof(dataBody), .rate=46, .bandwidth=2,
                           .codingFlags=3, .tsf=20u, .hasSignal=true, .signalDbm=-65};
    struct RxRecord bad = {.frame=badBody, .length=sizeof(badBody), .rate=4, .crcError=true, .tsf=30u};
    assert(sidecarRecordRx(&sidecar, &leg, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &ht, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &vht, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &bad, 36, sidecarNowWallUs()) == 0);
    // Synthesized TX EAPOL-like frame must keep tsfExt at 0x10000001e.
    assert(sidecarRecordTxMpdu(&sidecar, dataBody, 56, 36, sidecarNowWallUs()) == 0);
    assert(sidecar.saved == 5 && sidecar.tsfExt == 0x10000001eULL);
    assert(sidecarClose(&sidecar) == 0);

    // Keylog write (own-session PMK line, 0600, zeroed stack buffer).
    uint8_t testPmk[32];
    for (unsigned i = 0; i < sizeof(testPmk); i++) testPmk[i] = (uint8_t)(0xa0u + i);
    sidecarKeylogWritten = false;
    assert(sidecarKeylogWritePmk(testPmk) == 0);
    sidecarKeylogClose();
    forced_memzero(testPmk, sizeof(testPmk));
    int klRead = open(keylogPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    assert(klRead >= 0);
    char klBuf[128] = {0};
    assert(read(klRead, klBuf, sizeof(klBuf)) == 77);
    close(klRead);
    assert(strncmp(klBuf, "\"wpa-psk\",\"", 11) == 0 && strcmp(klBuf + 75, "\"\n") == 0);

    // Real dataTest/ipTest path taps RX without interfering when sidecar is open.
    sidecar = (struct SidecarState){.fd = sidecarOpenOutput(pcapPath)};
    assert(sidecar.fd >= 0 && sidecarPcapInitFd(sidecar.fd) == 0);
    // Rewrite mixed frames before calling external parsers.
    assert(sidecarRecordRx(&sidecar, &leg, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &ht, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &vht, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordRx(&sidecar, &bad, 36, sidecarNowWallUs()) == 0);
    assert(sidecarRecordTxMpdu(&sidecar, dataBody, 56, 36, sidecarNowWallUs()) == 0);
    // Verify real flushEapol TX records after successful transmitFrame (and skips on TX failure)
    // without mutating sidecar.tsfExt, and real sendProtected skips HW-crypto plaintext TX.
    struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
    uint64_t savedBeforeTx = sidecar.saved, tsfBeforeTx = sidecar.tsfExt;
    struct WpaSession txw = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_4WAY_HANDSHAKE,
                             .lastLinkMs=monotonicMs()};
    txw.pendingLength = 40 + 56;
    memcpy(txw.pending + 40, dataBody, 56);
    reset(); fake.ring = ""; fake.outFailAt = 1; fake.outError = LIBUSB_ERROR_NO_DEVICE;
    assert(flushEapol(NULL, &txw) == LIBUSB_ERROR_NO_DEVICE);
    assert(sidecar.saved == savedBeforeTx);
    txw.pendingLength = 40 + 56;
    memcpy(txw.pending + 40, dataBody, 56);
    reset(); fake.ring = ""; fake.outFailAt = 999;
    assert(flushEapol(NULL, &txw) == 0);
    assert(sidecar.saved == savedBeforeTx + 1 && sidecar.tsfExt == tsfBeforeTx);
    // sendProtected records SW-encrypted TX and skips HW-crypto plaintext TX.
    txw.state = WPA_COMPLETED; txw.keySet[4] = true; txw.hwCryptoActive = false;
    uint8_t snap[16] = {0xaa,0xaa,3,0,0,0,8,0, 1,2,3,4,5,6,7,8};
    assert(sendProtected(NULL, &txw, ap.bssid, snap, sizeof(snap)) == 0);
    assert(sidecar.saved == savedBeforeTx + 2 && sidecar.tsfExt == tsfBeforeTx);
    txw.hwCryptoActive = true;
    assert(sendProtected(NULL, &txw, ap.bssid, snap, sizeof(snap)) == 0);
    assert(sidecar.saved == savedBeforeTx + 2 && sidecar.tsfExt == tsfBeforeTx);
    // Run dataTest with fake USB unplug path (must still return LIBUSB_ERROR_NO_DEVICE).
    struct WpaSession neg = {.ap=&ap, .own={2,0,0,0,0,2},
      .state=WPA_4WAY_HANDSHAKE, .lastLinkMs=monotonicMs(), .keySet={[4]=true}};
    reset(); fake.negotiating = &neg; fake.resume = 1;
    assert(dataTest(NULL, &neg, 1, NULL) == LIBUSB_ERROR_NO_DEVICE);
    assert(sidecarClose(&sidecar) == 0);

    // Verify generated PCAP with independent Python parser AND tcpdump -nn -r.
    extern char **environ;
    char *verifyArgv[] = {"python3", "tests/verify-monitor.py", pcapPath,
                          "--channel", "36", "--width", "80", NULL};
    pid_t pid = -1;
    int rc = 0;
    assert(posix_spawnp(&pid, "python3", NULL, NULL, verifyArgv, environ) == 0);
    assert(waitpid(pid, &rc, 0) == pid && WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
    int devnull = open("/dev/null", O_WRONLY);
    assert(devnull >= 0);
    posix_spawn_file_actions_t fa;
    assert(posix_spawn_file_actions_init(&fa) == 0);
    assert(posix_spawn_file_actions_adddup2(&fa, devnull, STDOUT_FILENO) == 0);
    assert(posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO) == 0);
    char *tcpdumpArgv[] = {"/usr/sbin/tcpdump", "-nn", "-r", pcapPath, NULL};
    assert(posix_spawn(&pid, "/usr/sbin/tcpdump", &fa, NULL, tcpdumpArgv, environ) == 0);
    assert(waitpid(pid, &rc, 0) == pid && WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
    posix_spawn_file_actions_destroy(&fa);
    close(devnull);

    reset();
    unlink(pcapPath);
    unlink(keylogPath);
    puts("PASS: sidecar capture/keylog integration verified with verify-monitor.py and tcpdump");
  }

  // Fake-USB end-to-end WPS & DPP onboarding loops (Auth/Assoc/EAPOL M1-M8 + frag ACK,
  // 64-hex PSK, authorized PIN, bad PIN/timeout secret wipe, DPP Auth+GAS passphrase/PSK, DFS guard).
  {
    uint8_t onbEfuse[512] = {0};
    const uint8_t apBssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x11};
    const uint8_t staMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    memcpy(onbEfuse + 0x107, staMac, 6);
    onbEfuse[0x22] = 28; // ch 36 5G PG base
    onbEfuse[0x24] = 28; // ch 52 DFS PG base
    onbEfuse[0x16] = 28; // ch 1 2.4G PG base
    onbEfuse[0x18] = 28; // ch 6 2.4G PG base

    unsigned savedStep = wpsDppStepTimeoutMs, savedTotal = wpsDppTotalTimeoutMs;
    unsigned savedScan = wpsDppScanDwellMs, savedTarget = wpsDppTargetDwellMs;
    unsigned savedDpp = dppDwellMs, savedRetries = wpsDppMaxRetries;
    wpsDppStepTimeoutMs = 80; wpsDppTotalTimeoutMs = 400;
    wpsDppScanDwellMs = 40; wpsDppTargetDwellMs = 80;
    dppDwellMs = 120; wpsDppMaxRetries = 2;

    // 1. WPS PBC full OTA with fragmented M8 (proves WSC_FRAG_ACK + no RSN IE + QSEL=18 + Deauth + PMK).
    {
      const char *ssid = "FakeWpsPbc", *pass = "FakeWpsPass2026";
      onbFakeReset(false, apBssid, staMac, 36);
      onbFake.fragM8 = true;
      assert(wpsRegistrarInit(&onbFake.reg, apBssid, ssid, (const uint8_t *)pass,
                              strlen(pass), true, NULL) == 0);
      onbEnqueueBeacon(ssid, apBssid, 36, true, false);
      struct WpsDppConfig cfg = {.wpsPbc = true};
      struct WpsDppOnboardResult out;
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) == 0);
      uint8_t expPmk[32]; assert(wifiPmk(ssid, pass, expPmk) == 0);
      assert(!out.isDpp && out.channel == 36 && out.hasPassphrase &&
             strcmp(out.ssid, ssid) == 0 && strcmp(out.passphrase, pass) == 0 &&
             memcmp(out.pmk, expPmk, 32) == 0);
      assert(onbFake.sawAuth && onbFake.sawAssoc && onbFake.sawWscIe && !onbFake.sawRsnIe &&
             onbFake.regGotStart && onbFake.regGotId && onbFake.sawFragAck &&
             onbFake.sawWscDone && onbFake.sawDeauth && fake.registers[0x522] == 0xff);
      forced_memzero(&out, sizeof(out));
    }
    // 2. WPS 64-hex PSK credential (hasPassphrase == false, decoded PMK).
    {
      const char *ssid = "FakeWpsHex";
      const char *hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      uint8_t expPmk[32]; assert(hexstr2bin(hex, expPmk, 32) == 0);
      onbFakeReset(false, apBssid, staMac, 36);
      assert(wpsRegistrarInit(&onbFake.reg, apBssid, ssid, (const uint8_t *)hex,
                              64, true, NULL) == 0);
      onbEnqueueBeacon(ssid, apBssid, 36, true, false);
      struct WpsDppConfig cfg = {.wpsPbc = true};
      struct WpsDppOnboardResult out;
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) == 0);
      assert(!out.hasPassphrase && strcmp(out.ssid, ssid) == 0 &&
             memcmp(out.pmk, expPmk, 32) == 0 && fake.registers[0x522] == 0xff);
      forced_memzero(&out, sizeof(out));
    }
    // 3. WPS authorized PIN succeeds; wrong PIN fails and wipes out + deauths.
    {
      const char *ssid = "FakeWpsPin", *pass = "PinSecretPass2026";
      onbFakeReset(false, apBssid, staMac, 36);
      assert(wpsRegistrarInit(&onbFake.reg, apBssid, ssid, (const uint8_t *)pass,
                              strlen(pass), false, "12345670") == 0);
      onbEnqueueBeacon(ssid, apBssid, 36, false, true);
      struct WpsDppConfig cfg = {.wpsPinSet = true, .wpsPin = "12345670"};
      struct WpsDppOnboardResult out;
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) == 0);
      assert(out.hasPassphrase && strcmp(out.passphrase, pass) == 0 && onbFake.sawDeauth);
      forced_memzero(&out, sizeof(out));

      onbFakeReset(false, apBssid, staMac, 36);
      assert(wpsRegistrarInit(&onbFake.reg, apBssid, ssid, (const uint8_t *)pass,
                              strlen(pass), false, "87654325") == 0);
      onbEnqueueBeacon(ssid, apBssid, 36, false, true);
      memset(&out, 0xa5, sizeof(out));
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) < 0);
      assert(wpsDppBufAllZero(&out, sizeof(out)) && onbFake.sawDeauth && fake.registers[0x522] == 0xff);
    }
    // 4. WPS timeout retries & wipes out; DFS channel rejected without --dfs-client.
    {
      const char *ssid = "FakeWpsTimeout";
      onbFakeReset(false, apBssid, staMac, 36);
      onbFake.dropAfterId = true;
      onbEnqueueBeacon(ssid, apBssid, 36, true, false);
      struct WpsDppConfig cfg = {.wpsPbc = true};
      struct WpsDppOnboardResult out;
      memset(&out, 0xa5, sizeof(out));
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) == LIBUSB_ERROR_TIMEOUT);
      assert(wpsDppBufAllZero(&out, sizeof(out)) && onbFake.sawDeauth && fake.registers[0x522] == 0xff);

      onbFakeReset(false, apBssid, staMac, 52);
      dfsClientOptIn = false;
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 52, &cfg, &out) == LIBUSB_ERROR_NOT_SUPPORTED);
      assert(!onbFake.sawAuth && !onbFake.sawAssoc);
    }
    // 4b. WPS rejects unsupported credential auth/encr (WPA1+TKIP, WPA2+TKIP) before handoff.
    for (int mode = 0; mode < 2; mode++) {
      const char *ssid = mode == 0 ? "FakeWpsWpa1" : "FakeWpsTkip";
      const char *pass = "LegacyPass2026";
      onbFakeReset(false, apBssid, staMac, 36);
      assert(wpsRegistrarInit(&onbFake.reg, apBssid, ssid, (const uint8_t *)pass,
                              strlen(pass), true, NULL) == 0);
      if (mode == 0) {
        onbFake.reg.ctx.ap_auth_type = WPS_AUTH_WPAPSK;
        onbFake.reg.ctx.ap_encr_type = WPS_ENCR_TKIP;
        onbFake.reg.ctx.auth_types = WPS_AUTH_WPAPSK;
        onbFake.reg.ctx.encr_types = WPS_ENCR_TKIP;
        onbFake.reg.ctx.encr_types_wpa = WPS_ENCR_TKIP;
      } else {
        onbFake.reg.ctx.ap_auth_type = WPS_AUTH_WPA2PSK;
        onbFake.reg.ctx.ap_encr_type = WPS_ENCR_TKIP;
        onbFake.reg.ctx.encr_types = WPS_ENCR_TKIP;
        onbFake.reg.ctx.encr_types_rsn = WPS_ENCR_TKIP;
      }
      onbEnqueueBeacon(ssid, apBssid, 36, true, false);
      struct WpsDppConfig cfg = {.wpsPbc = true};
      struct WpsDppOnboardResult out;
      memset(&out, 0xa5, sizeof(out));
      assert(wpsOnboardRadio(NULL, onbEfuse, ssid, 36, &cfg, &out) == LIBUSB_ERROR_ACCESS);
      assert(onbFake.sawWscDone && wpsDppBufAllZero(&out, sizeof(out)) &&
             onbFake.sawDeauth && fake.registers[0x522] == 0xff);
    }
    // 5. DPP full OTA (Presence Announcement -> Auth Req -> Resp -> Conf -> GAS Req -> Resp) passphrase & raw PSK.
    for (int mode = 0; mode < 2; mode++) {
      const char *dppSsid = mode == 0 ? "FakeDppPass" : "FakeDppPsk";
      const char *dppPass = "DppSecretPass2026";
      const uint8_t rawPsk[32] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
      };
      onbFakeReset(true, apBssid, staMac, 36);
      assert(dppGenerateBootstrap(&onbFake.cfgBoot, apBssid, "115/36") == 0);
      char sHex[65], vHex[65];
      wpa_snprintf_hex(sHex, sizeof(sHex), (const u8 *)dppSsid, strlen(dppSsid));
      if (mode == 0) {
        wpa_snprintf_hex(vHex, sizeof(vHex), (const u8 *)dppPass, strlen(dppPass));
        snprintf(onbFake.dppConfParams, sizeof(onbFake.dppConfParams),
                 "conf=sta-psk ssid=%s pass=%s", sHex, vHex);
      } else {
        wpa_snprintf_hex(vHex, sizeof(vHex), rawPsk, 32);
        snprintf(onbFake.dppConfParams, sizeof(onbFake.dppConfParams),
                 "conf=sta-psk ssid=%s psk=%s", sHex, vHex);
      }
      struct WpsDppOnboardResult out;
      assert(dppOnboardRadio(NULL, onbEfuse, onbFake.cfgBoot.uri, 36, &out) == 0);
      assert(out.isDpp && out.channel == 36 && strcmp(out.ssid, dppSsid) == 0);
      assert(onbFake.sawDppPa && onbFake.sawDppAuthReq &&
             onbFake.sawDppAuthConf && onbFake.sawDppGasReq && fake.registers[0x522] == 0xff);
      if (mode == 0) {
        uint8_t expPmk[32]; assert(wifiPmk(dppSsid, dppPass, expPmk) == 0);
        assert(out.hasPassphrase && strcmp(out.passphrase, dppPass) == 0 &&
               memcmp(out.pmk, expPmk, 32) == 0);
      } else {
        assert(!out.hasPassphrase && memcmp(out.pmk, rawPsk, 32) == 0);
      }
      forced_memzero(&out, sizeof(out));
    }
    // 6. DPP DFS-only URI rejected before TX; DPP timeout wipes out.
    {
      onbFakeReset(true, apBssid, staMac, 52);
      assert(dppGenerateBootstrap(&onbFake.cfgBoot, apBssid, "118/52") == 0);
      struct WpsDppOnboardResult out;
      memset(&out, 0xa5, sizeof(out));
      assert(dppOnboardRadio(NULL, onbEfuse, onbFake.cfgBoot.uri, 0, &out) == LIBUSB_ERROR_NOT_SUPPORTED);
      assert(wpsDppBufAllZero(&out, sizeof(out)) && !onbFake.sawDppPa);

      onbFakeReset(true, apBssid, staMac, 36);
      onbFake.dppDropAll = true;
      assert(dppGenerateBootstrap(&onbFake.cfgBoot, apBssid, "115/36") == 0);
      memset(&out, 0xa5, sizeof(out));
      assert(dppOnboardRadio(NULL, onbEfuse, onbFake.cfgBoot.uri, 36, &out) == LIBUSB_ERROR_TIMEOUT);
      assert(wpsDppBufAllZero(&out, sizeof(out)) && fake.registers[0x522] == 0xff);

      // Auth failure (bad R-auth -> remove_on_tx_status / DPP_STATUS_AUTH_FAILURE)
      // sends Confirm but MUST NOT send GAS Config Req.
      onbFakeReset(true, apBssid, staMac, 36);
      onbFake.dppCorruptRAuth = true;
      assert(dppGenerateBootstrap(&onbFake.cfgBoot, apBssid, "115/36") == 0);
      memset(&out, 0xa5, sizeof(out));
      assert(dppOnboardRadio(NULL, onbEfuse, onbFake.cfgBoot.uri, 36, &out) == LIBUSB_ERROR_ACCESS);
      assert(onbFake.sawDppAuthReq && onbFake.sawDppAuthConf && !onbFake.sawDppGasReq);
      assert(wpsDppBufAllZero(&out, sizeof(out)) && fake.registers[0x522] == 0xff);
    }

    dppAuthFreeClean(onbFake.cfgAuth);
    dppBootstrapDeinit(&onbFake.cfgBoot);
    wpsPeerDeinit(&onbFake.reg);
    memset(&onbFake, 0, sizeof(onbFake));
    wpsDppStepTimeoutMs = savedStep; wpsDppTotalTimeoutMs = savedTotal;
    wpsDppScanDwellMs = savedScan; wpsDppTargetDwellMs = savedTarget;
    dppDwellMs = savedDpp; wpsDppMaxRetries = savedRetries;
    reset();
    puts("PASS: fake-USB WPS (PBC+fragM8+hex+PIN+badPIN+timeout+DFS) and DPP (Auth+GAS+PSK+timeout+DFS) onboarding");
  }
  {
    // IEEE 802.11r Over-the-Air FT roam (direct WPA_COMPLETED CCMP data without 4-way handshake),
    // rejected FT Auth/Reassoc fallback, and full secret wiping on disconnect.
    const uint8_t ap1[6] = {2, 0xaa, 0xbb, 0, 0, 1};
    const uint8_t ap2[6] = {2, 0xaa, 0xbb, 0, 0, 2};
    const uint8_t r1kh1[6] = {2, 0x10, 0, 0, 0, 1};
    const uint8_t r1kh2[6] = {2, 0x10, 0, 0, 0, 2};
    const uint8_t mdid[2] = {0x46, 0x54};
    const uint8_t r0khId[] = "r0kh.ft.test";
    const size_t r0khIdLen = sizeof(r0khId) - 1;
    const uint8_t pmk[32] = {
      0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,
      0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40
    };
    uint8_t efuse[512] = {0};
    for (unsigned g = 0; g < 5; g++) efuse[0x10 + g] = efuse[0x16 + g] = 32;
    efuse[0x22] = efuse[0x23] = 25;
    efuse[0x107] = 2; efuse[0x10c] = 2;
    const uint8_t *own = efuse + 0x107;
    uint8_t rsnIe[64];
    size_t rsnLen = ftBuildRsnIe(WPA_KEY_MGMT_FT_PSK, 0, NULL, false, rsnIe, NULL, NULL);
    struct Beacon ap2B = {.bssid={2,0xaa,0xbb,0,0,2}, .ssid="FT-Test", .ssidLength=7,
      .channel=36, .rates={12,18,24,36,48,72,96,108}, .rateCount=8,
      .capability=1, .privacy=true, .hasMdie=true, .mdid={0x46,0x54}, .rsnLength=(uint16_t)rsnLen};
    memcpy(ap2B.rsn, rsnIe, rsnLen);
    uint8_t initIes[256], zeroNonce[32] = {0};
    size_t ip = 0;
    memcpy(initIes + ip, rsnIe, rsnLen); ip += rsnLen;
    ip += ftAppendMdie(initIes + ip, sizeof(initIes) - ip, mdid, 0);
    ip += ftTestBuildFtieIe(initIes + ip, 0, NULL, zeroNonce, zeroNonce,
                            r1kh1, r0khId, r0khIdLen, NULL, 0, NULL, 0);
    bool savedFtOptIn = ftOptIn;
    ftOptIn = true;
    uint8_t zeroCache[sizeof(activeFtCache)] = {0};
    for (unsigned ftCase = 1; ftCase <= 3; ftCase++) {
      reset(); fake.registerIo = true; fake.ftCase = ftCase;
      fake.registers[0x522] = 0xff;
      memcpy(fake.ftAp1, ap1, 6); memcpy(fake.ftAp2, ap2, 6);
      memcpy(fake.ftOwn, own, 6); memcpy(fake.ftMdid, mdid, 2);
      memcpy(fake.ftR0khId, r0khId, r0khIdLen); fake.ftR0khIdLen = r0khIdLen;
      memcpy(fake.ftR1kh2, r1kh2, 6);
      for (unsigned i = 0; i < 32; i++) fake.ftAnonce[i] = (uint8_t)(0x70 + i);
      for (unsigned i = 0; i < 16; i++) fake.ftGtk[i] = (uint8_t)(0xa0 + i);
      fake.ftAp2Beacon = ap2B;
      assert(ftCacheDeriveInitial(&activeFtCache, pmk, 32, ap2B.ssid, ap2B.ssidLength,
                                  own, ap1, WPA_KEY_MGMT_FT_PSK, initIes, ip) == 0);
      memcpy(fake.ftPmkR0, activeFtCache.pmkR0, 32);
      memcpy(fake.ftPmkR0Name, activeFtCache.pmkR0Name, 16);
      int rc = joinTest(NULL, efuse, &ap2B, ftCase == 1 ? pmk : NULL, ftCase == 1 ? 1 : 0);
      if (ftCase == 1) {
        assert(rc == LIBUSB_ERROR_NO_DEVICE && fake.ftDataOk && fake.tx == 3);
      } else {
        assert(rc == 0 && fake.ftFallbackAuthSeen && fake.ftFallbackAssocSeen);
      }
      assert(!memcmp(&activeFtCache, zeroCache, sizeof(activeFtCache)));
      forced_memzero(&fake.ftApPtk, sizeof(fake.ftApPtk));
      forced_memzero(&fake.ftApSession, sizeof(fake.ftApSession));
    }
    ftOptIn = savedFtOptIn;
    reset();
    puts("PASS: fake-USB 802.11r Over-the-Air FT roam (direct CCMP without 4-way), Auth/Reassoc rejection fallback, and secret wiping");
  }
  return 0;
}
