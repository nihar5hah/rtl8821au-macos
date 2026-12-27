#ifndef T2U_IPV6_H
#define T2U_IPV6_H

// End-to-end IPv6 STA support: EUI-64 SLAAC, Router Solicitation / Advertisement
// (SLLAO, PIO /64, MTU, RDNSS), DAD, Neighbor Advertisement responder, 8-entry
// neighbor cache, and Darwin utun AF_INET6 (30) framing.

struct TunnelRequest6 {
  uint8_t flags; // bit 0: ll6, bit 1: global6, bit 2: dns6[0], bit 3: dns6[1]
  uint8_t reserved;
  struct in6_addr ll6, global6, dns6[2];
};

struct RaInfo {
  bool valid, hasPrefix, hasRouterMac;
  uint16_t routerLifetime;
  uint32_t mtu;
  struct in6_addr routerLl;
  uint8_t routerMac[6];
  uint8_t prefix[8];
  uint8_t dnsCount;
  struct in6_addr dns[2];
};

struct Neighbor6 {
  struct in6_addr addr;
  uint8_t mac[6];
  bool valid;
  uint64_t confirmedAt, probedAt;
  unsigned probes;
  uint8_t pending[1508];
  size_t pendingLen;
};

struct Ipv6State {
  bool enabled, hasLl, hasGlobal, hasRouter, dadSent, dadDone, helperConfigured;
  uint8_t ownMac[6];
  struct in6_addr ll6, global6, routerLl, dns[2];
  uint8_t routerMac[6], prefix[8], dnsCount;
  uint64_t dadAt, rsNextAt;
  unsigned rsSent;
  struct Neighbor6 neighbors[8];
};

static void eui64LinkLocal(const uint8_t mac[6], struct in6_addr *out) {
  memset(out, 0, sizeof(*out));
  out->s6_addr[0] = 0xfe; out->s6_addr[1] = 0x80;
  out->s6_addr[8]  = mac[0] ^ 0x02;
  out->s6_addr[9]  = mac[1];
  out->s6_addr[10] = mac[2];
  out->s6_addr[11] = 0xff;
  out->s6_addr[12] = 0xfe;
  out->s6_addr[13] = mac[3];
  out->s6_addr[14] = mac[4];
  out->s6_addr[15] = mac[5];
}

static void eui64Global(const uint8_t prefix[8], const uint8_t mac[6], struct in6_addr *out) {
  memcpy(out->s6_addr, prefix, 8);
  out->s6_addr[8]  = mac[0] ^ 0x02;
  out->s6_addr[9]  = mac[1];
  out->s6_addr[10] = mac[2];
  out->s6_addr[11] = 0xff;
  out->s6_addr[12] = 0xfe;
  out->s6_addr[13] = mac[3];
  out->s6_addr[14] = mac[4];
  out->s6_addr[15] = mac[5];
}

static bool ipv6MulticastMac(const struct in6_addr *dst, uint8_t mac[6]) {
  if (!dst || dst->s6_addr[0] != 0xff) return false;
  mac[0] = 0x33; mac[1] = 0x33;
  mac[2] = dst->s6_addr[12]; mac[3] = dst->s6_addr[13];
  mac[4] = dst->s6_addr[14]; mac[5] = dst->s6_addr[15];
  return true;
}

static void solicitedNode6(const struct in6_addr *addr, struct in6_addr *mcast) {
  memset(mcast, 0, sizeof(*mcast));
  mcast->s6_addr[0] = 0xff; mcast->s6_addr[1] = 0x02;
  mcast->s6_addr[11] = 0x01; mcast->s6_addr[12] = 0xff;
  mcast->s6_addr[13] = addr->s6_addr[13];
  mcast->s6_addr[14] = addr->s6_addr[14];
  mcast->s6_addr[15] = addr->s6_addr[15];
}

static uint16_t icmp6Checksum(const struct in6_addr *src, const struct in6_addr *dst,
                              const uint8_t *icmp, size_t icmpLen) {
  uint32_t sum = 0;
  for (size_t i = 0; i < 16; i += 2) {
    sum += ((uint32_t)src->s6_addr[i] << 8) | src->s6_addr[i + 1];
    sum += ((uint32_t)dst->s6_addr[i] << 8) | dst->s6_addr[i + 1];
  }
  sum += (uint32_t)icmpLen;
  sum += 58u; // IPPROTO_ICMPV6
  for (size_t i = 0; i + 1 < icmpLen; i += 2)
    sum += ((uint32_t)icmp[i] << 8) | icmp[i + 1];
  if (icmpLen & 1) sum += (uint32_t)icmp[icmpLen - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  return (uint16_t)(~sum);
}

static size_t solicitRouter6Packet(uint8_t out[64], const struct in6_addr *src,
                                   const uint8_t mac[6]) {
  static const uint8_t snap[8] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  static const uint8_t allRouters[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,2};
  memset(out, 0, 64);
  memcpy(out, snap, 8);
  uint8_t *ip = out + 8;
  ip[0] = 0x60;
  WPA_PUT_BE16(ip + 4, 16); // ICMPv6 RS (8B) + SLLAO (8B)
  ip[6] = 58; ip[7] = 255;
  memcpy(ip + 8, src->s6_addr, 16);
  memcpy(ip + 24, allRouters, 16);
  uint8_t *icmp = ip + 40;
  icmp[0] = 133; icmp[1] = 0; // Router Solicitation
  icmp[8] = 1; icmp[9] = 1;   // Option 1: Source Link-Layer Address (8B)
  memcpy(icmp + 10, mac, 6);
  struct in6_addr dst; memcpy(dst.s6_addr, allRouters, 16);
  uint16_t csum = icmp6Checksum(src, &dst, icmp, 16);
  WPA_PUT_BE16(icmp + 2, csum);
  return 64;
}

static size_t advertise6Packet(uint8_t out[80], const struct in6_addr *src,
                               const struct in6_addr *dst, const struct in6_addr *target,
                               const uint8_t mac[6], bool solicited) {
  static const uint8_t snap[8] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  memset(out, 0, 80);
  memcpy(out, snap, 8);
  uint8_t *ip = out + 8;
  ip[0] = 0x60;
  WPA_PUT_BE16(ip + 4, 32); // ICMPv6 NA (24B) + TLLAO (8B)
  ip[6] = 58; ip[7] = 255;
  memcpy(ip + 8, src->s6_addr, 16);
  memcpy(ip + 24, dst->s6_addr, 16);
  uint8_t *icmp = ip + 40;
  icmp[0] = 136; icmp[1] = 0; // Neighbor Advertisement
  icmp[4] = (solicited ? 0x40 : 0x00) | 0x20; // Solicited + Override
  memcpy(icmp + 8, target->s6_addr, 16);
  icmp[24] = 2; icmp[25] = 1; // Option 2: Target Link-Layer Address (8B)
  memcpy(icmp + 26, mac, 6);
  uint16_t csum = icmp6Checksum(src, dst, icmp, 32);
  WPA_PUT_BE16(icmp + 2, csum);
  return 80;
}

static bool decodeRa(const uint8_t *snap, size_t length, struct RaInfo *out) {
  static const uint8_t hdr6[8] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  if (!snap || !out || length < 64 || memcmp(snap, hdr6, 8)) return false;
  const uint8_t *ip = snap + 8;
  if ((ip[0] >> 4) != 6 || ip[6] != 58 || ip[7] != 255) return false;
  size_t payLen = WPA_GET_BE16(ip + 4);
  if (payLen < 16 || 48 + payLen != length) return false;
  struct in6_addr src, dst;
  memcpy(src.s6_addr, ip + 8, 16);
  memcpy(dst.s6_addr, ip + 24, 16);
  if (!IN6_IS_ADDR_LINKLOCAL(&src)) return false;
  const uint8_t *icmp = ip + 40;
  if (icmp[0] != 134 || icmp[1] != 0) return false;
  if (icmp6Checksum(&src, &dst, icmp, payLen) != 0) return false;
  memset(out, 0, sizeof(*out));
  out->valid = true;
  out->routerLl = src;
  out->routerLifetime = WPA_GET_BE16(icmp + 6);
  size_t off = 16;
  while (off + 2 <= payLen) {
    uint8_t optType = icmp[off];
    size_t optLen = (size_t)icmp[off + 1] * 8u;
    if (!optLen || off + optLen > payLen) return false;
    if (optType == 1 && optLen == 8 && unicastMac(icmp + off + 2)) {
      memcpy(out->routerMac, icmp + off + 2, 6);
      out->hasRouterMac = true;
    } else if (optType == 3 && optLen == 32 && icmp[off + 2] == 64 &&
               (icmp[off + 3] & 0x40) && WPA_GET_BE32(icmp + off + 4) > 0 && !out->hasPrefix) {
      // Autonomous /64 SLAAC prefix; reject link-local/multicast/unspecified prefixes.
      uint8_t p0 = icmp[off + 16], p1 = icmp[off + 17];
      if (p0 != 0xff && !(p0 == 0xfe && (p1 & 0xc0) == 0x80) &&
          memcmp(icmp + off + 16, (const uint8_t[8]){0}, 8) != 0) {
        memcpy(out->prefix, icmp + off + 16, 8);
        out->hasPrefix = true;
      }
    } else if (optType == 5 && optLen == 8) {
      uint32_t m = WPA_GET_BE32(icmp + off + 4);
      if (m >= 1280 && m <= 1500) out->mtu = m;
    } else if (optType == 25 && optLen >= 24 && ((optLen - 8) % 16) == 0 &&
               WPA_GET_BE32(icmp + off + 4) > 0) {
      for (size_t d = 8; d + 16 <= optLen && out->dnsCount < 2; d += 16) {
        struct in6_addr cand;
        memcpy(cand.s6_addr, icmp + off + d, 16);
        if (!IN6_IS_ADDR_UNSPECIFIED(&cand) && !IN6_IS_ADDR_LOOPBACK(&cand) &&
            !IN6_IS_ADDR_MULTICAST(&cand) && !IN6_IS_ADDR_V4MAPPED(&cand))
          out->dns[out->dnsCount++] = cand;
      }
    }
    off += optLen;
  }
  return off == payLen;
}

static void ipv6Init(struct Ipv6State *v6, const uint8_t ownMac[6], uint64_t now) {
  memset(v6, 0, sizeof(*v6));
  v6->enabled = true;
  memcpy(v6->ownMac, ownMac, 6);
  eui64LinkLocal(ownMac, &v6->ll6);
  v6->hasLl = true;
  v6->dadAt = now;
  v6->rsNextAt = now + 200;
}

static bool ipv6OnPrefix(const struct Ipv6State *v6, const struct in6_addr *dst) {
  if (IN6_IS_ADDR_LINKLOCAL(dst)) return true;
  if (v6->hasGlobal && !memcmp(dst->s6_addr, v6->prefix, 8)) return true;
  return false;
}

static struct Neighbor6 *neighbor6Slot(struct Ipv6State *v6, const struct in6_addr *addr,
                                       uint64_t now) {
  struct Neighbor6 *freeSlot = NULL, *oldest = &v6->neighbors[0];
  for (unsigned i = 0; i < COUNT(v6->neighbors); i++) {
    struct Neighbor6 *n = &v6->neighbors[i];
    if (n->valid && !memcmp(&n->addr, addr, 16)) return n;
    if (!n->valid && !freeSlot) freeSlot = n;
    if (n->confirmedAt < oldest->confirmedAt) oldest = n;
  }
  struct Neighbor6 *slot = freeSlot ? freeSlot : oldest;
  memset(slot, 0, sizeof(*slot));
  slot->addr = *addr;
  slot->valid = true;
  slot->confirmedAt = now;
  return slot;
}

static size_t tunnelOutbound6(const uint8_t *frame, size_t length,
                              const struct Ipv6State *v6, uint8_t payload[1508]) {
  static const uint8_t snap[8] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  if (!v6 || !v6->enabled || !v6->hasLl || !frame || length < 44 || length > 1504) return 0;
  if (WPA_GET_BE32(frame) != AF_INET6) return 0;
  const uint8_t *ip = frame + 4;
  size_t ipLen = length - 4;
  if ((ip[0] >> 4) != 6) return 0;
  size_t payLen = WPA_GET_BE16(ip + 4);
  if (40 + payLen != ipLen) return 0;
  struct in6_addr src;
  memcpy(src.s6_addr, ip + 8, 16);
  bool matchLl = !memcmp(&src, &v6->ll6, 16);
  bool matchGlobal = v6->hasGlobal && !memcmp(&src, &v6->global6, 16);
  if (!matchLl && !matchGlobal) return 0;
  memcpy(payload, snap, 8);
  memcpy(payload + 8, ip, ipLen);
  return 8 + ipLen;
}

static size_t tunnelInbound6(const uint8_t *plain, size_t length,
                             const struct Ipv6State *v6, uint8_t frame[1504]) {
  static const uint8_t snap[8] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  if (!v6 || !v6->enabled || !v6->hasLl || !plain || length < 48 || length > 1508) return 0;
  if (memcmp(plain, snap, 8)) return 0;
  const uint8_t *ip = plain + 8;
  size_t ipLen = length - 8;
  if ((ip[0] >> 4) != 6) return 0;
  size_t payLen = WPA_GET_BE16(ip + 4);
  if (40 + payLen != ipLen) return 0;
  struct in6_addr dst;
  memcpy(dst.s6_addr, ip + 24, 16);
  bool matchDst = IN6_IS_ADDR_MULTICAST(&dst) ||
                  !memcmp(&dst, &v6->ll6, 16) ||
                  (v6->hasGlobal && !memcmp(&dst, &v6->global6, 16));
  if (!matchDst) return 0;
  WPA_PUT_BE32(frame, AF_INET6);
  memcpy(frame + 4, ip, ipLen);
  return 4 + ipLen;
}

static int tunnelConfigure6(const struct Ipv6State *v6) {
  if (!v6 || !v6->hasLl || tunnel.bench || tunnel.control < 0 || tunnel.fd < 0) return 0;
  struct TunnelRequest6 req = {0};
  req.flags = 1;
  req.ll6 = v6->ll6;
  if (v6->hasGlobal) { req.flags |= 2; req.global6 = v6->global6; }
  if (v6->dnsCount >= 1) { req.flags |= 4; req.dns6[0] = v6->dns[0]; }
  if (v6->dnsCount >= 2) { req.flags |= 8; req.dns6[1] = v6->dns[1]; }
  uint8_t cmd = '6';
  if (send(tunnel.control, &cmd, 1, 0) != 1 ||
      send(tunnel.control, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) return -1;
  char ack = 0;
  if (recv(tunnel.control, &ack, 1, MSG_WAITALL) != 1 || ack != 'K') return -1;
  char llStr[INET6_ADDRSTRLEN] = "", glStr[INET6_ADDRSTRLEN] = "";
  (void)inet_ntop(AF_INET6, &v6->ll6, llStr, sizeof(llStr));
  if (v6->hasGlobal) (void)inet_ntop(AF_INET6, &v6->global6, glStr, sizeof(glStr));
  printf("tunnel IPv6 ready: ll=%s%s%s\n", llStr, v6->hasGlobal ? " global=" : "", glStr);
  return 0;
}

static int tunnelConfigureDns4(uint32_t dnsIp) {
  if (!dnsIp || tunnel.bench || tunnel.control < 0 || tunnel.fd < 0) return 0;
  uint8_t msg[6] = {'N', 1};
  uint32_t netIp = htonl(dnsIp);
  memcpy(msg + 2, &netIp, 4);
  if (send(tunnel.control, msg, sizeof(msg), 0) != (ssize_t)sizeof(msg)) return -1;
  char ack = 0;
  return recv(tunnel.control, &ack, 1, MSG_WAITALL) == 1 && ack == 'K' ? 0 : -1;
}

static int ipv6Selftest(void) {
#define V6_CHECK(c) do { if (!(c)) { fprintf(stderr, "ipv6Selftest failed: %s\n", #c); return 1; } } while (0)
  const uint8_t mac[6] = {0x30,0xde,0x4b,0xa9,0x48,0x9f};
  struct Ipv6State v6;
  ipv6Init(&v6, mac, 1000);
  V6_CHECK(v6.ll6.s6_addr[0] == 0xfe && v6.ll6.s6_addr[1] == 0x80);
  V6_CHECK(v6.ll6.s6_addr[8] == (0x30 ^ 2) && v6.ll6.s6_addr[11] == 0xff && v6.ll6.s6_addr[12] == 0xfe);
  V6_CHECK(v6.ll6.s6_addr[15] == 0x9f);

  struct in6_addr sn;
  solicitedNode6(&v6.ll6, &sn);
  uint8_t mmac[6];
  V6_CHECK(ipv6MulticastMac(&sn, mmac));
  V6_CHECK(mmac[0] == 0x33 && mmac[1] == 0x33 && mmac[2] == 0xff && mmac[3] == 0xa9 && mmac[4] == 0x48 && mmac[5] == 0x9f);

  // Router Solicitation checksum & framing.
  uint8_t rs[64];
  V6_CHECK(solicitRouter6Packet(rs, &v6.ll6, mac) == 64);
  struct in6_addr rsDst; memcpy(rsDst.s6_addr, rs + 32, 16);
  V6_CHECK(icmp6Checksum(&v6.ll6, &rsDst, rs + 48, 16) == 0);

  // Neighbor Advertisement round-trip with existing decodeNd6().
  uint8_t na[80];
  struct in6_addr peerLl; inet_pton(AF_INET6, "fe80::1", &peerLl);
  V6_CHECK(advertise6Packet(na, &v6.ll6, &peerLl, &v6.ll6, mac, true) == 80);
  struct Nd6Message nd;
  V6_CHECK(decodeNd6(na, 80, &nd) && nd.type == 136 && nd.hasMac && !memcmp(nd.mac, mac, 6));

  // Synthetic Router Advertisement with SLLAO + PIO /64 + MTU + RDNSS (2 DNSv6 servers).
  uint8_t ra[256] = {0xaa,0xaa,3,0,0,0,0x86,0xdd};
  uint8_t *ip = ra + 8, *icmp = ip + 40;
  size_t payLen = 16 + 8 + 32 + 8 + 40; // RA hdr + SLLAO + PIO + MTU + RDNSS(2)
  ip[0] = 0x60; WPA_PUT_BE16(ip + 4, (uint16_t)payLen); ip[6] = 58; ip[7] = 255;
  memcpy(ip + 8, peerLl.s6_addr, 16);
  struct in6_addr allNodes; inet_pton(AF_INET6, "ff02::1", &allNodes);
  memcpy(ip + 24, allNodes.s6_addr, 16);
  icmp[0] = 134; icmp[1] = 0; WPA_PUT_BE16(icmp + 6, 1800);
  size_t o = 16;
  const uint8_t gwMac[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
  icmp[o] = 1; icmp[o + 1] = 1; memcpy(icmp + o + 2, gwMac, 6); o += 8;
  icmp[o] = 3; icmp[o + 1] = 4; icmp[o + 2] = 64; icmp[o + 3] = 0xc0; // L+A
  WPA_PUT_BE32(icmp + o + 4, 3600); WPA_PUT_BE32(icmp + o + 8, 1800);
  const uint8_t pfx[8] = {0x20,0x01,0x0d,0xb8,0x00,0x01,0x00,0x02};
  memcpy(icmp + o + 16, pfx, 8); o += 32;
  icmp[o] = 5; icmp[o + 1] = 1; WPA_PUT_BE32(icmp + o + 4, 1500); o += 8;
  icmp[o] = 25; icmp[o + 1] = 5; WPA_PUT_BE32(icmp + o + 4, 600);
  struct in6_addr d1, d2;
  inet_pton(AF_INET6, "2606:4700:4700::1111", &d1);
  inet_pton(AF_INET6, "2001:4860:4860::8888", &d2);
  memcpy(icmp + o + 8, d1.s6_addr, 16);
  memcpy(icmp + o + 24, d2.s6_addr, 16);
  WPA_PUT_BE16(icmp + 2, icmp6Checksum(&peerLl, &allNodes, icmp, payLen));

  struct RaInfo info;
  V6_CHECK(decodeRa(ra, 48 + payLen, &info) && info.valid && info.hasPrefix && info.hasRouterMac);
  V6_CHECK(info.routerLifetime == 1800 && info.mtu == 1500 && info.dnsCount == 2);
  V6_CHECK(!memcmp(info.prefix, pfx, 8) && !memcmp(info.routerMac, gwMac, 6));
  V6_CHECK(!memcmp(&info.dns[0], &d1, 16) && !memcmp(&info.dns[1], &d2, 16));
  // Bad hop-limit must fail.
  ip[7] = 64; V6_CHECK(!decodeRa(ra, 48 + payLen, &info)); ip[7] = 255;

  // IPv4-mapped IPv6 RDNSS must be ignored; valid entry still parsed.
  struct in6_addr v4m;
  inet_pton(AF_INET6, "::ffff:1.2.3.4", &v4m);
  memcpy(icmp + o + 8, v4m.s6_addr, 16);
  memcpy(icmp + o + 24, d1.s6_addr, 16);
  WPA_PUT_BE16(icmp + 2, 0);
  WPA_PUT_BE16(icmp + 2, icmp6Checksum(&peerLl, &allNodes, icmp, payLen));
  V6_CHECK(decodeRa(ra, 48 + payLen, &info) && info.dnsCount == 1 &&
           !memcmp(&info.dns[0], &d1, 16));
  // Malformed RDNSS option length ((32 - 8) % 16 != 0) must be ignored.
  size_t badPayLen = 16 + 8 + 32 + 8 + 32;
  WPA_PUT_BE16(ip + 4, (uint16_t)badPayLen);
  icmp[o + 1] = 4; // 32 bytes
  WPA_PUT_BE16(icmp + 2, 0);
  WPA_PUT_BE16(icmp + 2, icmp6Checksum(&peerLl, &allNodes, icmp, badPayLen));
  V6_CHECK(decodeRa(ra, 48 + badPayLen, &info) && info.dnsCount == 0);
  // Restore original RA bytes for downstream checks.
  WPA_PUT_BE16(ip + 4, (uint16_t)payLen);
  icmp[o + 1] = 5;
  memcpy(icmp + o + 8, d1.s6_addr, 16);
  memcpy(icmp + o + 24, d2.s6_addr, 16);
  WPA_PUT_BE16(icmp + 2, 0);
  WPA_PUT_BE16(icmp + 2, icmp6Checksum(&peerLl, &allNodes, icmp, payLen));
  V6_CHECK(decodeRa(ra, 48 + payLen, &info) && info.dnsCount == 2);

  // Global EUI-64 + Darwin utun AF_INET6=30 outbound/inbound framing.
  eui64Global(info.prefix, mac, &v6.global6);
  v6.hasGlobal = true; memcpy(v6.prefix, info.prefix, 8);
  uint8_t utunOut[1504] = {0}, snapOut[1508], utunIn[1504];
  WPA_PUT_BE32(utunOut, AF_INET6);
  utunOut[4] = 0x60; WPA_PUT_BE16(utunOut + 8, 8); utunOut[10] = 17; utunOut[11] = 64;
  memcpy(utunOut + 12, v6.global6.s6_addr, 16);
  memcpy(utunOut + 28, d1.s6_addr, 16);
  V6_CHECK(tunnelOutbound6(utunOut, 52, &v6, snapOut) == 56);
  // Swap src/dst for inbound test.
  memcpy(snapOut + 16, d1.s6_addr, 16);
  memcpy(snapOut + 32, v6.global6.s6_addr, 16);
  V6_CHECK(tunnelInbound6(snapOut, 56, &v6, utunIn) == 52 && WPA_GET_BE32(utunIn) == AF_INET6);
  // Foreign source rejected on outbound.
  utunOut[12] ^= 1;
  V6_CHECK(tunnelOutbound6(utunOut, 52, &v6, snapOut) == 0);
#undef V6_CHECK
  puts("PASS: IPv6 EUI-64 SLAAC, RS/RA (PIO/MTU/RDNSS), NA, multicast MAC and AF_INET6 utun framing");
  return 0;
}

#endif // T2U_IPV6_H
