// Concurrent AP + STA same-channel repeater (dual-VIF, L3 NAT, proxy-ARP, software beacon pacing)
// and STA-side WDS 4-address framing + CCMP AAD (IEEE 802.11-2020 §12.5.3.3.3).
// Included twice by src/t2u.c:
//   1) Without T2U_REPEATER_RADIO (after apDhcpReply): config, dual-VIF router, NAT, DHCP, 4-addr WDS, selftest.
//   2) With T2U_REPEATER_RADIO (after t2u_modes.h): repeaterRadioTest().

#if !defined(T2U_REPEATER_RADIO) && !defined(T2U_REPEATER_CORE_H)
#define T2U_REPEATER_CORE_H

enum {
  REPEATER_MAX_CLIENTS = 16,
  REPEATER_MAX_NAT = 64,
  REPEATER_AP_GW = 0xc0a84f01u,          // 192.168.79.1
  REPEATER_AP_MASK = 0xffffff00u,        // 255.255.255.0
  REPEATER_AP_CLIENT_BASE = 0xc0a84f02u, // 192.168.79.2..17
  REPEATER_NAT_PORT_BASE = 49152u,
  REPEATER_NAT_PORT_SPAN = 16384u,
  REPEATER_TCP_TIMEOUT_MS = 120000u,
  REPEATER_UDP_TIMEOUT_MS = 60000u,
  REPEATER_ICMP_TIMEOUT_MS = 30000u,
  REPEATER_BCN_INTERVAL_MS = 102u,
  // Union of STA (0x3d02) and AP (0x3c15) mgmt subtypes, plus BAR (0x100) and PS-Poll (0x400).
  REPEATER_RX_MGMT_MASK = 0x3d17u,
  REPEATER_RX_CTRL_MASK = 0x0500u,
  REPEATER_RX_DATA_MASK = 0xffffu
};

struct RepeaterConfig {
  bool active;
  bool wds;           // --wds: STA-side 4-address WDS framing
  bool apOpen;        // --ap-open: open downstream AP
  int apPassphraseFd; // --ap-passphrase-fd N (-1 = unset)
  char localSsid[33];
  char apPassphrase[256];
  bool hasApPassphrase;
};
static struct RepeaterConfig repeaterCfg = {.apPassphraseFd = -1};
static const uint8_t *activeApPmk;

// Derive downstream AP MAC from STA MAC: locally administered, flipped LSB.
static bool repeaterDeriveApMac(const uint8_t staMac[6], uint8_t apMac[6]) {
  if (!staMac || !apMac || !unicastMac(staMac)) return false;
  memcpy(apMac, staMac, 6);
  apMac[0] |= 0x02;
  apMac[5] ^= 0x01;
  return true;
}

// Single-radio repeater AP TX is strictly limited to non-DFS managed channels.
static bool repeaterChannelAllowed(unsigned channel) {
  return apChannel(channel);
}

// RCR 0x608 for dual-VIF repeater: APP_FCS|APP_PHYST|AMF|ACF|ADF|AB|AM|APM|AAP,
// CBSSID_DATA (bit 6) and CBSSID_BCN (bit 7) cleared so neither VIF drops the other's frames;
// ACRC32 (bit 5) stays clear. Software filters every frame by VIF MAC/BSSID.
static uint32_t repeaterRxRcr(bool vht) {
  return 0x9000380fu | (vht ? (1u << 26) : 0u);
}

// Dual-port MAC registers verified against upstream Linux rtw88 (commit 1abb6017c484):
//   mac80211.c:123-137 (rtw_vif_port[0/1]), main.h:116-119 (RTW_NET_*),
//   reg.h:497-501 (REG_BCN_CTRL / REG_BCN_CTRL_CLINT0), reg.h:525-558 (REG_RCR),
//   main.c:2413-2463 (rtw_core_port_switch: AP must occupy Port 0 because
//   rtw_core_enable_beacon at main.c:2485-2498 only drives REG_BCN_CTRL 0x550),
//   and rtlwifi/rtl8821ae/reg.h:249 (REG_DUAL_TSF_RST 0x553).
enum {
  REPEATER_REG_PORT0_MACID = 0x0610,
  REPEATER_REG_PORT0_BSSID = 0x0618,
  REPEATER_REG_PORT1_MACID = 0x0700,
  REPEATER_REG_PORT1_BSSID = 0x0708,
  REPEATER_REG_NET_TYPE    = 0x0102, // REG_CR+2: bits [1:0]=port0, bits [3:2]=port1
  REPEATER_REG_BCN_CTRL0   = 0x0550,
  REPEATER_REG_BCN_CTRL1   = 0x0551,
  REPEATER_REG_DUAL_TSF_RST = 0x0553,
  REPEATER_REG_RCR         = 0x0608,
  REPEATER_NET_NO_LINK     = 0,
  REPEATER_NET_AD_HOC      = 1,
  REPEATER_NET_MGD_LINKED  = 2,
  REPEATER_NET_AP_MODE     = 3,
  REPEATER_BCN_DIS_TSF_UDT = 0x10,
  REPEATER_BCN_EN_FUNC     = 0x08,
};

struct RepeaterRegOp {
  uint16_t reg;
  uint8_t len;    // 1, 2, or 4
  uint32_t mask;  // 0 = direct writeReg, non-zero = updateReg(reg, len, mask, val)
  uint32_t val;
};

// Build dual-port MAC register writes (Port 0 = AP beacon port, Port 1 = upstream STA).
// Leaves REG_BCN_CTRL0 (0x550) untouched so beaconUpload()/beaconStart() can drive Port 0.
static size_t repeaterBuildDualPortOps(const uint8_t apMac[6], const uint8_t staMac[6],
                                       const uint8_t upstreamBssid[6], bool vht,
                                       struct RepeaterRegOp ops[16]) {
  if (!apMac || !staMac || !upstreamBssid || !ops ||
      !unicastMac(apMac) || !unicastMac(staMac) || !unicastMac(upstreamBssid))
    return 0;
  size_t n = 0;
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT0_MACID, 4, 0, WPA_GET_LE32(apMac)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT0_MACID + 4, 2, 0, WPA_GET_LE16(apMac + 4)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT0_BSSID, 4, 0, WPA_GET_LE32(apMac)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT0_BSSID + 4, 2, 0, WPA_GET_LE16(apMac + 4)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_MACID, 4, 0, WPA_GET_LE32(staMac)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_MACID + 4, 2, 0, WPA_GET_LE16(staMac + 4)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_BSSID, 4, 0, WPA_GET_LE32(upstreamBssid)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_BSSID + 4, 2, 0, WPA_GET_LE16(upstreamBssid + 4)};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_RCR, 4, 0, repeaterRxRcr(vht)};
  ops[n++] = (struct RepeaterRegOp){0x06a0, 2, 0, REPEATER_RX_MGMT_MASK};
  ops[n++] = (struct RepeaterRegOp){0x06a2, 2, 0, REPEATER_RX_CTRL_MASK};
  ops[n++] = (struct RepeaterRegOp){0x06a4, 2, 0, REPEATER_RX_DATA_MASK};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_NET_TYPE, 1, 0x0f,
                                    (REPEATER_NET_MGD_LINKED << 2) | REPEATER_NET_AP_MODE};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_DUAL_TSF_RST, 1, 0, 0x02}; // Reset Port 1 TSF only.
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_BCN_CTRL1, 1, 0xff, REPEATER_BCN_EN_FUNC};
  return n;
}

// Clear Port 1 state cleanly on repeater stop (mirrors rtw_ops_remove_interface).
static size_t repeaterBuildDualPortTeardownOps(struct RepeaterRegOp ops[6]) {
  if (!ops) return 0;
  size_t n = 0;
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_MACID, 4, 0, 0};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_MACID + 4, 2, 0, 0};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_BSSID, 4, 0, 0};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_PORT1_BSSID + 4, 2, 0, 0};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_NET_TYPE, 1, 0x0c, REPEATER_NET_NO_LINK};
  ops[n++] = (struct RepeaterRegOp){REPEATER_REG_BCN_CTRL1, 1, 0xff, REPEATER_BCN_DIS_TSF_UDT};
  return n;
}

struct RepeaterVifCfg {
  uint8_t staMac[6];
  uint8_t apMac[6];
  uint8_t upstreamBssid[6];
  bool wdsEnabled;
};

enum RepeaterVif {
  REPEATER_VIF_DROP = 0,
  REPEATER_VIF_STA = 1,
  REPEATER_VIF_AP = 2
};

// Classify one received 802.11 MPDU (with FCS) into upstream STA VIF, downstream AP VIF, or drop.
static enum RepeaterVif repeaterRouteRx(const struct RepeaterVifCfg *cfg,
                                        const uint8_t *frame, size_t len) {
  if (!cfg || !frame || len < 20) return REPEATER_VIF_DROP;
  uint8_t type = frame[0] & 0x0c;
  const uint8_t *a1 = frame + 4;
  const uint8_t *a2 = frame + 10;
  // Control frames: PS-Poll (0xa4) for AP, BlockAckReq (0x84) for STA.
  if (type == 0x04) {
    if (!memcmp(a2, cfg->staMac, 6) || !memcmp(a2, cfg->apMac, 6)) return REPEATER_VIF_DROP;
    if (frame[0] == 0xa4 && !memcmp(a1, cfg->apMac, 6)) return REPEATER_VIF_AP;
    if (frame[0] == 0x84 && !memcmp(a1, cfg->staMac, 6) && !memcmp(a2, cfg->upstreamBssid, 6))
      return REPEATER_VIF_STA;
    return REPEATER_VIF_DROP;
  }
  if (len < 24) return REPEATER_VIF_DROP;
  const uint8_t *a3 = frame + 16;
  // Drop self-echo from either local VIF.
  if (!memcmp(a2, cfg->staMac, 6) || !memcmp(a2, cfg->apMac, 6)) return REPEATER_VIF_DROP;
  if (type == 0x00) {
    if (frame[0] == 0x80)
      return (!memcmp(a2, cfg->upstreamBssid, 6) && !memcmp(a3, cfg->upstreamBssid, 6))
               ? REPEATER_VIF_STA : REPEATER_VIF_DROP;
    if (frame[0] == 0x40)
      return ((is_broadcast_ether_addr(a1) || !memcmp(a1, cfg->apMac, 6)) &&
              (is_broadcast_ether_addr(a3) || !memcmp(a3, cfg->apMac, 6)))
               ? REPEATER_VIF_AP : REPEATER_VIF_DROP;
    if ((is_multicast_ether_addr(a1) || !memcmp(a1, cfg->staMac, 6)) &&
        !memcmp(a2, cfg->upstreamBssid, 6) && !memcmp(a3, cfg->upstreamBssid, 6))
      return REPEATER_VIF_STA;
    if (!memcmp(a1, cfg->apMac, 6) && !memcmp(a3, cfg->apMac, 6))
      return REPEATER_VIF_AP;
    return REPEATER_VIF_DROP;
  }
  if (type == 0x08) {
    uint8_t ds = frame[1] & 3;
    if (ds == 2) // FromDS=1, ToDS=0: upstream AP -> STA VIF.
      return (!memcmp(a2, cfg->upstreamBssid, 6) &&
              (!memcmp(a1, cfg->staMac, 6) || is_multicast_ether_addr(a1)))
               ? REPEATER_VIF_STA : REPEATER_VIF_DROP;
    if (ds == 1) // ToDS=1, FromDS=0: downstream client -> AP VIF.
      return !memcmp(a1, cfg->apMac, 6) ? REPEATER_VIF_AP : REPEATER_VIF_DROP;
    if (ds == 3) // ToDS=1, FromDS=1: 4-address WDS (opt-in only).
      return (cfg->wdsEnabled && len >= 30 && !memcmp(a1, cfg->staMac, 6) &&
              !memcmp(a2, cfg->upstreamBssid, 6))
               ? REPEATER_VIF_STA : REPEATER_VIF_DROP;
  }
  return REPEATER_VIF_DROP;
}

// Software beacon pacer: refreshes the running AP beacon template without pausing STA TX/RX.
struct RepeaterBeaconPacer {
  uint64_t nextAtMs;
  uint32_t intervalMs;
  unsigned refreshes;
};

static void repeaterBeaconPacerInit(struct RepeaterBeaconPacer *p, uint64_t now, uint32_t intervalMs) {
  p->intervalMs = intervalMs ? intervalMs : REPEATER_BCN_INTERVAL_MS;
  p->nextAtMs = now == UINT64_MAX ? UINT64_MAX : now + p->intervalMs;
  p->refreshes = 0;
}

static bool repeaterBeaconDue(const struct RepeaterBeaconPacer *p, uint64_t now, bool timDirty) {
  if (!p || now == UINT64_MAX) return false;
  return timDirty || now >= p->nextAtMs;
}

static void repeaterBeaconSent(struct RepeaterBeaconPacer *p, uint64_t now) {
  if (!p || now == UINT64_MAX) return;
  p->nextAtMs = now > UINT64_MAX - p->intervalMs ? UINT64_MAX : now + p->intervalMs;
  p->refreshes++;
}

// Incremental one's-complement checksum update per RFC 1624 Eq. (3): HC' = ~(~HC + ~m + m').
static uint16_t rfc1624Update(uint16_t oldCheck, uint16_t oldVal, uint16_t newVal) {
  uint32_t sum = ((uint32_t)~oldCheck & 0xffffu) + ((uint32_t)~oldVal & 0xffffu) + newVal;
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  return (uint16_t)~sum;
}

static uint16_t rfc1624Update32(uint16_t oldCheck, uint32_t oldVal, uint32_t newVal) {
  uint16_t c = rfc1624Update(oldCheck, (uint16_t)(oldVal >> 16), (uint16_t)(newVal >> 16));
  return rfc1624Update(c, (uint16_t)(oldVal & 0xffffu), (uint16_t)(newVal & 0xffffu));
}

struct RepeaterNatEntry {
  bool inUse;
  uint8_t proto;
  uint8_t clientMac[6];
  uint32_t clientIp;
  uint32_t dstIp;
  uint16_t clientPort; // TCP/UDP source port or ICMP Echo identifier
  uint16_t dstPort;    // TCP/UDP dest port or 0 for ICMP
  uint16_t natPort;    // Rewritten upstream port or ICMP Echo identifier
  uint64_t lastUsedMs;
};

struct RepeaterNatTable {
  struct RepeaterNatEntry entries[REPEATER_MAX_NAT];
  uint16_t nextPortOffset;
  unsigned active, created, expired, evicted, dropped;
};

static uint64_t repeaterNatTimeoutMs(uint8_t proto) {
  if (proto == 6) return REPEATER_TCP_TIMEOUT_MS;
  if (proto == 17) return REPEATER_UDP_TIMEOUT_MS;
  return REPEATER_ICMP_TIMEOUT_MS;
}

static void repeaterNatExpire(struct RepeaterNatTable *t, uint64_t now) {
  if (!t || now == UINT64_MAX) return;
  for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
    struct RepeaterNatEntry *e = &t->entries[i];
    if (!e->inUse) continue;
    uint64_t limit = repeaterNatTimeoutMs(e->proto);
    if (now < e->lastUsedMs || now - e->lastUsedMs >= limit) {
      memset(e, 0, sizeof(*e));
      if (t->active) t->active--;
      t->expired++;
    }
  }
}

static void repeaterEvictClientNat(struct RepeaterNatTable *t, const uint8_t clientMac[6]) {
  if (!t || !clientMac) return;
  for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
    struct RepeaterNatEntry *e = &t->entries[i];
    if (e->inUse && !memcmp(e->clientMac, clientMac, 6)) {
      memset(e, 0, sizeof(*e));
      if (t->active) t->active--;
      t->evicted++;
    }
  }
}

// ponytail: O(64) scan per new flow; fine for 16 clients / 64 flows, index by hash if scaled up.
static uint16_t repeaterNatAllocPort(struct RepeaterNatTable *t, uint8_t proto) {
  for (unsigned step = 0; step < REPEATER_NAT_PORT_SPAN; step++) {
    uint16_t port = (uint16_t)(REPEATER_NAT_PORT_BASE +
                               ((t->nextPortOffset + step) % REPEATER_NAT_PORT_SPAN));
    bool used = false;
    for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
      if (t->entries[i].inUse && t->entries[i].proto == proto && t->entries[i].natPort == port) {
        used = true;
        break;
      }
    }
    if (!used) {
      t->nextPortOffset = (uint16_t)((t->nextPortOffset + step + 1) % REPEATER_NAT_PORT_SPAN);
      return port;
    }
  }
  return 0;
}

static struct RepeaterNatEntry *repeaterNatAllocSlot(struct RepeaterNatTable *t) {
  unsigned oldest = 0;
  for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
    if (!t->entries[i].inUse) return &t->entries[i];
    if (t->entries[i].lastUsedMs < t->entries[oldest].lastUsedMs) oldest = i;
  }
  memset(&t->entries[oldest], 0, sizeof(t->entries[oldest]));
  if (t->active) t->active--;
  t->evicted++;
  return &t->entries[oldest];
}

// Translate downstream client SNAP IPv4 packet -> upstream STA IPv4 packet (in place).
static bool repeaterNatOutbound(struct RepeaterNatTable *t, uint32_t staIp,
                                const uint8_t clientMac[6], uint32_t clientIp,
                                uint8_t *snapPkt, size_t len, uint64_t now) {
  static const uint8_t snapIpv4[8] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0};
  if (!t || !clientMac || !snapPkt || now == UINT64_MAX || len < 28 ||
      !unicastMac(clientMac) || !unicastIp(staIp) || !unicastIp(clientIp) ||
      memcmp(snapPkt, snapIpv4, 8)) return false;
  uint8_t *ip = snapPkt + 8;
  size_t ipLen = len - 8;
  if (ip[0] != 0x45 || WPA_GET_BE16(ip + 2) != ipLen || ip[8] <= 1 ||
      (WPA_GET_BE16(ip + 6) & 0x3fffu) != 0 || internetChecksum(ip, 20, 0) != 0) return false;
  uint32_t srcIp = WPA_GET_BE32(ip + 12), dstIp = WPA_GET_BE32(ip + 16);
  if (srcIp != clientIp || !unicastIp(dstIp) || (dstIp & REPEATER_AP_MASK) == (REPEATER_AP_GW & REPEATER_AP_MASK))
    return false;
  uint8_t proto = ip[9];
  uint8_t *l4 = ip + 20;
  size_t l4Len = ipLen - 20;
  uint16_t srcPort = 0, dstPort = 0;
  if (proto == 6) {
    if (l4Len < 20) return false;
    srcPort = WPA_GET_BE16(l4); dstPort = WPA_GET_BE16(l4 + 2);
  } else if (proto == 17) {
    if (l4Len < 8 || WPA_GET_BE16(l4 + 4) != l4Len) return false;
    srcPort = WPA_GET_BE16(l4); dstPort = WPA_GET_BE16(l4 + 2);
  } else if (proto == 1) {
    if (l4Len < 8 || l4[0] != 8 || l4[1] != 0) return false; // Echo Request only
    srcPort = WPA_GET_BE16(l4 + 4); dstPort = 0;
  } else {
    t->dropped++;
    return false;
  }
  repeaterNatExpire(t, now);
  struct RepeaterNatEntry *e = NULL;
  for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
    struct RepeaterNatEntry *cand = &t->entries[i];
    if (cand->inUse && cand->proto == proto && cand->clientIp == clientIp &&
        cand->clientPort == srcPort && cand->dstIp == dstIp && cand->dstPort == dstPort &&
        !memcmp(cand->clientMac, clientMac, 6)) {
      e = cand;
      break;
    }
  }
  if (!e) {
    uint16_t natPort = repeaterNatAllocPort(t, proto);
    if (!natPort) { t->dropped++; return false; }
    e = repeaterNatAllocSlot(t);
    e->inUse = true;
    e->proto = proto;
    memcpy(e->clientMac, clientMac, 6);
    e->clientIp = clientIp;
    e->dstIp = dstIp;
    e->clientPort = srcPort;
    e->dstPort = dstPort;
    e->natPort = natPort;
    t->active++;
    t->created++;
  }
  e->lastUsedMs = now;
  uint16_t ipCheck = WPA_GET_BE16(ip + 10);
  uint16_t oldTtlWord = WPA_GET_BE16(ip + 8);
  ip[8] = (uint8_t)(ip[8] - 1);
  uint16_t newTtlWord = WPA_GET_BE16(ip + 8);
  WPA_PUT_BE32(ip + 12, staIp);
  ipCheck = rfc1624Update(ipCheck, oldTtlWord, newTtlWord);
  ipCheck = rfc1624Update32(ipCheck, srcIp, staIp);
  WPA_PUT_BE16(ip + 10, ipCheck);
  if (proto == 6) {
    WPA_PUT_BE16(l4, e->natPort);
    uint16_t tc = WPA_GET_BE16(l4 + 16);
    tc = rfc1624Update32(tc, srcIp, staIp);
    tc = rfc1624Update(tc, srcPort, e->natPort);
    WPA_PUT_BE16(l4 + 16, tc);
  } else if (proto == 17) {
    WPA_PUT_BE16(l4, e->natPort);
    uint16_t uc = WPA_GET_BE16(l4 + 6);
    if (uc != 0) { // IPv4 UDP checksum 0 means disabled; preserve disabled, else map 0 -> 0xffff.
      uc = rfc1624Update32(uc, srcIp, staIp);
      uc = rfc1624Update(uc, srcPort, e->natPort);
      WPA_PUT_BE16(l4 + 6, uc ? uc : 0xffffu);
    }
  } else {
    WPA_PUT_BE16(l4 + 4, e->natPort);
    uint16_t ic = WPA_GET_BE16(l4 + 2);
    ic = rfc1624Update(ic, srcPort, e->natPort);
    WPA_PUT_BE16(l4 + 2, ic);
  }
  return true;
}

// Translate upstream STA SNAP IPv4 packet -> downstream client SNAP IPv4 packet (in place).
static bool repeaterNatInbound(struct RepeaterNatTable *t, uint32_t staIp,
                               uint8_t *snapPkt, size_t len,
                               uint8_t clientMacOut[6], uint32_t *clientIpOut, uint64_t now) {
  static const uint8_t snapIpv4[8] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0};
  if (!t || !snapPkt || !clientMacOut || !clientIpOut || now == UINT64_MAX ||
      len < 28 || !unicastIp(staIp) || memcmp(snapPkt, snapIpv4, 8)) return false;
  uint8_t *ip = snapPkt + 8;
  size_t ipLen = len - 8;
  if (ip[0] != 0x45 || WPA_GET_BE16(ip + 2) != ipLen || ip[8] <= 1 ||
      (WPA_GET_BE16(ip + 6) & 0x3fffu) != 0 || internetChecksum(ip, 20, 0) != 0) return false;
  uint32_t srcIp = WPA_GET_BE32(ip + 12), dstIp = WPA_GET_BE32(ip + 16);
  if (dstIp != staIp || !unicastIp(srcIp)) return false;
  uint8_t proto = ip[9];
  uint8_t *l4 = ip + 20;
  size_t l4Len = ipLen - 20;
  uint16_t natPort = 0, remotePort = 0;
  if (proto == 6) {
    if (l4Len < 20) return false;
    remotePort = WPA_GET_BE16(l4); natPort = WPA_GET_BE16(l4 + 2);
  } else if (proto == 17) {
    if (l4Len < 8 || WPA_GET_BE16(l4 + 4) != l4Len) return false;
    remotePort = WPA_GET_BE16(l4); natPort = WPA_GET_BE16(l4 + 2);
  } else if (proto == 1) {
    if (l4Len < 8 || l4[0] != 0 || l4[1] != 0) return false; // Echo Reply only
    natPort = WPA_GET_BE16(l4 + 4); remotePort = 0;
  } else {
    return false;
  }
  repeaterNatExpire(t, now);
  struct RepeaterNatEntry *e = NULL;
  for (unsigned i = 0; i < REPEATER_MAX_NAT; i++) {
    struct RepeaterNatEntry *cand = &t->entries[i];
    if (cand->inUse && cand->proto == proto && cand->natPort == natPort &&
        cand->dstIp == srcIp && cand->dstPort == remotePort) {
      e = cand;
      break;
    }
  }
  if (!e) return false;
  e->lastUsedMs = now;
  uint16_t ipCheck = WPA_GET_BE16(ip + 10);
  uint16_t oldTtlWord = WPA_GET_BE16(ip + 8);
  ip[8] = (uint8_t)(ip[8] - 1);
  uint16_t newTtlWord = WPA_GET_BE16(ip + 8);
  WPA_PUT_BE32(ip + 16, e->clientIp);
  ipCheck = rfc1624Update(ipCheck, oldTtlWord, newTtlWord);
  ipCheck = rfc1624Update32(ipCheck, dstIp, e->clientIp);
  WPA_PUT_BE16(ip + 10, ipCheck);
  if (proto == 6) {
    WPA_PUT_BE16(l4 + 2, e->clientPort);
    uint16_t tc = WPA_GET_BE16(l4 + 16);
    tc = rfc1624Update32(tc, dstIp, e->clientIp);
    tc = rfc1624Update(tc, natPort, e->clientPort);
    WPA_PUT_BE16(l4 + 16, tc);
  } else if (proto == 17) {
    WPA_PUT_BE16(l4 + 2, e->clientPort);
    uint16_t uc = WPA_GET_BE16(l4 + 6);
    if (uc != 0) {
      uc = rfc1624Update32(uc, dstIp, e->clientIp);
      uc = rfc1624Update(uc, natPort, e->clientPort);
      WPA_PUT_BE16(l4 + 6, uc ? uc : 0xffffu);
    }
  } else {
    WPA_PUT_BE16(l4 + 4, e->clientPort);
    uint16_t ic = WPA_GET_BE16(l4 + 2);
    ic = rfc1624Update(ic, natPort, e->clientPort);
    WPA_PUT_BE16(l4 + 2, ic);
  }
  memcpy(clientMacOut, e->clientMac, 6);
  *clientIpOut = e->clientIp;
  return true;
}

static void repeaterInitStaLease(struct ApSta *sta, unsigned slot) {
  forced_memzero(&sta->lease, sizeof(sta->lease));
  sta->lease.config = (struct DhcpLease){
    .server = REPEATER_AP_GW,
    .address = REPEATER_AP_CLIENT_BASE + slot,
    .mask = REPEATER_AP_MASK,
    .seconds = 600
  };
}

// Proxy-ARP responder for the downstream repeater gateway (192.168.79.1).
static size_t repeaterProxyArpReply(const uint8_t apMac[6], const uint8_t clientMac[6],
                                    uint32_t clientIp, const uint8_t *snapPkt, size_t len,
                                    uint8_t reply[36]) {
  if (!apMac || !clientMac || !reply || !unicastMac(apMac) || !unicastIp(clientIp) ||
      !validArp(snapPkt, len, clientMac)) return 0;
  if (WPA_GET_BE16(snapPkt + 14) != 1 || WPA_GET_BE32(snapPkt + 22) != clientIp ||
      WPA_GET_BE32(snapPkt + 32) != REPEATER_AP_GW) return 0;
  arpPacket(reply, 2, apMac, REPEATER_AP_GW, clientMac, clientIp);
  return 36;
}

static bool repeaterStaCanForward(const struct ApSession *ap, const struct ApSta *dst) {
  return ap && dst && dst->authorized && (ap->open || dst->pairwise == 2);
}

static bool repeaterWdsReflected(struct ApSession *ap, const uint8_t apMac[6],
                                 const uint8_t staMac[6], const uint8_t da[6],
                                 const uint8_t sa[6]) {
  // The root AP only echoes group frames; an unauthenticated entry must not blackhole a real sender.
  return !memcmp(sa, apMac, 6) || !memcmp(sa, staMac, 6) ||
         (ap && is_multicast_ether_addr(da) && repeaterStaCanForward(ap, apFindSta(ap, sa)));
}

// Reuse apDhcpReplySta() and append Router (opt 3) + DNS (opt 6) before END (255).
static size_t repeaterDhcpReply(const struct ApSession *s, const struct ApSta *sta,
                                struct ApLease *state, uint32_t dnsIp,
                                const uint8_t *packet, size_t length,
                                uint8_t reply[600], uint8_t destination[6], uint64_t now) {
  size_t n = apDhcpReplySta(s, sta, state, packet, length, reply, destination, now);
  if (!n || (state->pending != 2 && state->pending != 5)) return n;
  if (n < 277) return n;
  uint8_t *ip = reply + 8, *udp = ip + 20, *boot = udp + 8;
  size_t bootLen = n - 36;
  // Locate END option (255) inside DHCP options.
  size_t endPos = 0;
  for (size_t p = 240; p < bootLen; ) {
    uint8_t id = boot[p];
    if (id == 255) { endPos = p; break; }
    if (id == 0) { p++; continue; }
    if (p + 1 >= bootLen) return 0;
    size_t olen = boot[p + 1];
    if (p + 2 + olen > bootLen) return 0;
    p += 2 + olen;
  }
  if (!endPos || endPos + 13 > 564) return 0;
  uint32_t dns = dnsIp && unicastIp(dnsIp) ? dnsIp : 0x01010101u;
  boot[endPos++] = 3; boot[endPos++] = 4; WPA_PUT_BE32(boot + endPos, REPEATER_AP_GW); endPos += 4;
  boot[endPos++] = 6; boot[endPos++] = 4; WPA_PUT_BE32(boot + endPos, dns); endPos += 4;
  boot[endPos++] = 255;
  if (endPos < bootLen) memset(boot + endPos, 0, bootLen - endPos);
  else bootLen = endPos;
  size_t udpLen = bootLen + 8;
  WPA_PUT_BE16(udp + 4, (uint16_t)udpLen);
  WPA_PUT_BE16(udp + 6, 0);
  WPA_PUT_BE16(ip + 2, (uint16_t)(udpLen + 20));
  WPA_PUT_BE16(ip + 10, 0);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)udpLen);
  uint16_t check = internetChecksum(udp, udpLen, sum);
  WPA_PUT_BE16(udp + 6, check ? check : 0xffffu);
  return bootLen + 36;
}

// ============================================================================
// STA-side WDS 4-Address Framing (ToDS=1 | FromDS=1) & CCMP AAD (IEEE 802.11 §12.5.3.3.3)
// ============================================================================

struct WdsHeader {
  uint8_t ra[6]; // A1: receiver address (next hop)
  uint8_t ta[6]; // A2: transmitter address
  uint8_t da[6]; // A3: final destination address
  uint8_t sa[6]; // A4: original source address
  uint16_t seq;
  int tid;       // 0..15 if QoS, -1 if non-QoS
  bool hasQos;
  bool protectedFrame;
  bool hasHtc;
  size_t hdrLen; // 30 (non-QoS), 32 (QoS), 36 (QoS+HTC)
};

// Return 4-address unfragmented data header length (30, 32, or 36), or 0 if invalid.
static size_t wdsHeaderLength(const uint8_t *frame, size_t length) {
  if (!frame || length < 30 || (frame[0] != 0x08 && frame[0] != 0x88) ||
      (frame[1] & 4) || (frame[1] & 3) != 3 || (frame[22] & 15)) return 0;
  if (frame[0] == 0x08) return (frame[1] & 0x80) ? 0 : 30;
  size_t hdr = (frame[1] & 0x80) ? 36 : 32;
  return length >= hdr ? hdr : 0;
}

static size_t wdsBuildHeader(uint8_t *out, size_t cap,
                             const uint8_t ra[6], const uint8_t ta[6],
                             const uint8_t da[6], const uint8_t sa[6],
                             uint16_t seq, int tid, bool protectedFrame) {
  if (!out || !ra || !ta || !da || !sa || tid < -1 || tid > 7) return 0;
  size_t hdr = tid >= 0 ? 32 : 30;
  if (cap < hdr) return 0;
  memset(out, 0, hdr);
  out[0] = tid >= 0 ? 0x88 : 0x08;
  out[1] = (uint8_t)(0x03 | (protectedFrame ? 0x40 : 0x00)); // ToDS=1 | FromDS=1
  memcpy(out + 4, ra, 6);
  memcpy(out + 10, ta, 6);
  memcpy(out + 16, da, 6);
  WPA_PUT_LE16(out + 22, (uint16_t)((seq & 0xfffu) << 4));
  memcpy(out + 24, sa, 6);
  if (tid >= 0) out[30] = (uint8_t)tid;
  return hdr;
}

static bool wdsParseHeader(const uint8_t *frame, size_t length, struct WdsHeader *out) {
  if (!out) return false;
  size_t hdr = wdsHeaderLength(frame, length);
  if (!hdr) return false;
  memset(out, 0, sizeof(*out));
  memcpy(out->ra, frame + 4, 6);
  memcpy(out->ta, frame + 10, 6);
  memcpy(out->da, frame + 16, 6);
  memcpy(out->sa, frame + 24, 6);
  out->seq = WPA_GET_LE16(frame + 22) >> 4;
  out->hasQos = frame[0] == 0x88;
  out->tid = out->hasQos ? (frame[30] & 0x0f) : -1;
  out->protectedFrame = (frame[1] & 0x40) != 0;
  out->hasHtc = (frame[1] & 0x80) != 0;
  out->hdrLen = hdr;
  return true;
}

// IEEE 802.11-2020 §12.5.3.3.3 CCMP AAD (28B non-QoS, 30B QoS including A4[6] + QoS[2]) and 13B nonce.
static size_t ccmpHeader4Addr(const uint8_t *frame, size_t length, uint64_t pn,
                              uint8_t aad[30], uint8_t nonce[13]) {
  if (!frame || !aad || !nonce || !wdsHeaderLength(frame, length)) return 0;
  bool qos = frame[0] == 0x88;
  aad[0] = frame[0] & 0x8f;
  aad[1] = (uint8_t)((frame[1] & (qos ? 0x47 : 0xc7)) | 0x40);
  memcpy(aad + 2, frame + 4, 18); // A1, A2, A3
  aad[20] = frame[22] & 0x0f;
  aad[21] = 0;
  memcpy(aad + 22, frame + 24, 6); // A4
  nonce[0] = qos ? (frame[30] & 0x0f) : 0;
  if (qos) { aad[28] = nonce[0]; aad[29] = 0; }
  memcpy(nonce + 1, frame + 10, 6); // A2 = TA
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = (uint8_t)(pn >> (8 * i));
  return qos ? 30 : 28;
}

// Build and software CCMP-encrypt (or plaintext if w->open) a 4-address WDS MPDU with 40B TX descriptor.
static size_t wdsCcmpEncrypt(struct WpaSession *w, const uint8_t ra[6],
                             const uint8_t da[6], const uint8_t sa[6],
                             const uint8_t *payload, size_t length, int tid,
                             uint8_t buffer[4096]) {
  if (!w || !w->ap || !ra || !da || !sa || !payload || !buffer ||
      tid < -1 || tid > 7 || !length || length > 3960 ||
      w->state != WPA_COMPLETED || (!w->open && (!w->keySet[4] || w->txPn >= UINT64_C(0xffffffffffff))))
    return 0;
  memset(buffer, 0, 80);
  unsigned seqSlot = tid >= 0 ? (unsigned)tid : 0u;
  uint16_t seq = w->txSeq[seqSlot];
  w->txSeq[seqSlot] = (uint16_t)((seq + 1) & 0xfffu);
  uint8_t *frame = buffer + 40;
  size_t hdr = wdsBuildHeader(frame, 4096 - 40, ra, w->own, da, sa, seq, tid, !w->open);
  if (!hdr) return 0;
  size_t mpduLen = hdr + length;
  if (w->open) {
    memcpy(frame + hdr, payload, length);
  } else {
    uint64_t pn = ++w->txPn; // Never roll back PN on error.
    uint8_t *iv = frame + hdr;
    iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[2] = 0; iv[3] = 0x20;
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
    uint8_t aad[30], nonce[13];
    size_t aadLen = ccmpHeader4Addr(frame, hdr, pn, aad, nonce);
    if (!aadLen || ccm(true, w->keys[4], nonce, aad, aadLen, payload, length,
                       iv + 8, iv + 8 + length)) {
      forced_memzero(buffer, 40 + hdr + 16 + length);
      return 0;
    }
    mpduLen = hdr + 16 + length;
  }
  txDescriptor(buffer, mpduLen, w->ap->channel, tid < 0 ? 0 : tid);
  WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31)); // SW_SEQ
  WPA_PUT_LE32(buffer + 32, 0);
  WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  txChecksum(buffer);
  return 40 + mpduLen;
}

// Authenticate and decrypt an incoming 4-address WDS MPDU (with 4B FCS).
static size_t wdsCcmpDecrypt(struct WpaSession *w, const uint8_t *frame, size_t length,
                             uint8_t plain[4096], uint8_t daOut[6], uint8_t saOut[6]) {
  if (!w || !w->ap || !frame || !plain) return 0;
  struct WdsHeader h;
  if (!wdsParseHeader(frame, length, &h)) return 0;
  if (h.hasQos && (frame[30] & 0x80u)) return 0; // Reject A-MSDU.
  if (memcmp(h.ra, w->own, 6) || memcmp(h.ta, w->ap->bssid, 6)) return 0;
  if (w->open) {
    if (h.protectedFrame || length <= h.hdrLen + 4) return 0;
    size_t plen = length - h.hdrLen - 4;
    if (plen > 4096) return 0;
    memcpy(plain, frame + h.hdrLen, plen);
    if (daOut) memcpy(daOut, h.da, 6);
    if (saOut) memcpy(saOut, h.sa, 6);
    return plen;
  }
  if (!h.protectedFrame || length <= h.hdrLen + 20 || !w->keySet[4]) return 0;
  const uint8_t *iv = frame + h.hdrLen;
  if (iv[2] || iv[3] != 0x20) return 0;
  unsigned tid = h.hasQos ? (unsigned)h.tid : 16u;
  uint64_t pn = (uint64_t)iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  uint8_t aad[30], nonce[13], tag[8];
  size_t aadLen = ccmpHeader4Addr(frame, length, pn, aad, nonce);
  size_t plen = length - h.hdrLen - 20;
  if (!aadLen || !plen || plen > 4096) return 0;
  memcpy(tag, frame + length - 12, 8);
  if (pn > w->rxPn[4][tid] &&
      !ccm(false, w->keys[4], nonce, aad, aadLen, iv + 8, plen, plain, tag)) {
    w->rxPn[4][tid] = pn;
    forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
    if (daOut) memcpy(daOut, h.da, 6);
    if (saOut) memcpy(saOut, h.sa, 6);
    return plen;
  }
  if (previousPairwiseAlive(w, monotonicMs()) && pn > w->previousPairwise.rxPn[tid]) {
    memcpy(tag, frame + length - 12, 8);
    if (!ccm(false, w->previousPairwise.key, nonce, aad, aadLen, iv + 8, plen, plain, tag)) {
      w->previousPairwise.rxPn[tid] = pn;
      if (daOut) memcpy(daOut, h.da, 6);
      if (saOut) memcpy(saOut, h.sa, 6);
      return plen;
    }
  }
  return 0;
}

static size_t repeaterBuildSnapIpv4(uint8_t *out, uint8_t proto, uint8_t ttl,
                                    uint32_t srcIp, uint32_t dstIp,
                                    const uint8_t *l4, size_t l4Len) {
  static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0};
  memcpy(out, snap, 8);
  uint8_t *ip = out + 8;
  memset(ip, 0, 20);
  ip[0] = 0x45; ip[8] = ttl; ip[9] = proto;
  WPA_PUT_BE16(ip + 2, (uint16_t)(20 + l4Len));
  WPA_PUT_BE32(ip + 12, srcIp);
  WPA_PUT_BE32(ip + 16, dstIp);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  memcpy(ip + 20, l4, l4Len);
  return 28 + l4Len;
}

static int repeaterSelftest(void) {
  // 1) Dual-VIF MAC derivation and RX filter constants.
  const uint8_t staMac[6] = {0x10, 0x22, 0x33, 0x44, 0x55, 0x66};
  const uint8_t upBssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
  const uint8_t clientMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  const uint8_t client2Mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x56};
  const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  uint8_t apMac[6] = {0};
  if (!repeaterDeriveApMac(staMac, apMac) || apMac[0] != 0x12 || apMac[5] != 0x67 ||
      memcmp(apMac + 1, staMac + 1, 4) != 0 || !unicastMac(apMac)) return 1;
  uint8_t badMcast[6] = {0x01, 0, 0, 0, 0, 1}, badZero[6] = {0};
  if (repeaterDeriveApMac(badMcast, apMac) || repeaterDeriveApMac(badZero, apMac)) return 1;
  uint32_t rcr20 = repeaterRxRcr(false), rcr80 = repeaterRxRcr(true);
  if ((rcr20 & 0xc0u) || !(rcr20 & 0x01u) || (rcr20 & 0x20u) || (rcr20 & (1u << 26)) ||
      !(rcr80 & (1u << 26)) || REPEATER_RX_MGMT_MASK != 0x3d17u ||
      REPEATER_RX_CTRL_MASK != 0x0500u || REPEATER_RX_DATA_MASK != 0xffffu) return 1;
  // 1b) Dual-port MAC register sequence (Port 0 = AP beacon port, Port 1 = upstream STA).
  struct RepeaterRegOp dpOps[16], tdOps[6];
  if (repeaterBuildDualPortOps(badMcast, staMac, upBssid, false, dpOps) != 0) return 1;
  size_t dpCount = repeaterBuildDualPortOps(apMac, staMac, upBssid, true, dpOps);
  if (dpCount != 15) return 1;
  if (dpOps[0].reg != 0x0610 || dpOps[0].val != WPA_GET_LE32(apMac) ||
      dpOps[1].reg != 0x0614 || dpOps[1].val != WPA_GET_LE16(apMac + 4) ||
      dpOps[2].reg != 0x0618 || dpOps[2].val != WPA_GET_LE32(apMac) ||
      dpOps[3].reg != 0x061c || dpOps[3].val != WPA_GET_LE16(apMac + 4) ||
      dpOps[4].reg != 0x0700 || dpOps[4].val != WPA_GET_LE32(staMac) ||
      dpOps[5].reg != 0x0704 || dpOps[5].val != WPA_GET_LE16(staMac + 4) ||
      dpOps[6].reg != 0x0708 || dpOps[6].val != WPA_GET_LE32(upBssid) ||
      dpOps[7].reg != 0x070c || dpOps[7].val != WPA_GET_LE16(upBssid + 4) ||
      dpOps[8].reg != 0x0608 || dpOps[8].val != rcr80 ||
      dpOps[9].reg != 0x06a0 || dpOps[9].val != REPEATER_RX_MGMT_MASK ||
      dpOps[10].reg != 0x06a2 || dpOps[10].val != REPEATER_RX_CTRL_MASK ||
      dpOps[11].reg != 0x06a4 || dpOps[11].val != REPEATER_RX_DATA_MASK ||
      dpOps[12].reg != 0x0102 || dpOps[12].mask != 0x0f || dpOps[12].val != 0x0b ||
      dpOps[13].reg != 0x0553 || dpOps[13].val != 0x02 ||
      dpOps[14].reg != 0x0551 || dpOps[14].mask != 0xff || dpOps[14].val != 0x08)
    return 1;
  size_t tdCount = repeaterBuildDualPortTeardownOps(tdOps);
  if (tdCount != 6 || tdOps[0].reg != 0x0700 || tdOps[0].val != 0 ||
      tdOps[2].reg != 0x0708 || tdOps[2].val != 0 ||
      tdOps[4].reg != 0x0102 || tdOps[4].mask != 0x0c || tdOps[4].val != 0 ||
      tdOps[5].reg != 0x0551 || tdOps[5].mask != 0xff || tdOps[5].val != 0x10)
    return 1;

  // 2) DFS refusal for repeater AP TX.
  static const unsigned okCh[] = {1, 6, 11, 13, 36, 40, 44, 48, 149, 153, 157, 161, 165};
  static const unsigned badCh[] = {0, 14, 52, 56, 60, 64, 100, 116, 120, 132, 140, 144, 169};
  for (unsigned i = 0; i < COUNT(okCh); i++) if (!repeaterChannelAllowed(okCh[i])) return 1;
  for (unsigned i = 0; i < COUNT(badCh); i++) if (repeaterChannelAllowed(badCh[i])) return 1;

  // 3) Dual-VIF RX dispatch.
  struct RepeaterVifCfg vcfg = {.wdsEnabled = false};
  memcpy(vcfg.staMac, staMac, 6);
  memcpy(vcfg.apMac, apMac, 6);
  memcpy(vcfg.upstreamBssid, upBssid, 6);
  uint8_t f[40] = {0};
  // Beacon from upstream -> STA; from own AP -> DROP; from stranger -> DROP.
  f[0] = 0x80; memcpy(f + 4, bcast, 6); memcpy(f + 10, upBssid, 6); memcpy(f + 16, upBssid, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_STA) return 1;
  memcpy(f + 10, apMac, 6); memcpy(f + 16, apMac, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_DROP) return 1;
  memcpy(f + 10, clientMac, 6); memcpy(f + 16, clientMac, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_DROP) return 1;
  // ProbeReq broadcast -> AP; self-echo from staMac -> DROP.
  f[0] = 0x40; memcpy(f + 4, bcast, 6); memcpy(f + 10, clientMac, 6); memcpy(f + 16, bcast, 6);
  if (repeaterRouteRx(&vcfg, f, 30) != REPEATER_VIF_AP) return 1;
  memcpy(f + 10, staMac, 6);
  if (repeaterRouteRx(&vcfg, f, 30) != REPEATER_VIF_DROP) return 1;
  // Broadcast Deauth from upstream AP (e.g. BIP-protected) -> STA.
  f[0] = 0xc0; memcpy(f + 4, bcast, 6); memcpy(f + 10, upBssid, 6); memcpy(f + 16, upBssid, 6);
  if (repeaterRouteRx(&vcfg, f, 30) != REPEATER_VIF_STA) return 1;
  // Auth to apMac -> AP; Auth from upstream to staMac -> STA.
  f[0] = 0xb0; memcpy(f + 4, apMac, 6); memcpy(f + 10, clientMac, 6); memcpy(f + 16, apMac, 6);
  if (repeaterRouteRx(&vcfg, f, 34) != REPEATER_VIF_AP) return 1;
  memcpy(f + 4, staMac, 6); memcpy(f + 10, upBssid, 6); memcpy(f + 16, upBssid, 6);
  if (repeaterRouteRx(&vcfg, f, 34) != REPEATER_VIF_STA) return 1;
  // PS-Poll to apMac -> AP; BAR from upstream to staMac -> STA.
  f[0] = 0xa4; memcpy(f + 4, apMac, 6); memcpy(f + 10, clientMac, 6);
  if (repeaterRouteRx(&vcfg, f, 20) != REPEATER_VIF_AP) return 1;
  f[0] = 0x84; memcpy(f + 4, staMac, 6); memcpy(f + 10, upBssid, 6);
  if (repeaterRouteRx(&vcfg, f, 20) != REPEATER_VIF_STA) return 1;
  // Data FromDS=1 to staMac / bcast -> STA; ToDS=1 to apMac -> AP; WDS gated on wdsEnabled.
  f[0] = 0x88; f[1] = 0x02; memcpy(f + 4, staMac, 6); memcpy(f + 10, upBssid, 6); memcpy(f + 16, clientMac, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_STA) return 1;
  memcpy(f + 4, bcast, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_STA) return 1;
  f[1] = 0x01; memcpy(f + 4, apMac, 6); memcpy(f + 10, clientMac, 6); memcpy(f + 16, upBssid, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_AP) return 1;
  memcpy(f + 10, apMac, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_DROP) return 1;
  f[1] = 0x03; memcpy(f + 4, staMac, 6); memcpy(f + 10, upBssid, 6); memcpy(f + 16, clientMac, 6);
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_DROP) return 1;
  vcfg.wdsEnabled = true;
  if (repeaterRouteRx(&vcfg, f, 40) != REPEATER_VIF_STA) return 1;

  // 4) Software beacon pacing.
  struct RepeaterBeaconPacer pacer;
  repeaterBeaconPacerInit(&pacer, 1000, 0);
  if (repeaterBeaconDue(&pacer, 1050, false) || !repeaterBeaconDue(&pacer, 1050, true) ||
      !repeaterBeaconDue(&pacer, 1102, false) || repeaterBeaconDue(&pacer, UINT64_MAX, true)) return 1;
  repeaterBeaconSent(&pacer, 1102);
  if (pacer.refreshes != 1 || pacer.nextAtMs != 1204) return 1;

  // 5) NAT TCP/UDP/ICMP forward + reverse + exact RFC 1624 checksum check + collision/expiry/eviction.
  struct RepeaterNatTable nat = {0};
  const uint32_t staIp = 0x0a000032u;     // 10.0.0.50
  const uint32_t cli1Ip = 0xc0a84f02u;    // 192.168.79.2
  const uint32_t cli2Ip = 0xc0a84f03u;    // 192.168.79.3
  const uint32_t remoteIp = 0x01010101u;  // 1.1.1.1
  uint8_t pkt[128], outMac[6];
  uint32_t outIp = 0;

  // 5a) TCP forward + reverse (same ephemeral port from two clients!).
  uint8_t tcp[24] = {0};
  WPA_PUT_BE16(tcp, 51234); WPA_PUT_BE16(tcp + 2, 443); tcp[12] = 0x50; tcp[13] = 0x02;
  memcpy(tcp + 20, "PING", 4);
  size_t tcpLen = repeaterBuildSnapIpv4(pkt, 6, 64, cli1Ip, remoteIp, tcp, sizeof(tcp));
  WPA_PUT_BE16(pkt + 28 + 16, internetChecksum(pkt + 28, sizeof(tcp),
               (uint16_t)~internetChecksum(pkt + 20, 8, 6 + (uint32_t)sizeof(tcp))));
  if (!repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, tcpLen, 1000)) return 1;
  uint16_t natPort1 = WPA_GET_BE16(pkt + 28);
  if (WPA_GET_BE32(pkt + 20) != staIp || pkt[16] != 63 ||
      internetChecksum(pkt + 8, 20, 0) != 0 ||
      internetChecksum(pkt + 28, sizeof(tcp),
                       (uint16_t)~internetChecksum(pkt + 20, 8, 6 + (uint32_t)sizeof(tcp))) != 0) return 1;
  // Second client uses identical port 51234 -> must get a distinct natPort.
  uint8_t pkt2[128];
  WPA_PUT_BE16(tcp + 16, 0);
  repeaterBuildSnapIpv4(pkt2, 6, 64, cli2Ip, remoteIp, tcp, sizeof(tcp));
  WPA_PUT_BE16(pkt2 + 28 + 16, internetChecksum(pkt2 + 28, sizeof(tcp),
               (uint16_t)~internetChecksum(pkt2 + 20, 8, 6 + (uint32_t)sizeof(tcp))));
  if (!repeaterNatOutbound(&nat, staIp, client2Mac, cli2Ip, pkt2, tcpLen, 1001)) return 1;
  uint16_t natPort2 = WPA_GET_BE16(pkt2 + 28);
  if (natPort2 == natPort1 || nat.active != 2 ||
      internetChecksum(pkt2 + 28, sizeof(tcp),
                       (uint16_t)~internetChecksum(pkt2 + 20, 8, 6 + (uint32_t)sizeof(tcp))) != 0) return 1;
  // Reverse TCP reply for client 1.
  WPA_PUT_BE16(tcp, 443); WPA_PUT_BE16(tcp + 2, natPort1); WPA_PUT_BE16(tcp + 16, 0);
  repeaterBuildSnapIpv4(pkt, 6, 55, remoteIp, staIp, tcp, sizeof(tcp));
  WPA_PUT_BE16(pkt + 28 + 16, internetChecksum(pkt + 28, sizeof(tcp),
               (uint16_t)~internetChecksum(pkt + 20, 8, 6 + (uint32_t)sizeof(tcp))));
  if (!repeaterNatInbound(&nat, staIp, pkt, tcpLen, outMac, &outIp, 1050) ||
      memcmp(outMac, clientMac, 6) != 0 || outIp != cli1Ip ||
      WPA_GET_BE32(pkt + 24) != cli1Ip || WPA_GET_BE16(pkt + 30) != 51234 || pkt[16] != 54 ||
      internetChecksum(pkt + 8, 20, 0) != 0 ||
      internetChecksum(pkt + 28, sizeof(tcp),
                       (uint16_t)~internetChecksum(pkt + 20, 8, 6 + (uint32_t)sizeof(tcp))) != 0) return 1;

  // 5b) UDP forward + reverse (non-zero checksum + zero checksum + RFC 768 0x0000->0xffff check).
  uint8_t udp[12] = {0};
  WPA_PUT_BE16(udp, 55000); WPA_PUT_BE16(udp + 2, 53); WPA_PUT_BE16(udp + 4, sizeof(udp));
  memcpy(udp + 8, "abcd", 4);
  size_t udpLen = repeaterBuildSnapIpv4(pkt, 17, 64, cli1Ip, remoteIp, udp, sizeof(udp));
  uint16_t uck = internetChecksum(pkt + 28, sizeof(udp),
                 (uint16_t)~internetChecksum(pkt + 20, 8, 17 + (uint32_t)sizeof(udp)));
  WPA_PUT_BE16(pkt + 28 + 6, uck ? uck : 0xffffu);
  if (!repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, udpLen, 1100)) return 1;
  uint16_t udpNatPort = WPA_GET_BE16(pkt + 28);
  if (internetChecksum(pkt + 8, 20, 0) != 0 ||
      internetChecksum(pkt + 28, sizeof(udp),
                       (uint16_t)~internetChecksum(pkt + 20, 8, 17 + (uint32_t)sizeof(udp))) != 0) return 1;
  WPA_PUT_BE16(udp, 53); WPA_PUT_BE16(udp + 2, udpNatPort); WPA_PUT_BE16(udp + 6, 0);
  repeaterBuildSnapIpv4(pkt, 17, 64, remoteIp, staIp, udp, sizeof(udp));
  uck = internetChecksum(pkt + 28, sizeof(udp),
        (uint16_t)~internetChecksum(pkt + 20, 8, 17 + (uint32_t)sizeof(udp)));
  WPA_PUT_BE16(pkt + 28 + 6, uck ? uck : 0xffffu);
  if (!repeaterNatInbound(&nat, staIp, pkt, udpLen, outMac, &outIp, 1110) ||
      memcmp(outMac, clientMac, 6) != 0 || outIp != cli1Ip || WPA_GET_BE16(pkt + 30) != 55000 ||
      internetChecksum(pkt + 8, 20, 0) != 0 ||
      internetChecksum(pkt + 28, sizeof(udp),
                       (uint16_t)~internetChecksum(pkt + 20, 8, 17 + (uint32_t)sizeof(udp))) != 0) return 1;
  // Zero UDP checksum stays 0 on IPv4; RFC 768 computed 0x0000 must serialize as 0xffff.
  WPA_PUT_BE16(udp, 55000); WPA_PUT_BE16(udp + 2, 53); WPA_PUT_BE16(udp + 6, 0);
  repeaterBuildSnapIpv4(pkt, 17, 64, cli1Ip, remoteIp, udp, sizeof(udp));
  if (!repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, udpLen, 1120) ||
      WPA_GET_BE16(pkt + 28 + 6) != 0) return 1;
  uint16_t rawComp = rfc1624Update(0x0001u, 0x0001u, 0x0002u); // ~(~0x0001 + ~1 + 2) = ~0xffff = 0x0000
  if (rawComp != 0x0000u) return 1;

  // 5c) ICMP Echo Request/Reply.
  uint8_t icmp[12] = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 't', 'e', 's', 't'};
  size_t icmpLen = repeaterBuildSnapIpv4(pkt, 1, 64, cli1Ip, remoteIp, icmp, sizeof(icmp));
  WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  if (!repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, icmpLen, 1200)) return 1;
  uint16_t icmpNatId = WPA_GET_BE16(pkt + 32);
  if (internetChecksum(pkt + 8, 20, 0) != 0 || internetChecksum(pkt + 28, sizeof(icmp), 0) != 0) return 1;
  icmp[0] = 0; WPA_PUT_BE16(icmp + 2, 0); WPA_PUT_BE16(icmp + 4, icmpNatId);
  repeaterBuildSnapIpv4(pkt, 1, 64, remoteIp, staIp, icmp, sizeof(icmp));
  WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  if (!repeaterNatInbound(&nat, staIp, pkt, icmpLen, outMac, &outIp, 1210) ||
      memcmp(outMac, clientMac, 6) != 0 || outIp != cli1Ip || WPA_GET_BE16(pkt + 32) != 0x1234 ||
      internetChecksum(pkt + 8, 20, 0) != 0 || internetChecksum(pkt + 28, sizeof(icmp), 0) != 0) return 1;

  // 5d) Negative NAT guards: spoofed src, TTL==1, fragmented, local subnet dst.
  repeaterBuildSnapIpv4(pkt, 1, 64, cli2Ip, remoteIp, icmp, sizeof(icmp));
  pkt[28] = 8; WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  if (repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, icmpLen, 1300)) return 1;
  repeaterBuildSnapIpv4(pkt, 1, 1, cli1Ip, remoteIp, icmp, sizeof(icmp));
  pkt[28] = 8; WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  if (repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, icmpLen, 1300)) return 1;
  repeaterBuildSnapIpv4(pkt, 1, 64, cli1Ip, REPEATER_AP_GW, icmp, sizeof(icmp));
  pkt[28] = 8; WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  if (repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, icmpLen, 1300)) return 1;
  repeaterBuildSnapIpv4(pkt, 1, 64, cli1Ip, remoteIp, icmp, sizeof(icmp));
  pkt[28] = 8; WPA_PUT_BE16(pkt + 30, internetChecksum(pkt + 28, sizeof(icmp), 0));
  WPA_PUT_BE16(pkt + 14, 0x2000); WPA_PUT_BE16(pkt + 18, 0); WPA_PUT_BE16(pkt + 18, internetChecksum(pkt + 8, 20, 0));
  if (repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, icmpLen, 1300)) return 1;

  // 5e) Client eviction, expiry, and 64-entry LRU eviction.
  repeaterEvictClientNat(&nat, client2Mac);
  if (nat.active != 3) return 1;
  repeaterNatExpire(&nat, 1210 + REPEATER_ICMP_TIMEOUT_MS + 1); // ICMP expired, TCP/UDP alive
  if (nat.active != 2) return 1;
  repeaterNatExpire(&nat, 1120 + REPEATER_UDP_TIMEOUT_MS + 1); // UDP expired, TCP alive
  if (nat.active != 1) return 1;
  repeaterNatExpire(&nat, 1050 + REPEATER_TCP_TIMEOUT_MS + 1); // TCP expired
  if (nat.active != 0) return 1;
  for (unsigned i = 0; i < REPEATER_MAX_NAT + 4; i++) {
    WPA_PUT_BE16(udp, (uint16_t)(20000 + i)); WPA_PUT_BE16(udp + 2, 53); WPA_PUT_BE16(udp + 6, 0);
    repeaterBuildSnapIpv4(pkt, 17, 64, cli1Ip, remoteIp, udp, sizeof(udp));
    if (!repeaterNatOutbound(&nat, staIp, clientMac, cli1Ip, pkt, udpLen, 200000u + i)) return 1;
  }
  if (nat.active != REPEATER_MAX_NAT || nat.evicted < 4) return 1;

  // 6) Proxy-ARP and downstream DHCP (options 3 & 6).
  uint8_t arpReq[36], arpRep[36];
  arpPacket(arpReq, 1, clientMac, cli1Ip, bcast, REPEATER_AP_GW);
  if (repeaterProxyArpReply(apMac, clientMac, cli1Ip, arpReq, sizeof(arpReq), arpRep) != 36 ||
      WPA_GET_BE16(arpRep + 14) != 2 || memcmp(arpRep + 16, apMac, 6) != 0 ||
      WPA_GET_BE32(arpRep + 22) != REPEATER_AP_GW) return 1;
  arpPacket(arpReq, 1, clientMac, cli1Ip, bcast, remoteIp);
  if (repeaterProxyArpReply(apMac, clientMac, cli1Ip, arpReq, sizeof(arpReq), arpRep) != 0) return 1;

  struct ApSession apSess = {.open = true};
  struct ApSta *sta = &apSess.stas[0];
  sta->inUse = true; sta->authorized = true; sta->pairwise = 2; sta->aid = 1;
  memcpy(sta->mac, clientMac, 6);
  repeaterInitStaLease(sta, 0);
  uint8_t disc[336], dhcpRep[600], dstMac[6];
  struct DhcpLease reqLease = {0};
  size_t discLen = dhcpPacket(disc, clientMac, 0x11223344u, 1, &reqLease);
  size_t offerLen = repeaterDhcpReply(&apSess, sta, &sta->lease, 0x08080808u,
                                      disc, discLen, dhcpRep, dstMac, 5000);
  if (!offerLen || internetChecksum(dhcpRep + 8, 20, 0) != 0) return 1;
  size_t ulen = WPA_GET_BE16(dhcpRep + 28 + 4);
  if (internetChecksum(dhcpRep + 28, ulen,
                       (uint16_t)~internetChecksum(dhcpRep + 20, 8, 17 + (uint32_t)ulen)) != 0) return 1;
  bool sawOpt3 = false, sawOpt6 = false;
  for (size_t p = 240; p < offerLen - 36; ) {
    uint8_t id = dhcpRep[36 + p];
    if (id == 255) break;
    if (id == 0) { p++; continue; }
    uint8_t n = dhcpRep[36 + p + 1];
    if (id == 3 && n == 4 && WPA_GET_BE32(dhcpRep + 36 + p + 2) == REPEATER_AP_GW) sawOpt3 = true;
    if (id == 6 && n == 4 && WPA_GET_BE32(dhcpRep + 36 + p + 2) == 0x08080808u) sawOpt6 = true;
    p += 2 + n;
  }
  if (!sawOpt3 || !sawOpt6) return 1;
  // Open-AP STA-to-STA forwarding allows pairwise==0; secured AP requires pairwise==2.
  struct ApSta openDst = {.inUse = true, .authorized = true, .pairwise = 0};
  memcpy(openDst.mac, client2Mac, 6);
  if (!repeaterStaCanForward(&apSess, &openDst)) return 1;
  apSess.open = false;
  if (repeaterStaCanForward(&apSess, &openDst)) return 1;
  openDst.pairwise = 2;
  if (!repeaterStaCanForward(&apSess, &openDst)) return 1;
  apSess.open = true;
  // Inbound WDS reflection drops frames from local AP, STA, or associated downstream client.
  if (!repeaterWdsReflected(&apSess, apMac, staMac, bcast, apMac) ||
      !repeaterWdsReflected(&apSess, apMac, staMac, bcast, staMac) ||
      !repeaterWdsReflected(&apSess, apMac, staMac, bcast, clientMac) ||
      repeaterWdsReflected(&apSess, apMac, staMac, client2Mac, clientMac) ||
      repeaterWdsReflected(&apSess, apMac, staMac, bcast, upBssid)) return 1;
  sta->authorized = false; // An Auth frame alone must not silence that address upstream.
  if (repeaterWdsReflected(&apSess, apMac, staMac, bcast, clientMac)) return 1;
  sta->authorized = true;
  // Short/malformed DHCP request returns 0 without underflow.
  uint8_t shortDhcp[16] = {0};
  if (repeaterDhcpReply(&apSess, sta, &sta->lease, 0x08080808u, shortDhcp, sizeof(shortDhcp),
                        dhcpRep, dstMac, 5001) != 0) return 1;
  // Upstream LeaseState renewal transition check.
  struct LeaseState upLease = {
    .lease = {.address = staIp, .server = 0x0a000001u, .mask = 0xffffff00u,
              .router = 0x0a000001u, .seconds = 120, .renew = 60, .rebind = 105, .provided = 3},
    .start = 1000, .phase = LEASE_BOUND
  };
  if (checkLease(&upLease, 61000) != 0 || leaseDue(&upLease, 61000) != LEASE_RENEWING) return 1;
  upLease.requestAt = 61000; upLease.pending = true;
  struct DhcpLease renewAck = upLease.lease; renewAck.type = 5;
  if (leaseReply(&upLease, &renewAck, 61500) != 1 || upLease.phase != LEASE_BOUND ||
      upLease.renewals != 1 || upLease.pending) return 1;

  // 7) WDS 4-address framing + CCMP AAD (28B non-QoS, 30B QoS) + encrypt/decrypt round-trip.
  struct Beacon upAp = {.channel = 36};
  memcpy(upAp.bssid, upBssid, 6);
  struct WpaSession wTx = {.state = WPA_COMPLETED, .ap = &upAp};
  struct WpaSession wRx = {.state = WPA_COMPLETED, .ap = &upAp};
  memcpy(wTx.own, staMac, 6); memcpy(wRx.own, upBssid, 6);
  struct Beacon rxAp = {.channel = 36};
  memcpy(rxAp.bssid, staMac, 6);
  wRx.ap = &rxAp;
  for (unsigned i = 0; i < 16; i++) wTx.keys[4][i] = wRx.keys[4][i] = (uint8_t)(0x40 + i);
  wTx.keySet[4] = wRx.keySet[4] = true;

  // Verify exact AAD bytes for non-QoS (28B) and QoS (30B).
  uint8_t hdr32[32], aad[30], nonce[13];
  if (wdsBuildHeader(hdr32, sizeof(hdr32), upBssid, staMac, client2Mac, clientMac, 7, 5, true) != 32) return 1;
  if (ccmpHeader4Addr(hdr32, 32, 0x010203040506ULL, aad, nonce) != 30 ||
      aad[0] != 0x88 || aad[1] != 0x43 || memcmp(aad + 2, upBssid, 6) != 0 ||
      memcmp(aad + 8, staMac, 6) != 0 || memcmp(aad + 14, client2Mac, 6) != 0 ||
      aad[20] != 0 || aad[21] != 0 || memcmp(aad + 22, clientMac, 6) != 0 ||
      aad[28] != 5 || aad[29] != 0 || nonce[0] != 5 || memcmp(nonce + 1, staMac, 6) != 0 ||
      nonce[7] != 1 || nonce[12] != 6) return 1;
  if (wdsBuildHeader(hdr32, sizeof(hdr32), upBssid, staMac, client2Mac, clientMac, 3, -1, true) != 30) return 1;
  if (ccmpHeader4Addr(hdr32, 30, 9, aad, nonce) != 28 || aad[0] != 0x08 || aad[1] != 0x43 ||
      memcmp(aad + 22, clientMac, 6) != 0 || nonce[0] != 0 || nonce[12] != 9) return 1;
  // Reject 3-address frame and fragmented 4-address frame.
  hdr32[1] = 0x41;
  if (wdsHeaderLength(hdr32, 30) != 0) return 1;
  hdr32[1] = 0x47;
  if (wdsHeaderLength(hdr32, 30) != 0) return 1;

  // Full CCMP round-trip (QoS TID=0 and non-QoS TID=-1) + negative tamper/replay checks.
  static const uint8_t wdsMsg[] = "\xaa\xaa\x03\x00\x00\x00\x08\x00wds-4addr-payload";
  uint8_t wdsBuf[4096], wdsDec[4096], gotDa[6], gotSa[6];
  for (int tid = -1; tid <= 0; tid++) {
    size_t txLen = wdsCcmpEncrypt(&wTx, upBssid, client2Mac, clientMac, wdsMsg, sizeof(wdsMsg), tid, wdsBuf);
    if (txLen <= 40 + 30 + 16) return 1;
    // Append 4B dummy FCS as hardware RX descriptor does.
    size_t rxLen = txLen - 40;
    if (rxLen + 4 > sizeof(wdsBuf) - 40) return 1;
    memset(wdsBuf + 40 + rxLen, 0, 4);
    size_t decLen = wdsCcmpDecrypt(&wRx, wdsBuf + 40, rxLen + 4, wdsDec, gotDa, gotSa);
    if (decLen != sizeof(wdsMsg) || memcmp(wdsDec, wdsMsg, sizeof(wdsMsg)) != 0 ||
        memcmp(gotDa, client2Mac, 6) != 0 || memcmp(gotSa, clientMac, 6) != 0) return 1;
    // Replay must be rejected.
    if (wdsCcmpDecrypt(&wRx, wdsBuf + 40, rxLen + 4, wdsDec, gotDa, gotSa) != 0) return 1;
    // Tampering A4 must fail CCM auth.
    wdsBuf[40 + 24] ^= 0x01;
    if (wdsCcmpDecrypt(&wRx, wdsBuf + 40, rxLen + 4, wdsDec, gotDa, gotSa) != 0) return 1;
    wdsBuf[40 + 24] ^= 0x01;
    // Tampering QoS TID must fail CCM auth.
    if (tid >= 0) {
      wdsBuf[40 + 30] ^= 0x01;
      if (wdsCcmpDecrypt(&wRx, wdsBuf + 40, rxLen + 4, wdsDec, gotDa, gotSa) != 0) return 1;
      wdsBuf[40 + 30] ^= 0x01;
      // A-MSDU bit (0x80) in QoS ctrl must be rejected.
      wdsBuf[40 + 30] |= 0x80;
      if (wdsCcmpDecrypt(&wRx, wdsBuf + 40, rxLen + 4, wdsDec, gotDa, gotSa) != 0) return 1;
    } else {
      // Non-QoS WDS must advance txSeq[0] and enable SW_SEQ.
      if (wTx.txSeq[0] != 1 || (WPA_GET_LE32(wdsBuf) & (1u << 31))) return 1;
    }
  }
  // Open-mode WDS round-trip.
  wTx.open = wRx.open = true;
  size_t openLen = wdsCcmpEncrypt(&wTx, upBssid, client2Mac, clientMac, wdsMsg, sizeof(wdsMsg), 0, wdsBuf);
  if (!openLen) return 1;
  memset(wdsBuf + openLen, 0, 4);
  if (wdsCcmpDecrypt(&wRx, wdsBuf + 40, openLen - 40 + 4, wdsDec, gotDa, gotSa) != sizeof(wdsMsg) ||
      memcmp(wdsDec, wdsMsg, sizeof(wdsMsg)) != 0) return 1;
  forced_memzero(&wTx, sizeof(wTx));
  forced_memzero(&wRx, sizeof(wRx));
  puts("PASS: repeater dual-VIF MAC/RX/DFS, beacon pacing, NAT TCP/UDP/ICMP + RFC 1624, DHCP/proxy-ARP, and WDS 4-addr CCMP");
  return 0;
}

#endif // !T2U_REPEATER_RADIO && !T2U_REPEATER_CORE_H

#if defined(T2U_REPEATER_RADIO) && !defined(T2U_REPEATER_RADIO_H)
#define T2U_REPEATER_RADIO_H

static int repeaterApplyRegOps(libusb_device_handle *usb, const struct RepeaterRegOp *ops, size_t n) {
  for (size_t i = 0; i < n; i++) {
    int r = ops[i].mask ? updateReg(usb, ops[i].reg, ops[i].len, ops[i].mask, ops[i].val)
                        : writeReg(usb, ops[i].reg, ops[i].len, ops[i].val);
    if (r) return r;
  }
  return 0;
}

static int repeaterStartApLocal(struct ApSession *s, const uint8_t apMac[6],
                                const char *localSsid, unsigned channel, unsigned width,
                                bool apOpen, const uint8_t *apPmk) {
  struct SecurityConfig savedSec = secCfg;
  struct ApConfig savedAp = apCfg;
  memset(&secCfg, 0, sizeof(secCfg));
  secCfg.openMode = apOpen;
  if (repeaterCfg.hasApPassphrase) {
    snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", repeaterCfg.apPassphrase);
    secCfg.hasPassphrase = true;
  }
  apCfg = (struct ApConfig){.width = width, .openMode = apOpen};
  struct Beacon profile = {
    .channel = (uint8_t)channel,
    .capability = (uint16_t)(apOpen ? 0x01 : 0x11),
    .privacy = !apOpen,
    .open = apOpen,
    .ht40 = (width >= 40),
    .vht = (width == 80 && !band24(channel)),
    .vht80 = (width == 80 && !band24(channel)),
    .rateCount = 8
  };
  static const uint8_t rates2[] = {0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108};
  static const uint8_t rates5[] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108};
  memcpy(profile.rates, band24(channel) ? rates2 : rates5, 8);
  memcpy(profile.bssid, apMac, 6);
  profile.ssidLength = (uint8_t)strlen(localSsid);
  memcpy(profile.ssid, localSsid, profile.ssidLength);
  int rc = startApSession(s, &profile, apPmk);
  secCfg = savedSec;
  apCfg = savedAp;
  forced_memzero(&savedSec, sizeof(savedSec));
  return rc;
}

static int repeaterRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                             const char *upSsid, const char *localSsid,
                             unsigned requestedChannel, const uint8_t *upPmk,
                             const uint8_t *apPmk) {
  if (monitorOnly || dfsClientOptIn || secCfg.oweMode || secCfg.wpa3Mode ||
      !upSsid || !*upSsid || strlen(upSsid) > 32 ||
      !localSsid || !*localSsid || strlen(localSsid) > 32 ||
      (!secCfg.openMode && !upPmk) || (!repeaterCfg.apOpen && !apPmk))
    return LIBUSB_ERROR_INVALID_PARAM;
  if (requestedChannel && !repeaterChannelAllowed(requestedChannel)) {
    fputs("repeater: DFS or unsupported channel refused for AP TX\n", stderr);
    return LIBUSB_ERROR_INVALID_PARAM;
  }
  uint8_t staMac[6], apMac[6];
  memcpy(staMac, activeOwnMac(efuse), 6);
  if (!repeaterDeriveApMac(staMac, apMac)) return LIBUSB_ERROR_INVALID_PARAM;

  // 1) Passive beacon scan on non-DFS apChannel() channels only.
  struct Beacon seen[64];
  unsigned seenCount = 0;
  uint8_t scanBuf[32768];
  for (unsigned c = 0; c < COUNT(channels) && !interrupted && !seenCount; c++) {
    unsigned ch = channels[c];
    if (requestedChannel ? ch != requestedChannel : !repeaterChannelAllowed(ch)) continue;
    TRY(setChannel(usb, ch, efuse));
    uint64_t t0 = monotonicMs();
    while (!interrupted && monotonicMs() - t0 < (requestedChannel ? 1500u : 350u)) {
      int received = 0;
      int r = libusb_bulk_transfer(usb, 0x84, scanBuf, sizeof(scanBuf), &received, 100);
      if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) return r;
      for (size_t off = 0; off + 24 <= (size_t)received; ) {
        struct RxRecord rx;
        if (decodeRx(scanBuf + off, (size_t)received - off, &rx)) break;
        off += rx.consumed;
        if (rx.bad || rx.c2h) continue;
        struct Beacon b;
        if (decodeBeacon(rx.frame, rx.length, &b)) continue;
        if (!matchesTarget(&b, upSsid, requestedChannel, bssidSelected ? selectedBssid : NULL)) continue;
        b.hasSignal = rx.hasSignal; b.signalDbm = rx.signalDbm;
        if (seenCount < COUNT(seen)) seen[seenCount++] = b;
      }
    }
  }
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  if (!seenCount) {
    fputs("repeater: upstream AP beacon not found\n", stderr);
    return LIBUSB_ERROR_NOT_FOUND;
  }
  int best = 0;
  for (unsigned i = 1; i < seenCount; i++)
    if (seen[i].hasSignal && (!seen[best].hasSignal || seen[i].signalDbm > seen[best].signalDbm))
      best = (int)i;
  struct Beacon upAp = seen[best];
  if (!repeaterChannelAllowed(upAp.channel)) {
    fprintf(stderr, "repeater: refusing DFS upstream channel %u for repeater AP TX\n", upAp.channel);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  unsigned width = 20;
  if (!supportedTarget(&upAp)) return LIBUSB_ERROR_NOT_SUPPORTED;
  upAp.open = secCfg.openMode;
  if (!upAp.open && !selectApSecurity(&upAp, &upAp.selectedKeyMgmt, &upAp.selectedMfp, &upAp.saeH2e))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  int cck = band24(upAp.channel) ? staTxPower(efuse, upAp.channel, POWER_CCK) : 0;
  int ofdm = staTxPower(efuse, upAp.channel, POWER_OFDM);
  if (cck < 0 || ofdm < 0 || !apRatePowersValid(efuse, upAp.channel, width))
    return LIBUSB_ERROR_NOT_SUPPORTED;

  // 2) Upstream STA auth/assoc with port 0 MAC = staMac for reliable hardware ACKs.
  TRY(setChannel(usb, upAp.channel, efuse));
  TRY(calibrateChannelRadio(usb, upAp.channel, width));
  TRY(writeReg(usb, 0x610, 4, WPA_GET_LE32(staMac)));
  TRY(writeReg(usb, 0x614, 2, WPA_GET_LE16(staMac + 4)));
  TRY(writeReg(usb, 0x618, 4, WPA_GET_LE32(upAp.bssid)));
  TRY(writeReg(usb, 0x61c, 2, WPA_GET_LE16(upAp.bssid + 4)));
  TRY(writeReg(usb, 0x608, 4, 0x9000208a));
  TRY(writeReg(usb, 0x6a0, 2, 0x1d02));
  TRY(writeReg(usb, 0x6a2, 2, 0));
  TRY(writeReg(usb, 0x6a4, 2, 0));
  TRY(writeReg(usb, 0x522, 1, 0x6f));
  uint8_t saePmk[32] = {0};
  int saePwe = 0;
  const uint8_t *activeUpPmk = upPmk;
  int result = 0;
  if (!upAp.open && upAp.selectedKeyMgmt == WPA_KEY_MGMT_SAE) {
    if (!secCfg.hasPassphrase) return LIBUSB_ERROR_INVALID_PARAM;
    result = saeAuthenticate(usb, &upAp, staMac, secCfg.passphrase, saePmk, pendingSaePmkid, &saePwe);
    if (!result) { hasPendingSaePmkid = true; activeUpPmk = saePmk; }
  } else {
    result = exchangeManagement(usb, &upAp, staMac, false);
  }
  if (!result) result = exchangeManagement(usb, &upAp, staMac, true);
  if (result) { forced_memzero(saePmk, sizeof(saePmk)); return result; }

  // 3) Bring up dual-VIF engine: WpaSession (staMac) + ApSession (apMac) on exact same channel/width.
  if (eloop_init()) { forced_memzero(saePmk, sizeof(saePmk)); return LIBUSB_ERROR_OTHER; }
  struct WpaSession w = {0};
  struct ApSession ap = {0};
  struct RepeaterNatTable nat = {0};
  struct RepeaterBeaconPacer pacer;
  struct LeaseState staLease = {0};
  struct Gateway upGw = {0};
  struct RepeaterVifCfg vcfg = {.wdsEnabled = repeaterCfg.wds};
  memcpy(vcfg.staMac, staMac, 6);
  memcpy(vcfg.apMac, apMac, 6);
  memcpy(vcfg.upstreamBssid, upAp.bssid, 6);
  uint32_t dhcpXid = 0;
  unsigned dhcpPhase = 0, dhcpSent = 0;
  uint64_t dhcpAt = 0, natExpireAt = 0, lastStatusAt = 0;
  uint8_t *rxBuffer = NULL, txBuffer[4096], plain[4096], replyData[4096], pkt[4096];
  bool staReady = false;

  result = startWpa(&w, &upAp, staMac, activeUpPmk, monotonicMs());
  forced_memzero(saePmk, sizeof(saePmk));
  if (!result) result = repeaterStartApLocal(&ap, apMac, localSsid, upAp.channel, width,
                                             repeaterCfg.apOpen, apPmk);
  if (!result && os_get_random((uint8_t *)&dhcpXid, sizeof(dhcpXid))) result = LIBUSB_ERROR_OTHER;
  // Switch AP onto Port 0 (required by hardware beacon TX / beaconStart()) and
  // STA onto Port 1 (0x700 MACID1, 0x708 BSSID1, 0x102[3:2]=2, 0x551=0x08), matching
  // upstream Linux rtw88 rtw_core_port_switch(). RCR_AAP stays set for software dispatch.
  struct RepeaterRegOp dpOps[16];
  size_t dpCount = repeaterBuildDualPortOps(apMac, staMac, upAp.bssid, upAp.vht, dpOps);
  if (!result && !dpCount) result = LIBUSB_ERROR_INVALID_PARAM;
  if (!result) result = writeReg(usb, 0x522, 1, 0xff);
  if (!result) result = apProgramRates(usb, efuse, &ap.ap, upAp.channel, width);
  if (!result) forceDfsTxNotice(upAp.channel);
  if (!result) result = repeaterApplyRegOps(usb, dpOps, dpCount);
  if (!result) result = beaconUpload(usb, &ap.ap);
  if (!result) result = beaconStart(usb, &ap.ap);
  if (!result) result = rxStart(usb);
  if (!result) result = writeReg(usb, 0x522, 1, 0);
  if (result) goto done;

  uint64_t start = monotonicMs();
  repeaterBeaconPacerInit(&pacer, start, REPEATER_BCN_INTERVAL_MS);
  natExpireAt = start + 10000;
  lastStatusAt = start + 15000;
  printf("Repeater started: upstream=\"%s\" -> local=\"%s\" ch=%u width=%uMHz sta=%02x:%02x:%02x:%02x:%02x:%02x ap=%02x:%02x:%02x:%02x:%02x:%02x wds=%s\n",
         upSsid, localSsid, upAp.channel, width,
         staMac[0], staMac[1], staMac[2], staMac[3], staMac[4], staMac[5],
         apMac[0], apMac[1], apMac[2], apMac[3], apMac[4], apMac[5],
         repeaterCfg.wds ? "on" : "off");
  static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  static const uint8_t zeroMac[6] = {0};

  while (!interrupted && !result) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (wpaTick(&w)) { result = w.failure ? w.failure : LIBUSB_ERROR_ACCESS; break; }
    if (runDueTimers() || ap.failure) { result = ap.failure ? ap.failure : LIBUSB_ERROR_IO; break; }
    if ((result = flushEapol(usb, &w)) < 0) break;
    if ((result = flushAllApEapol(usb, &ap, txBuffer)) < 0) break;
    if (repeaterBeaconDue(&pacer, now, ap.timDirty)) {
      result = beaconRefresh(usb, &ap);
      if (result) break;
      repeaterBeaconSent(&pacer, now);
    }
    if (now >= natExpireAt) { repeaterNatExpire(&nat, now); natExpireAt = now + 10000; }
    // Upstream DHCP client + gateway ARP resolution.
    if (w.state == WPA_COMPLETED && !staReady) {
      if (dhcpPhase < 2 && (!dhcpSent || now - dhcpAt >= 4000)) {
        size_t dn = dhcpPacket(pkt, staMac, dhcpXid, dhcpPhase == 0 ? 1 : 3, &staLease.lease);
        if ((result = sendProtected(usb, &w, bcast, pkt, dn)) < 0) break;
        dhcpAt = now; dhcpSent++;
      } else if (dhcpPhase == 2 && (!dhcpSent || now - dhcpAt >= 2000)) {
        arpPacket(pkt, 1, staMac, staLease.lease.address, zeroMac, staLease.lease.router);
        if ((result = sendProtected(usb, &w, bcast, pkt, 36)) < 0) break;
        dhcpAt = now; dhcpSent++;
      }
    } else if (w.state == WPA_COMPLETED && staReady && !repeaterCfg.wds) { // WDS bridges; it never uses the lease.
      if ((result = checkLease(&staLease, now)) < 0) break;
      int req = leaseDue(&staLease, now);
      if (req < 0) { result = SESSION_LEASE_LOST; break; }
      if (req > 0) {
        if (os_get_random((uint8_t *)&staLease.xid, sizeof(staLease.xid))) {
          result = LIBUSB_ERROR_OTHER; break;
        }
        staLease.requestAt = now;
        staLease.pending = true;
        size_t dn = dhcpPacket(pkt, staMac, staLease.xid,
                               req == LEASE_RENEWING ? DHCP_RENEW : DHCP_REBIND,
                               &staLease.lease);
        const uint8_t *hop = req == LEASE_REBINDING ? bcast :
                             unicastMac(staLease.serverHop) ? staLease.serverHop : upGw.mac;
        if ((result = sendProtected(usb, &w, hop, pkt, dn)) < 0) break;
      }
    }
    unsigned authCount = 0;
    for (unsigned i = 0; i < AP_MAX_STAS; i++) {
      struct ApSta *sta = &ap.stas[i];
      if (!sta->inUse) continue;
      if (sta->disconnectPending) {
        size_t dn = apDeauthToSta(&ap, sta, sta->disconnectReason, txBuffer);
        int dr = dn ? transmitFrame(usb, 0x09, txBuffer, dn) : 0;
        repeaterEvictClientNat(&nat, sta->mac);
        apResetSta(&ap, sta);
        if (dr) { result = dr; break; }
        continue;
      }
      if (sta->authorized && (ap.open || sta->pairwise == 2)) {
        authCount++;
        if (now >= sta->lastRxMs && now - sta->lastRxMs >= AP_INACTIVITY_MS) {
          repeaterEvictClientNat(&nat, sta->mac);
          sta->disconnectPending = true; sta->disconnectReason = 4;
          size_t dn = apDeauthToSta(&ap, sta, sta->disconnectReason, txBuffer);
          int dr = dn ? transmitFrame(usb, 0x09, txBuffer, dn) : 0;
          apResetSta(&ap, sta);
          authCount--;
          if (dr) { result = dr; break; }
          continue;
        }
      } else if (now >= sta->authAt && now - sta->authAt >= AP_AUTH_TIMEOUT_MS) {
        repeaterEvictClientNat(&nat, sta->mac);
        apResetSta(&ap, sta);
        continue;
      }
      if (apLeaseTick(&sta->lease, now) < 0) { result = LIBUSB_ERROR_IO; break; }
    }
    if (result) break;
    if (now >= lastStatusAt) {
      printf("Repeater status: sta=%s clients=%u nat_active=%u bcn_refresh=%u\n",
             staReady ? "ready" : "connecting", authCount, nat.active, pacer.refreshes);
      lastStatusAt = now + 15000;
    }
    int received = 0;
    int read = rxRead(usb, &rxBuffer, &received, -1, -1, 50);
    if (read && read != LIBUSB_ERROR_TIMEOUT) { result = read; break; }
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    for (size_t offset = 0; offset + 24 <= (size_t)received && !result && !interrupted; ) {
      struct RxRecord rx;
      if (decodeRx(rxBuffer + offset, (size_t)received - offset, &rx)) { result = LIBUSB_ERROR_IO; break; }
      offset += rx.consumed;
      if (rx.bad || rx.c2h || rx.length < 4) continue;
      const uint8_t *frame = rx.frame;
      uint64_t rxTime = monotonicMs();
      enum RepeaterVif target = repeaterRouteRx(&vcfg, frame, rx.length);
      if (target == REPEATER_VIF_STA) {
        if (repeaterCfg.wds && (frame[0] & 0x0c) == 0x08 && (frame[1] & 3) == 3) {
          uint8_t da[6], sa[6];
          size_t plen = wdsCcmpDecrypt(&w, frame, rx.length, plain, da, sa);
          if (plen) {
            bool isEapol = plen >= 8 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8);
            bool reflected = repeaterWdsReflected(&ap, apMac, staMac, da, sa);
            if (!isEapol && !reflected && (is_multicast_ether_addr(da) || apFindSta(&ap, da)))
              result = apTransmitData(usb, &ap, sa, da, plain, plen, txBuffer);
          }
          continue;
        }
        size_t decLen = receiveManaged(&w, &rx, plain);
        if ((result = flushEapol(usb, &w)) < 0) break;
        struct Msdu parts[MAX_RX_MSDUS];
        size_t count = splitReceivedData(&w, &rx, plain, decLen, parts);
        for (size_t p = 0; p < count && !result; p++) {
          const uint8_t *mp = parts[p].data, *srcMac = parts[p].source;
          size_t ml = parts[p].length;
          if (!staReady && dhcpPhase < 2) {
            struct DhcpLease rep;
            if (!decodeDhcp(mp, ml, staMac, dhcpXid, &rep)) {
              if (dhcpPhase == 0 && rep.type == 2) {
                staLease.lease = rep; dhcpPhase = 1; dhcpSent = 0; dhcpAt = 0;
              } else if (dhcpPhase == 1 && rep.type == 5 && rep.address == staLease.lease.address) {
                staLease.lease = rep; staLease.start = rxTime;
                staLease.phase = LEASE_BOUND; staLease.pending = false; staLease.next = 0;
                memcpy(staLease.serverHop, srcMac, 6);
                dhcpPhase = 2; dhcpSent = 0; dhcpAt = 0;
              }
            }
            continue;
          }
          if (staReady && staLease.pending) {
            struct DhcpLease rep;
            if (!decodeDhcp(mp, ml, staMac, staLease.xid, &rep)) {
              int accepted = leaseReply(&staLease, &rep, rxTime);
              if (accepted < 0) { result = checkLease(&staLease, rxTime); break; }
              if (accepted > 0) continue;
            }
          }
          if (validArp(mp, ml, srcMac)) {
            unsigned op = WPA_GET_BE16(mp + 14);
            uint32_t sip = WPA_GET_BE32(mp + 22), tip = WPA_GET_BE32(mp + 32);
            if (!staReady && dhcpPhase == 2 && op == 2 && sip == staLease.lease.router &&
                tip == staLease.lease.address) {
              memcpy(upGw.mac, mp + 16, 6); upGw.confirmedAt = rxTime; staReady = true;
            } else if (staReady && op == 1 && tip == staLease.lease.address) {
              arpPacket(pkt, 2, staMac, staLease.lease.address, mp + 16, sip);
              result = sendProtected(usb, &w, mp + 16, pkt, 36);
            }
            continue;
          }
          if (staReady && ml <= sizeof(pkt)) {
            memcpy(pkt, mp, ml);
            uint8_t dstCli[6]; uint32_t dstIp = 0;
            if (repeaterNatInbound(&nat, staLease.lease.address, pkt, ml, dstCli, &dstIp, rxTime))
              result = apTransmitData(usb, &ap, apMac, dstCli, pkt, ml, txBuffer);
          }
        }
      } else if (target == REPEATER_VIF_AP) {
        if (rx.length >= 20 && frame[0] == 0xa4) {
          struct ApSta *sta = apFindSta(&ap, frame + 10);
          if (sta && sta->authorized && (WPA_GET_LE16(frame + 2) & 0x3fff) == sta->aid) {
            sta->lastRxMs = rxTime;
            result = apDrainSleepingSta(usb, &ap, sta, true, txBuffer);
          }
          continue;
        }
        if (rx.length >= 28 && (frame[0] & 0x0c) == 0x08 && (frame[1] & 3) == 1) {
          struct ApSta *sta = apFindSta(&ap, frame + 10);
          if (sta && sta->authorized) {
            sta->lastRxMs = rxTime;
            bool pm = (frame[1] & 0x10) != 0;
            if (pm && !sta->sleeping) sta->sleeping = true;
            else if (!pm && sta->sleeping) {
              sta->sleeping = false;
              result = apDrainSleepingSta(usb, &ap, sta, false, txBuffer);
              if (result) break;
            }
          }
          if (frame[0] == 0x48 || frame[0] == 0xc8) continue;
        }
        if (rx.length >= 30 && (frame[0] == 0xa0 || frame[0] == 0xc0) &&
            !(frame[1] & 0x87) && !(frame[22] & 15)) {
          struct ApSta *sta = apFindSta(&ap, frame + 10);
          if (sta) {
            uint16_t reason = 3; size_t saLen = 0;
            enum ApDisconnectResult act = apClientDisconnect(&ap, sta, frame, rx.length,
                                                             &reason, txBuffer, &saLen);
            if (act == AP_DISCONNECT_SA_QUERY && saLen)
              result = transmitFrame(usb, 0x09, txBuffer, saLen);
            else if (act == AP_DISCONNECT_RESET) {
              repeaterEvictClientNat(&nat, sta->mac);
              apResetSta(&ap, sta);
            }
          }
          continue;
        }
        size_t probe = apProbeReply(&ap.ap, NULL, frame, rx.length - 4, txBuffer);
        if (probe) { result = transmitFrame(usb, 0x09, txBuffer, probe); continue; }
        struct ieee802_11_elems elems;
        int req = apManagementRequest(&ap.ap, frame, rx.length - 4, &elems);
        if (req == 1) {
          if (apOpenAuthBlocked(apFindSta(&ap, frame + 10))) continue;
          struct ApSta *sta = apAllocSta(&ap, frame + 10, rxTime);
          if (!sta) {
            size_t rej = apManagementReply(txBuffer, &ap.ap, frame + 10, false, 17, 0);
            if (rej) result = transmitFrame(usb, 0x09, txBuffer, rej);
            continue;
          }
          if (sta->sm) {
            repeaterEvictClientNat(&nat, sta->mac);
            wpa_auth_sta_deinit(sta->sm); sta->sm = NULL;
            sta->authorized = false; sta->pairwise = 0; sta->announced = false;
            sta->pmfActive = false; sta->mgmtTxPn = 0; sta->mgmtRxPn = 0;
          }
          sta->authenticated = true; sta->authAt = rxTime; sta->lastRxMs = rxTime;
          size_t len = apManagementReply(txBuffer, &ap.ap, sta->mac, false, 0, 0);
          if (len) result = transmitFrame(usb, 0x09, txBuffer, len);
        } else if (req == 2 || req == 3) {
          struct ApSta *sta = apFindSta(&ap, frame + 10);
          uint16_t status = (!sta || !sta->authenticated) ? 12 : 0;
          if (!status) {
            const uint8_t *rsn = elems.rsn_ie ? elems.rsn_ie - 2 : NULL;
            size_t rsnLen = elems.rsn_ie ? elems.rsn_ie_len + 2 : 0;
            const uint8_t *rsnxe = elems.rsnxe ? elems.rsnxe - 2 : NULL;
            size_t rsnxeLen = elems.rsnxe ? elems.rsnxe_len + 2 : 0;
            if (associateApSta(&ap, sta->mac, rsn, rsnLen, rsnxe, rsnxeLen, &elems, &sta)) status = 40;
            else repeaterInitStaLease(sta, (unsigned)(sta->aid - 1u));
          }
          size_t rep = apManagementReply(txBuffer, &ap.ap, frame + 10, true, status, status ? 0 : sta->aid);
          if (rep && req == 3) txBuffer[40] = 0x30;
          if (rep) result = transmitFrame(usb, 0x09, txBuffer, rep);
          if (!result && !status) { usleep(5000); result = flushAllApEapol(usb, &ap, txBuffer); }
        } else {
          int accepted = receiveApEapol(&ap, frame, rx.length);
          if (accepted > 0) result = flushAllApEapol(usb, &ap, txBuffer);
          if (accepted) continue;
          struct ApSta *srcSta = NULL; bool eapolHandled = false;
          size_t size = apDecryptStaEx(&ap, frame, rx.length, false, plain, &srcSta, &eapolHandled);
          if (eapolHandled) { result = flushAllApEapol(usb, &ap, txBuffer); continue; }
          if (!size || !srcSta) continue;
          srcSta->lastRxMs = rxTime;
          const uint8_t *dstMac = frame + 16;
          struct ApSta *dstSta = !is_multicast_ether_addr(dstMac) ? apFindSta(&ap, dstMac) : NULL;
          if (dstSta && dstSta != srcSta && repeaterStaCanForward(&ap, dstSta)) {
            result = apTransmitData(usb, &ap, srcSta->mac, dstSta->mac, plain, size, txBuffer);
            continue;
          }
          if (is_multicast_ether_addr(dstMac) && authCount > 1)
            result = apTransmitData(usb, &ap, srcSta->mac, dstMac, plain, size, txBuffer);
          if (result) break;
          if (!repeaterCfg.wds && memcmp(dstMac, apMac, 6) && !is_broadcast_ether_addr(dstMac)) continue;
          if (repeaterCfg.wds) {
            bool isEapol = size >= 8 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8);
            if (w.state == WPA_COMPLETED && !isEapol && size <= sizeof(pkt) &&
                memcmp(dstMac, apMac, 6)) {
              size_t wn = wdsCcmpEncrypt(&w, upAp.bssid, dstMac, srcSta->mac, plain, size,
                                         upAp.qosEnabled ? 0 : -1, txBuffer);
              if (wn) result = transmitFrame(usb, 0x08, txBuffer, wn);
              forced_memzero(txBuffer, sizeof(txBuffer));
            }
            continue;
          }
          uint8_t dstOut[6];
          uint32_t dnsIp = staReady ? staLease.lease.dns : 0;
          size_t resp = repeaterDhcpReply(&ap, srcSta, &srcSta->lease, dnsIp, plain, size, replyData, dstOut, rxTime);
          if (resp) {
            result = apTransmitData(usb, &ap, apMac, dstOut, replyData, resp, txBuffer);
            if (!result) (void)apDhcpSent(&srcSta->lease, monotonicMs());
            continue;
          }
          if (apLeaseTick(&srcSta->lease, rxTime) != 1) continue;
          resp = repeaterProxyArpReply(apMac, srcSta->mac, srcSta->lease.config.address, plain, size, replyData);
          if (resp) {
            result = apTransmitData(usb, &ap, apMac, srcSta->mac, replyData, resp, txBuffer);
            continue;
          }
          resp = apLocalReplySta(&ap, srcSta, REPEATER_AP_GW, srcSta->lease.config.address, plain, size, replyData);
          if (resp) {
            result = apTransmitData(usb, &ap, apMac, srcSta->mac, replyData, resp, txBuffer);
            continue;
          }
          if (staReady && size <= sizeof(pkt)) {
            memcpy(pkt, plain, size);
            if (repeaterNatOutbound(&nat, staLease.lease.address, srcSta->mac,
                                    srcSta->lease.config.address, pkt, size, rxTime)) {
              result = sendProtected(usb, &w, upGw.mac, pkt, size);
            }
          }
        }
      }
    }
  }
  result = afterCancellation(result, interrupted);
done:
  result = afterCleanup(result, rxStop());
  result = afterCleanup(result, beaconStop(usb));
  {
    struct RepeaterRegOp tdOps[6];
    result = afterCleanup(result, repeaterApplyRegOps(usb, tdOps, repeaterBuildDualPortTeardownOps(tdOps)));
  }
  stopApSession(&ap);
  stopWpa(&w);
  eloop_destroy();
  forced_memzero(&nat, sizeof(nat));
  forced_memzero(txBuffer, sizeof(txBuffer));
  forced_memzero(plain, sizeof(plain));
  forced_memzero(replyData, sizeof(replyData));
  forced_memzero(pkt, sizeof(pkt));
  return result;
}

#endif // T2U_REPEATER_RADIO && !T2U_REPEATER_RADIO_H
