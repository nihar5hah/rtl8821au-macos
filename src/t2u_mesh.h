#if !defined(T2U_MESH_RADIO) && !defined(T2U_MESH_CORE_H)
#define T2U_MESH_CORE_H

// IEEE 802.11s Mesh Networking (open peering, HWMP, 4-address Mesh Data) for RTL8811AU.
// Regulatory invariant: Mesh TX is strictly restricted to non-DFS apChannel() channels.

#define MESH_MAX_PEERS 16u
#define MESH_MAX_PATHS 32u
#define MESH_DEDUP_SIZE 64u
#define MESH_DEFAULT_TTL 31u
#define MESH_PEER_TIMEOUT_MS 30000u
#define MESH_HOLDING_MS 2000u
#define MESH_PATH_LIFETIME_MS 30000u
#define MESH_PREQ_LIFETIME_TU 5000u
#define MESH_DEFAULT_LINK_METRIC 100u
#define MESH_MAX_PENDING_TX 8u
#define MESH_PENDING_TIMEOUT_MS 5000u
#define MESH_PREQ_RATE_LIMIT_MS 1000u

#define MESH_EID_CONFIG 113u
#define MESH_EID_ID 114u
#define MESH_EID_PEER_MGMT 117u
#define MESH_EID_PREQ 130u
#define MESH_EID_PREP 131u
#define MESH_EID_PERR 132u

#define MESH_CAT_HWMP 13u
#define MESH_ACTION_HWMP 1u

#define MESH_CAT_SELF_PROTECTED 15u
#define MESH_ACTION_MPM_OPEN 1u
#define MESH_ACTION_MPM_CONFIRM 2u
#define MESH_ACTION_MPM_CLOSE 3u

#define MESH_REASON_CANCELLED 52u
#define MESH_REASON_MAX_PEERS 53u
#define MESH_REASON_CONFIG_POLICY 54u
#define MESH_REASON_CLOSE_RCVD 55u
#define MESH_REASON_TIMEOUT 57u
#define MESH_REASON_NO_ROUTE 59u
#define MESH_REASON_DEST_UNREACH 60u

#define MESH_PREQ_FLAG_BCAST 0x02u
#define MESH_PREQ_FLAG_AE 0x40u
#define MESH_PREP_FLAG_AE 0x40u
#define MESH_PERR_FLAG_AE 0x40u
#define MESH_TARGET_FLAG_TO 0x01u

#define MESH_MAX_PREQ_TARGETS 4u
#define MESH_MAX_PERR_DESTS 8u

static struct {
  bool active;
  unsigned seconds;
  uint32_t ip; // Host byte order; 0 derives 192.168.80.x from ownMac.
} meshCfg;

enum MeshPeerState {
  MESH_PEER_IDLE = 0,
  MESH_PEER_OPN_SNT,
  MESH_PEER_OPN_RCVD,
  MESH_PEER_CNF_RCVD,
  MESH_PEER_ESTAB,
  MESH_PEER_HOLDING
};

struct MeshConfigIe {
  uint8_t pathProto;      // 1 = HWMP
  uint8_t pathMetric;     // 1 = Airtime
  uint8_t congestionMode; // 0 = None
  uint8_t syncMethod;     // 1 = Neighbor Offset
  uint8_t authProto;      // 0 = None (open peering)
  uint8_t formationInfo;  // bits 1..6 = peering count
  uint8_t capability;     // bit 0 = accepting peerings, bit 3 = forwarding
};

struct MeshBeaconInfo {
  bool hasMeshId;
  uint8_t meshId[32];
  size_t meshIdLen;
  bool hasConfig;
  struct MeshConfigIe config;
  unsigned channel;
};

struct MeshPeer {
  bool inUse;
  uint8_t mac[6];
  enum MeshPeerState state;
  uint16_t localLinkId;
  uint16_t peerLinkId;
  uint16_t aid;
  uint16_t reason;
  uint64_t lastSeenMs;
  uint64_t stateChangeMs;
  uint32_t linkMetric;
};

struct MeshPath {
  bool inUse;
  uint8_t dst[6];
  uint8_t nextHop[6];
  uint32_t metric;
  uint32_t hwmpSeq;
  uint64_t expiryMs;
};

struct MeshDedupEntry {
  bool valid;
  uint8_t sa[6];
  uint32_t seq;
};

struct MeshMpmFrame {
  uint8_t action; // 1=Open, 2=Confirm, 3=Close
  uint8_t src[6];
  uint8_t dst[6];
  uint16_t capability;
  uint16_t aid;
  bool hasMeshId;
  uint8_t meshId[32];
  size_t meshIdLen;
  bool hasConfig;
  struct MeshConfigIe config;
  bool hasMpm;
  uint16_t mpmProto;
  uint16_t localLinkId;
  uint16_t peerLinkId;
  uint16_t reason;
};

struct MeshPreqTarget {
  uint8_t flags;
  uint8_t addr[6];
  uint32_t hwmpSeq;
};

struct MeshPreq {
  uint8_t flags;
  uint8_t hopCount;
  uint8_t ttl;
  uint32_t preqId;
  uint8_t origAddr[6];
  uint32_t origHwmpSeq;
  bool hasOrigExt;
  uint8_t origExtAddr[6];
  uint32_t lifetime;
  uint32_t metric;
  uint8_t targetCount;
  struct MeshPreqTarget targets[MESH_MAX_PREQ_TARGETS];
};

struct MeshPrep {
  uint8_t flags;
  uint8_t hopCount;
  uint8_t ttl;
  uint8_t targetAddr[6];
  uint32_t targetHwmpSeq;
  bool hasTargetExt;
  uint8_t targetExtAddr[6];
  uint32_t lifetime;
  uint32_t metric;
  uint8_t origAddr[6];
  uint32_t origHwmpSeq;
};

struct MeshPerrDest {
  uint8_t flags;
  uint8_t addr[6];
  uint32_t hwmpSeq;
  bool hasExt;
  uint8_t extAddr[6];
  uint16_t reason;
};

struct MeshPerr {
  uint8_t ttl;
  uint8_t numDests;
  struct MeshPerrDest dests[MESH_MAX_PERR_DESTS];
};

struct MeshDataHdr {
  uint8_t ra[6];
  uint8_t ta[6];
  uint8_t da[6];
  uint8_t sa[6];
  uint16_t seqCtrl;
  uint16_t qosCtrl;
  uint8_t meshFlags;
  uint8_t ttl;
  uint32_t meshSeq;
  uint8_t aeMode;
  uint8_t a5[6];
  uint8_t a6[6];
  const uint8_t *payload;
  size_t payloadLen;
};

enum MeshDataAction {
  MESH_DATA_DROP = 0,
  MESH_DATA_LOCAL,
  MESH_DATA_RELAY,
  MESH_DATA_LOCAL_AND_RELAY
};

struct MeshPendingTx {
  bool inUse;
  uint8_t dst[6];
  uint8_t sa[6];
  uint8_t ttl;
  uint32_t meshSeq;
  uint64_t queuedAtMs;
  size_t payloadLen;
  uint8_t payload[1600];
};

struct MeshPreqRate {
  bool inUse;
  uint8_t dst[6];
  uint64_t lastSentMs;
};

enum MeshSendResult {
  MESH_SEND_FAIL = 0,
  MESH_SEND_DATA = 1,
  MESH_SEND_PREQ = 2,
  MESH_SEND_QUEUED = 3
};

struct MeshNode {
  uint8_t ownMac[6];
  uint8_t meshId[32];
  size_t meshIdLen;
  unsigned channel;
  uint32_t localIp;
  uint16_t nextLinkId;
  uint32_t hwmpSeq;
  uint32_t preqId;
  uint32_t meshDataSeq;
  uint16_t frameSeq;
  struct MeshPeer peers[MESH_MAX_PEERS];
  struct MeshPath paths[MESH_MAX_PATHS];
  struct MeshDedupEntry dedup[MESH_DEDUP_SIZE];
  unsigned dedupPos;
  struct MeshPendingTx pending[MESH_MAX_PENDING_TX];
  struct MeshPreqRate preqRate[MESH_MAX_PENDING_TX];
  bool emitJson;
};

static const char *meshPeerStateName(enum MeshPeerState s) {
  switch (s) {
  case MESH_PEER_IDLE: return "IDLE";
  case MESH_PEER_OPN_SNT: return "OPN_SNT";
  case MESH_PEER_OPN_RCVD: return "OPN_RCVD";
  case MESH_PEER_CNF_RCVD: return "CNF_RCVD";
  case MESH_PEER_ESTAB: return "ESTAB";
  case MESH_PEER_HOLDING: return "HOLDING";
  }
  return "UNKNOWN";
}

static bool meshSeqNewer(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static bool meshSeqNewerOrEq(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

static uint32_t meshSatAdd(uint32_t a, uint32_t b) {
  return b > 0x7fffffffu || a > 0x7fffffffu - b ? 0x7fffffffu : a + b;
}

static uint32_t meshDefaultIp(const uint8_t ownMac[6]) {
  uint8_t host = ownMac[5];
  if (host == 0 || host == 255) host = 1;
  return (192u << 24) | (168u << 16) | (80u << 8) | host;
}

// IEEE 802.11s airtime link metric in units of 0.01 TU (10.24 us).
static uint32_t meshAirtimeMetric(unsigned rateHalfMbps, unsigned lossPct) {
  if (!rateHalfMbps) rateHalfMbps = 12u; // Default 6 Mbps OFDM.
  if (lossPct > 95u) lossPct = 95u;
  uint64_t overheadUs = 100u;
  uint64_t txUs = (8192u * 2u) / rateHalfMbps;
  uint64_t cost = ((overheadUs + txUs) * 100u) / 1024u;
  cost = (cost * 100u) / (100u - lossPct);
  if (cost < 1u) return 1u;
  if (cost > 0x7fffffffu) return 0x7fffffffu;
  return (uint32_t)cost;
}

static void meshEmitPeerJson(const struct MeshNode *n, const struct MeshPeer *p) {
  if (!n->emitJson) return;
  printf("{\"type\":\"mesh_peer\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
         "\"state\":\"%s\",\"link_id\":%u,\"peer_link_id\":%u,\"reason\":%u}\n",
         p->mac[0], p->mac[1], p->mac[2], p->mac[3], p->mac[4], p->mac[5],
         meshPeerStateName(p->state), p->localLinkId, p->peerLinkId, p->reason);
}

static void meshEmitPathJson(const struct MeshNode *n, const uint8_t dst[6],
                             const uint8_t nextHop[6], uint32_t metric,
                             uint32_t seq, const char *action) {
  if (!n->emitJson) return;
  printf("{\"type\":\"mesh_path\",\"dst\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
         "\"next_hop\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
         "\"metric\":%u,\"seq\":%u,\"action\":\"%s\"}\n",
         dst[0], dst[1], dst[2], dst[3], dst[4], dst[5],
         nextHop[0], nextHop[1], nextHop[2], nextHop[3], nextHop[4], nextHop[5],
         metric, seq, action);
}

static bool meshNodeInit(struct MeshNode *n, const uint8_t ownMac[6],
                         const char *meshId, unsigned channel,
                         uint32_t localIp, bool emitJson) {
  if (!n || !ownMac || !unicastMac(ownMac) || !meshId || !*meshId || !apChannel(channel))
    return false;
  size_t idLen = strlen(meshId);
  if (idLen > 32) return false;
  memset(n, 0, sizeof(*n));
  memcpy(n->ownMac, ownMac, 6);
  memcpy(n->meshId, meshId, idLen);
  n->meshIdLen = idLen;
  n->channel = channel;
  n->localIp = localIp && unicastIp(localIp) ? localIp : meshDefaultIp(ownMac);
  n->nextLinkId = 1;
  n->hwmpSeq = 1;
  n->preqId = 1;
  n->meshDataSeq = 1;
  n->emitJson = emitJson;
  return true;
}

static unsigned meshActivePeerCount(const struct MeshNode *n) {
  unsigned count = 0;
  for (unsigned i = 0; i < MESH_MAX_PEERS; i++)
    if (n->peers[i].inUse && n->peers[i].state == MESH_PEER_ESTAB) count++;
  return count > 63u ? 63u : count;
}

static struct MeshConfigIe meshDefaultConfig(const struct MeshNode *n) {
  unsigned count = meshActivePeerCount(n);
  return (struct MeshConfigIe){
    .pathProto = 1,
    .pathMetric = 1,
    .congestionMode = 0,
    .syncMethod = 1,
    .authProto = 0,
    .formationInfo = (uint8_t)(count << 1),
    .capability = 0x09, // Accepting Additional Peerings (bit 0) + Forwarding (bit 3).
  };
}

static bool meshConfigCompatible(const struct MeshConfigIe *c) {
  return c && c->pathProto == 1 && c->pathMetric == 1 &&
         c->congestionMode == 0 && c->syncMethod == 1 && c->authProto == 0;
}

static size_t meshAppendRates(uint8_t *out, size_t pos, size_t cap, unsigned channel) {
  if (band24(channel)) {
    static const uint8_t rates2g[8] = {0x82,0x84,0x8b,0x96,0x0c,0x12,0x18,0x24};
    if (pos + 10 > cap) return 0;
    out[pos++] = 1; out[pos++] = 8; memcpy(out + pos, rates2g, 8); pos += 8;
  } else {
    static const uint8_t rates5g[8] = {0x8c,0x12,0x98,0x24,0xb0,0x48,0x60,0x6c};
    if (pos + 10 > cap) return 0;
    out[pos++] = 1; out[pos++] = 8; memcpy(out + pos, rates5g, 8); pos += 8;
  }
  return pos;
}

static size_t meshAppendConfigIe(uint8_t *out, size_t pos, size_t cap,
                                 const struct MeshConfigIe *cfg) {
  if (pos + 9 > cap) return 0;
  out[pos++] = MESH_EID_CONFIG;
  out[pos++] = 7;
  out[pos++] = cfg->pathProto;
  out[pos++] = cfg->pathMetric;
  out[pos++] = cfg->congestionMode;
  out[pos++] = cfg->syncMethod;
  out[pos++] = cfg->authProto;
  out[pos++] = cfg->formationInfo;
  out[pos++] = cfg->capability;
  return pos;
}

static uint16_t meshNextSeqCtrl(struct MeshNode *n) {
  uint16_t seq = (uint16_t)((n->frameSeq++ & 0x0fffu) << 4);
  return seq;
}

// Build an IEEE 802.11s Mesh Beacon or Probe Response (MPDU without FCS).
static size_t meshBuildBeacon(uint8_t out[512], const struct MeshNode *n,
                              bool isProbeResp, const uint8_t da[6]) {
  if (!out || !n || !n->meshIdLen || n->meshIdLen > 32 || !apChannel(n->channel)) return 0;
  memset(out, 0, 512);
  out[0] = isProbeResp ? 0x50 : 0x80;
  if (isProbeResp && da) memcpy(out + 4, da, 6);
  else memset(out + 4, 0xff, 6);
  memcpy(out + 10, n->ownMac, 6);
  memcpy(out + 16, n->ownMac, 6); // MBSS BSSID = transmitter MAC.
  WPA_PUT_LE16(out + 32, 100);    // Beacon interval = 100 TU.
  WPA_PUT_LE16(out + 34, 0x0000); // MBSS: ESS=0, IBSS=0, Privacy=0.
  size_t pos = 36;
  out[pos++] = 0; out[pos++] = 0; // Empty SSID IE required by 802.11s §14.10.2.
  pos = meshAppendRates(out, pos, 460, n->channel);
  if (!pos) return 0;
  if (band24(n->channel)) {
    static const uint8_t ext2g[4] = {0x30,0x48,0x60,0x6c};
    out[pos++] = 3; out[pos++] = 1; out[pos++] = (uint8_t)n->channel;
    out[pos++] = 50; out[pos++] = 4; memcpy(out + pos, ext2g, 4); pos += 4;
  }
  out[pos++] = MESH_EID_ID;
  out[pos++] = (uint8_t)n->meshIdLen;
  memcpy(out + pos, n->meshId, n->meshIdLen);
  pos += n->meshIdLen;
  struct MeshConfigIe cfg = meshDefaultConfig(n);
  pos = meshAppendConfigIe(out, pos, 460, &cfg);
  return pos;
}

static bool meshParseConfigIe(const uint8_t *val, size_t len, struct MeshConfigIe *out) {
  if (!val || len != 7 || !out) return false;
  out->pathProto = val[0];
  out->pathMetric = val[1];
  out->congestionMode = val[2];
  out->syncMethod = val[3];
  out->authProto = val[4];
  out->formationInfo = val[5];
  out->capability = val[6];
  return true;
}

// Parse an IEEE 802.11s Mesh Beacon or Probe Response (MPDU without FCS).
static bool meshParseBeacon(const uint8_t *frame, size_t len, struct MeshBeaconInfo *out) {
  if (!frame || !out || len < 36 || (frame[0] != 0x80 && frame[0] != 0x50)) return false;
  memset(out, 0, sizeof(*out));
  for (size_t off = 36; off + 2 <= len; ) {
    uint8_t eid = frame[off], elen = frame[off + 1];
    if (off + 2 + elen > len) return false;
    const uint8_t *val = frame + off + 2;
    if (eid == MESH_EID_ID) {
      if (elen > 32) return false;
      out->hasMeshId = true;
      out->meshIdLen = elen;
      if (elen) memcpy(out->meshId, val, elen);
    } else if (eid == MESH_EID_CONFIG) {
      if (!meshParseConfigIe(val, elen, &out->config)) return false;
      out->hasConfig = true;
    } else if (eid == 3 && elen == 1) {
      out->channel = val[0];
    }
    off += 2 + elen;
  }
  return out->hasMeshId && out->hasConfig;
}

static bool meshIdMatches(const struct MeshNode *n, const uint8_t *id, size_t idLen) {
  return idLen == n->meshIdLen && (idLen == 0 || !memcmp(id, n->meshId, idLen));
}

// Return true if a Probe Request (MPDU without FCS) carries a wildcard or matching Mesh ID IE.
static bool meshProbeReqMatches(const uint8_t *frame, size_t len, const struct MeshNode *n) {
  if (!frame || !n || len < 24 || frame[0] != 0x40) return false;
  for (size_t off = 24; off + 2 <= len; ) {
    uint8_t eid = frame[off], elen = frame[off + 1];
    if (off + 2 + elen > len) return false;
    if (eid == MESH_EID_ID) {
      if (elen == 0) return true; // Wildcard Mesh ID.
      return elen <= 32 && meshIdMatches(n, frame + off + 2, elen);
    }
    off += 2 + elen;
  }
  return false;
}

// --- Mesh Path Table & HWMP (Cat 13 Action 1) ---

static void meshPathExpire(struct MeshNode *n, uint64_t nowMs) {
  if (!n || nowMs == UINT64_MAX) return;
  for (unsigned i = 0; i < MESH_MAX_PATHS; i++) {
    struct MeshPath *p = &n->paths[i];
    if (p->inUse && p->expiryMs && nowMs >= p->expiryMs) {
      meshEmitPathJson(n, p->dst, p->nextHop, p->metric, p->hwmpSeq, "expire");
      p->inUse = false;
    }
  }
}

static struct MeshPath *meshPathFind(struct MeshNode *n, const uint8_t dst[6], uint64_t nowMs) {
  if (!n || !dst) return NULL;
  for (unsigned i = 0; i < MESH_MAX_PATHS; i++) {
    struct MeshPath *p = &n->paths[i];
    if (!p->inUse) continue;
    if (p->expiryMs && nowMs >= p->expiryMs) {
      meshEmitPathJson(n, p->dst, p->nextHop, p->metric, p->hwmpSeq, "expire");
      p->inUse = false;
      continue;
    }
    if (!memcmp(p->dst, dst, 6)) return p;
  }
  return NULL;
}

// Returns true iff path was inserted or updated (fresher seqno or better metric at equal seqno).
static bool meshPathUpdate(struct MeshNode *n, const uint8_t dst[6], const uint8_t nextHop[6],
                           uint32_t metric, uint32_t hwmpSeq, uint64_t lifetimeMs,
                           uint64_t nowMs) {
  if (!n || !dst || !nextHop || !unicastMac(dst) || !unicastMac(nextHop)) return false;
  if (!memcmp(dst, n->ownMac, 6)) return false;
  if (!lifetimeMs) lifetimeMs = MESH_PATH_LIFETIME_MS;
  struct MeshPath *slot = meshPathFind(n, dst, nowMs);
  if (slot) {
    if (!meshSeqNewer(hwmpSeq, slot->hwmpSeq)) {
      if (hwmpSeq != slot->hwmpSeq || metric >= slot->metric) return false;
    }
  } else {
    struct MeshPath *evict = &n->paths[0];
    for (unsigned i = 0; i < MESH_MAX_PATHS; i++) {
      if (!n->paths[i].inUse) { slot = &n->paths[i]; break; }
      if (n->paths[i].expiryMs < evict->expiryMs) evict = &n->paths[i];
    }
    if (!slot) slot = evict;
  }
  slot->inUse = true;
  memcpy(slot->dst, dst, 6);
  memcpy(slot->nextHop, nextHop, 6);
  slot->metric = metric;
  slot->hwmpSeq = hwmpSeq;
  slot->expiryMs = nowMs > UINT64_MAX - lifetimeMs ? UINT64_MAX : nowMs + lifetimeMs;
  meshEmitPathJson(n, dst, nextHop, metric, hwmpSeq, "update");
  return true;
}

static unsigned meshPathPurgeNextHop(struct MeshNode *n, const uint8_t nextHop[6],
                                     uint64_t nowMs, struct MeshPerr *perrOut) {
  unsigned count = 0;
  if (perrOut) memset(perrOut, 0, sizeof(*perrOut));
  for (unsigned i = 0; i < MESH_MAX_PATHS; i++) {
    struct MeshPath *p = &n->paths[i];
    if (!p->inUse || memcmp(p->nextHop, nextHop, 6)) continue;
    if (perrOut && perrOut->numDests < MESH_MAX_PERR_DESTS) {
      struct MeshPerrDest *d = &perrOut->dests[perrOut->numDests++];
      d->flags = 0;
      memcpy(d->addr, p->dst, 6);
      d->hwmpSeq = p->hwmpSeq + 1u;
      d->reason = MESH_REASON_NO_ROUTE;
    }
    meshEmitPathJson(n, p->dst, p->nextHop, p->metric, p->hwmpSeq, "perr");
    p->inUse = false;
    count++;
    (void)nowMs;
  }
  if (perrOut && count) perrOut->ttl = MESH_DEFAULT_TTL;
  return count;
}

// --- Mesh Peering Management (MPM — Self-Protected Action Cat 15) ---

static struct MeshPeer *meshPeerFind(struct MeshNode *n, const uint8_t mac[6]) {
  for (unsigned i = 0; i < MESH_MAX_PEERS; i++)
    if (n->peers[i].inUse && !memcmp(n->peers[i].mac, mac, 6)) return &n->peers[i];
  return NULL;
}

static struct MeshPeer *meshPeerAlloc(struct MeshNode *n, const uint8_t mac[6], uint64_t nowMs) {
  struct MeshPeer *p = meshPeerFind(n, mac);
  if (p) return p;
  for (unsigned i = 0; i < MESH_MAX_PEERS; i++) {
    if (!n->peers[i].inUse) {
      p = &n->peers[i];
      memset(p, 0, sizeof(*p));
      p->inUse = true;
      memcpy(p->mac, mac, 6);
      p->state = MESH_PEER_IDLE;
      p->aid = (uint16_t)(i + 1u);
      p->localLinkId = n->nextLinkId++;
      if (!p->localLinkId) p->localLinkId = n->nextLinkId++;
      p->lastSeenMs = nowMs;
      p->stateChangeMs = nowMs;
      p->linkMetric = MESH_DEFAULT_LINK_METRIC;
      return p;
    }
  }
  return NULL;
}

static void meshPeerSetState(struct MeshNode *n, struct MeshPeer *p,
                             enum MeshPeerState st, uint64_t nowMs, uint16_t reason) {
  p->state = st;
  p->reason = reason;
  p->stateChangeMs = nowMs;
  p->lastSeenMs = nowMs;
  meshEmitPeerJson(n, p);
}

static size_t meshBuildMpm(uint8_t out[512], const struct MeshNode *n,
                           const uint8_t peerMac[6], uint8_t action,
                           uint16_t localLinkId, uint16_t peerLinkId,
                           uint16_t aid, uint16_t reason) {
  if (!out || !n || !peerMac || !unicastMac(peerMac)) return 0;
  if (action != MESH_ACTION_MPM_OPEN && action != MESH_ACTION_MPM_CONFIRM &&
      action != MESH_ACTION_MPM_CLOSE) return 0;
  memset(out, 0, 512);
  out[0] = 0xd0; // Action
  memcpy(out + 4, peerMac, 6);
  memcpy(out + 10, n->ownMac, 6);
  memcpy(out + 16, n->ownMac, 6);
  out[24] = MESH_CAT_SELF_PROTECTED;
  out[25] = action;
  size_t pos = 26;
  if (action == MESH_ACTION_MPM_OPEN) {
    WPA_PUT_LE16(out + pos, 0x0000); pos += 2; // Capability
  } else if (action == MESH_ACTION_MPM_CONFIRM) {
    WPA_PUT_LE16(out + pos, 0x0000); pos += 2; // Capability
    WPA_PUT_LE16(out + pos, aid); pos += 2;    // AID (no Status Code in 802.11s Confirm).
  }
  pos = meshAppendRates(out, pos, 460, n->channel);
  if (!pos) return 0;
  if (pos + 2 + n->meshIdLen > 460) return 0;
  out[pos++] = MESH_EID_ID;
  out[pos++] = (uint8_t)n->meshIdLen;
  memcpy(out + pos, n->meshId, n->meshIdLen);
  pos += n->meshIdLen;
  struct MeshConfigIe cfg = meshDefaultConfig(n);
  pos = meshAppendConfigIe(out, pos, 460, &cfg);
  if (!pos) return 0;
  uint8_t mpmLen = action == MESH_ACTION_MPM_OPEN ? 4u :
                   action == MESH_ACTION_MPM_CONFIRM ? 6u : (peerLinkId ? 8u : 6u);
  if (pos + 2 + mpmLen > 460) return 0;
  out[pos++] = MESH_EID_PEER_MGMT;
  out[pos++] = mpmLen;
  WPA_PUT_LE16(out + pos, 0); pos += 2; // Protocol = 0 (MPM)
  WPA_PUT_LE16(out + pos, localLinkId); pos += 2;
  if (action == MESH_ACTION_MPM_CONFIRM) {
    WPA_PUT_LE16(out + pos, peerLinkId); pos += 2;
  } else if (action == MESH_ACTION_MPM_CLOSE) {
    if (peerLinkId) { WPA_PUT_LE16(out + pos, peerLinkId); pos += 2; }
    WPA_PUT_LE16(out + pos, reason); pos += 2;
  }
  return pos;
}

static bool meshParseMpm(const uint8_t *frame, size_t len, struct MeshMpmFrame *out) {
  if (!frame || !out || len < 26 || frame[0] != 0xd0) return false;
  if ((frame[1] & 0x44) || (WPA_GET_LE16(frame + 22) & 0x0f)) return false;
  if (frame[24] != MESH_CAT_SELF_PROTECTED) return false;
  uint8_t action = frame[25];
  if (action != MESH_ACTION_MPM_OPEN && action != MESH_ACTION_MPM_CONFIRM &&
      action != MESH_ACTION_MPM_CLOSE) return false;
  memset(out, 0, sizeof(*out));
  out->action = action;
  memcpy(out->dst, frame + 4, 6);
  memcpy(out->src, frame + 10, 6);
  size_t off = 26;
  if (action == MESH_ACTION_MPM_OPEN) {
    if (off + 2 > len) return false;
    out->capability = WPA_GET_LE16(frame + off);
    off += 2;
  } else if (action == MESH_ACTION_MPM_CONFIRM) {
    if (off + 4 > len) return false;
    out->capability = WPA_GET_LE16(frame + off);
    out->aid = WPA_GET_LE16(frame + off + 2);
    off += 4;
  }
  while (off + 2 <= len) {
    uint8_t eid = frame[off], elen = frame[off + 1];
    if (off + 2 + elen > len) return false;
    const uint8_t *val = frame + off + 2;
    if (eid == MESH_EID_ID) {
      if (elen > 32) return false;
      out->hasMeshId = true;
      out->meshIdLen = elen;
      if (elen) memcpy(out->meshId, val, elen);
    } else if (eid == MESH_EID_CONFIG) {
      if (!meshParseConfigIe(val, elen, &out->config)) return false;
      out->hasConfig = true;
    } else if (eid == MESH_EID_PEER_MGMT) {
      if (action == MESH_ACTION_MPM_OPEN && elen == 4) {
        out->mpmProto = WPA_GET_LE16(val);
        out->localLinkId = WPA_GET_LE16(val + 2);
        out->hasMpm = true;
      } else if (action == MESH_ACTION_MPM_CONFIRM && elen == 6) {
        out->mpmProto = WPA_GET_LE16(val);
        out->localLinkId = WPA_GET_LE16(val + 2);
        out->peerLinkId = WPA_GET_LE16(val + 4);
        out->hasMpm = true;
      } else if (action == MESH_ACTION_MPM_CLOSE && (elen == 6 || elen == 8)) {
        out->mpmProto = WPA_GET_LE16(val);
        out->localLinkId = WPA_GET_LE16(val + 2);
        if (elen == 6) {
          out->peerLinkId = 0;
          out->reason = WPA_GET_LE16(val + 4);
        } else {
          out->peerLinkId = WPA_GET_LE16(val + 4);
          out->reason = WPA_GET_LE16(val + 6);
        }
        out->hasMpm = true;
      } else {
        return false;
      }
    }
    off += 2 + elen;
  }
  return out->hasMpm;
}

static bool meshPeerOpen(struct MeshNode *n, const uint8_t peerMac[6], uint64_t nowMs,
                         uint8_t txOut[512], size_t *txLenOut) {
  if (!n || !peerMac || !unicastMac(peerMac) || !memcmp(peerMac, n->ownMac, 6) ||
      !txOut || !txLenOut) return false;
  *txLenOut = 0;
  struct MeshPeer *p = meshPeerAlloc(n, peerMac, nowMs);
  if (!p) return false;
  if (p->state != MESH_PEER_IDLE) return false;
  meshPeerSetState(n, p, MESH_PEER_OPN_SNT, nowMs, 0);
  *txLenOut = meshBuildMpm(txOut, n, peerMac, MESH_ACTION_MPM_OPEN,
                           p->localLinkId, 0, p->aid, 0);
  return *txLenOut != 0;
}

static bool meshPeerClose(struct MeshNode *n, const uint8_t peerMac[6], uint16_t reason,
                          uint64_t nowMs, uint8_t txOut[512], size_t *txLenOut,
                          struct MeshPerr *perrOut) {
  if (!n || !peerMac || !txOut || !txLenOut) return false;
  *txLenOut = 0;
  struct MeshPeer *p = meshPeerFind(n, peerMac);
  if (!p || p->state == MESH_PEER_IDLE || p->state == MESH_PEER_HOLDING) return false;
  *txLenOut = meshBuildMpm(txOut, n, peerMac, MESH_ACTION_MPM_CLOSE,
                           p->localLinkId, p->peerLinkId, p->aid, reason);
  meshPeerSetState(n, p, MESH_PEER_HOLDING, nowMs, reason);
  meshPathPurgeNextHop(n, peerMac, nowMs, perrOut);
  return *txLenOut != 0;
}

static unsigned meshPeerHandleMpm(struct MeshNode *n, const struct MeshMpmFrame *mpm,
                                  uint64_t nowMs, uint8_t replyOut[512], size_t *replyLenOut,
                                  uint8_t reply2Out[512], size_t *reply2LenOut,
                                  struct MeshPerr *perrOut) {
  if (!n || !mpm || !replyOut || !replyLenOut || !reply2Out || !reply2LenOut) return 0;
  *replyLenOut = 0;
  *reply2LenOut = 0;
  if (perrOut) memset(perrOut, 0, sizeof(*perrOut));
  if (!unicastMac(mpm->src) || !memcmp(mpm->src, n->ownMac, 6)) return 0;
  if (mpm->mpmProto != 0 || (mpm->action != MESH_ACTION_MPM_CLOSE && !mpm->localLinkId)) return 0;
  if (memcmp(mpm->dst, n->ownMac, 6)) return 0;

  if (mpm->action == MESH_ACTION_MPM_OPEN || mpm->action == MESH_ACTION_MPM_CONFIRM) {
    if (!mpm->hasMeshId || !meshIdMatches(n, mpm->meshId, mpm->meshIdLen) ||
        !mpm->hasConfig || !meshConfigCompatible(&mpm->config)) {
      *replyLenOut = meshBuildMpm(replyOut, n, mpm->src, MESH_ACTION_MPM_CLOSE,
                                  0, mpm->localLinkId, 0, MESH_REASON_CONFIG_POLICY);
      return *replyLenOut ? 1u : 0u;
    }
  }

  struct MeshPeer *p = meshPeerFind(n, mpm->src);
  if (mpm->action == MESH_ACTION_MPM_CLOSE) {
    if (!p || p->state == MESH_PEER_IDLE || p->state == MESH_PEER_HOLDING) return 0;
    if (p->peerLinkId != 0) {
      if (mpm->peerLinkId != p->localLinkId || mpm->localLinkId != p->peerLinkId) return 0;
    } else if (mpm->peerLinkId && mpm->peerLinkId != p->localLinkId) {
      return 0;
    }
    *replyLenOut = meshBuildMpm(replyOut, n, p->mac, MESH_ACTION_MPM_CLOSE,
                                p->localLinkId, mpm->localLinkId, p->aid, MESH_REASON_CLOSE_RCVD);
    meshPeerSetState(n, p, MESH_PEER_HOLDING, nowMs, mpm->reason);
    meshPathPurgeNextHop(n, p->mac, nowMs, perrOut);
    return *replyLenOut ? 1u : 0u;
  }

  if (mpm->action == MESH_ACTION_MPM_OPEN) {
    if (!p) {
      p = meshPeerAlloc(n, mpm->src, nowMs);
      if (!p) {
        *replyLenOut = meshBuildMpm(replyOut, n, mpm->src, MESH_ACTION_MPM_CLOSE,
                                    0, mpm->localLinkId, 0, MESH_REASON_MAX_PEERS);
        return *replyLenOut ? 1u : 0u;
      }
    }
    // A restarted peer opens with a new link ID: let the stale entry time out instead of refreshing it.
    if ((p->state == MESH_PEER_OPN_RCVD || p->state == MESH_PEER_ESTAB) &&
        p->peerLinkId && p->peerLinkId != mpm->localLinkId) return 0;
    p->lastSeenMs = nowMs;
    if (p->state == MESH_PEER_IDLE) {
      p->peerLinkId = mpm->localLinkId;
      meshPeerSetState(n, p, MESH_PEER_OPN_RCVD, nowMs, 0);
      *replyLenOut = meshBuildMpm(replyOut, n, p->mac, MESH_ACTION_MPM_OPEN,
                                  p->localLinkId, 0, p->aid, 0);
      *reply2LenOut = meshBuildMpm(reply2Out, n, p->mac, MESH_ACTION_MPM_CONFIRM,
                                   p->localLinkId, p->peerLinkId, p->aid, 0);
      return (*replyLenOut ? 1u : 0u) + (*reply2LenOut ? 1u : 0u);
    }
    if (p->state == MESH_PEER_OPN_SNT) {
      p->peerLinkId = mpm->localLinkId;
      meshPeerSetState(n, p, MESH_PEER_OPN_RCVD, nowMs, 0);
      *replyLenOut = meshBuildMpm(replyOut, n, p->mac, MESH_ACTION_MPM_CONFIRM,
                                  p->localLinkId, p->peerLinkId, p->aid, 0);
      return *replyLenOut ? 1u : 0u;
    }
    if (p->state == MESH_PEER_CNF_RCVD) {
      p->peerLinkId = mpm->localLinkId;
      meshPeerSetState(n, p, MESH_PEER_ESTAB, nowMs, 0);
      *replyLenOut = meshBuildMpm(replyOut, n, p->mac, MESH_ACTION_MPM_CONFIRM,
                                  p->localLinkId, p->peerLinkId, p->aid, 0);
      return *replyLenOut ? 1u : 0u;
    }
    if (p->state == MESH_PEER_OPN_RCVD || p->state == MESH_PEER_ESTAB) {
      p->peerLinkId = mpm->localLinkId;
      *replyLenOut = meshBuildMpm(replyOut, n, p->mac, MESH_ACTION_MPM_CONFIRM,
                                  p->localLinkId, p->peerLinkId, p->aid, 0);
      return *replyLenOut ? 1u : 0u;
    }
    return 0; // Ignore Open while HOLDING.
  }

  // MESH_ACTION_MPM_CONFIRM
  if (!p || mpm->peerLinkId != p->localLinkId) return 0;
  p->lastSeenMs = nowMs;
  if (p->state == MESH_PEER_OPN_SNT) {
    p->peerLinkId = mpm->localLinkId;
    meshPeerSetState(n, p, MESH_PEER_CNF_RCVD, nowMs, 0);
    return 0;
  }
  if (p->state == MESH_PEER_OPN_RCVD) {
    if (p->peerLinkId && p->peerLinkId != mpm->localLinkId) return 0;
    p->peerLinkId = mpm->localLinkId;
    meshPeerSetState(n, p, MESH_PEER_ESTAB, nowMs, 0);
    return 0;
  }
  return 0;
}

static unsigned meshPeerExpire(struct MeshNode *n, uint64_t nowMs, struct MeshPerr *perrOut) {
  unsigned expired = 0;
  if (perrOut) memset(perrOut, 0, sizeof(*perrOut));
  if (!n || nowMs == UINT64_MAX) return 0;
  for (unsigned i = 0; i < MESH_MAX_PEERS; i++) {
    struct MeshPeer *p = &n->peers[i];
    if (!p->inUse) continue;
    if (p->state == MESH_PEER_HOLDING) {
      if (nowMs >= p->stateChangeMs && nowMs - p->stateChangeMs >= MESH_HOLDING_MS) {
        p->state = MESH_PEER_IDLE;
        p->inUse = false;
      }
      continue;
    }
    if (p->state != MESH_PEER_IDLE &&
        nowMs >= p->lastSeenMs && nowMs - p->lastSeenMs >= MESH_PEER_TIMEOUT_MS) {
      meshPeerSetState(n, p, MESH_PEER_IDLE, nowMs, MESH_REASON_TIMEOUT);
      struct MeshPerr tmp;
      if (meshPathPurgeNextHop(n, p->mac, nowMs, &tmp) && perrOut) {
        for (unsigned k = 0; k < tmp.numDests && perrOut->numDests < MESH_MAX_PERR_DESTS; k++)
          perrOut->dests[perrOut->numDests++] = tmp.dests[k];
        perrOut->ttl = MESH_DEFAULT_TTL;
      }
      p->inUse = false;
      expired++;
    }
  }
  return expired;
}

// --- HWMP Frame Builders & Parsers (Cat 13 Action 1) ---

static size_t meshBuildPreqFrame(uint8_t out[512], struct MeshNode *n,
                                 const uint8_t ra[6], const struct MeshPreq *p) {
  if (!out || !n || !ra || !p || !p->targetCount || p->targetCount > MESH_MAX_PREQ_TARGETS)
    return 0;
  uint8_t ieLen = (uint8_t)(26u + (p->hasOrigExt ? 6u : 0u) + 11u * p->targetCount);
  memset(out, 0, 512);
  out[0] = 0xd0;
  memcpy(out + 4, ra, 6);
  memcpy(out + 10, n->ownMac, 6);
  memcpy(out + 16, n->ownMac, 6);
  WPA_PUT_LE16(out + 22, meshNextSeqCtrl(n));
  out[24] = MESH_CAT_HWMP;
  out[25] = MESH_ACTION_HWMP;
  out[26] = MESH_EID_PREQ;
  out[27] = ieLen;
  size_t pos = 28;
  uint8_t flags = p->hasOrigExt ? (p->flags | MESH_PREQ_FLAG_AE) : (p->flags & ~MESH_PREQ_FLAG_AE);
  out[pos++] = flags;
  out[pos++] = p->hopCount;
  out[pos++] = p->ttl;
  WPA_PUT_LE32(out + pos, p->preqId); pos += 4;
  memcpy(out + pos, p->origAddr, 6); pos += 6;
  WPA_PUT_LE32(out + pos, p->origHwmpSeq); pos += 4;
  if (p->hasOrigExt) { memcpy(out + pos, p->origExtAddr, 6); pos += 6; }
  WPA_PUT_LE32(out + pos, p->lifetime); pos += 4;
  WPA_PUT_LE32(out + pos, p->metric); pos += 4;
  out[pos++] = p->targetCount;
  for (unsigned i = 0; i < p->targetCount; i++) {
    out[pos++] = p->targets[i].flags;
    memcpy(out + pos, p->targets[i].addr, 6); pos += 6;
    WPA_PUT_LE32(out + pos, p->targets[i].hwmpSeq); pos += 4;
  }
  return pos;
}

static size_t meshBuildPrepFrame(uint8_t out[512], struct MeshNode *n,
                                 const uint8_t ra[6], const struct MeshPrep *p) {
  if (!out || !n || !ra || !p || !unicastMac(ra)) return 0;
  uint8_t ieLen = (uint8_t)(31u + (p->hasTargetExt ? 6u : 0u));
  memset(out, 0, 512);
  out[0] = 0xd0;
  memcpy(out + 4, ra, 6);
  memcpy(out + 10, n->ownMac, 6);
  memcpy(out + 16, n->ownMac, 6);
  WPA_PUT_LE16(out + 22, meshNextSeqCtrl(n));
  out[24] = MESH_CAT_HWMP;
  out[25] = MESH_ACTION_HWMP;
  out[26] = MESH_EID_PREP;
  out[27] = ieLen;
  size_t pos = 28;
  uint8_t flags = p->hasTargetExt ? (p->flags | MESH_PREP_FLAG_AE) : (p->flags & ~MESH_PREP_FLAG_AE);
  out[pos++] = flags;
  out[pos++] = p->hopCount;
  out[pos++] = p->ttl;
  memcpy(out + pos, p->targetAddr, 6); pos += 6;
  WPA_PUT_LE32(out + pos, p->targetHwmpSeq); pos += 4;
  if (p->hasTargetExt) { memcpy(out + pos, p->targetExtAddr, 6); pos += 6; }
  WPA_PUT_LE32(out + pos, p->lifetime); pos += 4;
  WPA_PUT_LE32(out + pos, p->metric); pos += 4;
  memcpy(out + pos, p->origAddr, 6); pos += 6;
  WPA_PUT_LE32(out + pos, p->origHwmpSeq); pos += 4;
  return pos;
}

static size_t meshBuildPerrFrame(uint8_t out[512], struct MeshNode *n,
                                 const uint8_t ra[6], const struct MeshPerr *p) {
  if (!out || !n || !ra || !p || !p->numDests || p->numDests > MESH_MAX_PERR_DESTS)
    return 0;
  size_t ieLen = 2;
  for (unsigned i = 0; i < p->numDests; i++) ieLen += 13u + (p->dests[i].hasExt ? 6u : 0u);
  if (ieLen > 255) return 0;
  memset(out, 0, 512);
  out[0] = 0xd0;
  memcpy(out + 4, ra, 6);
  memcpy(out + 10, n->ownMac, 6);
  memcpy(out + 16, n->ownMac, 6);
  WPA_PUT_LE16(out + 22, meshNextSeqCtrl(n));
  out[24] = MESH_CAT_HWMP;
  out[25] = MESH_ACTION_HWMP;
  out[26] = MESH_EID_PERR;
  out[27] = (uint8_t)ieLen;
  size_t pos = 28;
  out[pos++] = p->ttl;
  out[pos++] = p->numDests;
  for (unsigned i = 0; i < p->numDests; i++) {
    const struct MeshPerrDest *d = &p->dests[i];
    out[pos++] = d->hasExt ? (d->flags | MESH_PERR_FLAG_AE) : (d->flags & ~MESH_PERR_FLAG_AE);
    memcpy(out + pos, d->addr, 6); pos += 6;
    WPA_PUT_LE32(out + pos, d->hwmpSeq); pos += 4;
    if (d->hasExt) { memcpy(out + pos, d->extAddr, 6); pos += 6; }
    WPA_PUT_LE16(out + pos, d->reason); pos += 2;
  }
  return pos;
}

static bool meshParseHwmp(const uint8_t *frame, size_t len, uint8_t *eidOut,
                          struct MeshPreq *preqOut, struct MeshPrep *prepOut,
                          struct MeshPerr *perrOut, uint8_t taOut[6]) {
  if (!frame || len < 28 || frame[0] != 0xd0 ||
      (frame[1] & 0x44) || (WPA_GET_LE16(frame + 22) & 0x0f) ||
      frame[24] != MESH_CAT_HWMP || frame[25] != MESH_ACTION_HWMP) return false;
  uint8_t eid = frame[26], elen = frame[27];
  if (28u + elen > len) return false;
  const uint8_t *v = frame + 28;
  if (eidOut) *eidOut = eid;
  if (taOut) memcpy(taOut, frame + 10, 6);
  if (eid == MESH_EID_PREQ && preqOut) {
    memset(preqOut, 0, sizeof(*preqOut));
    if (elen < 37) return false;
    size_t pos = 0;
    preqOut->flags = v[pos++];
    preqOut->hasOrigExt = (preqOut->flags & MESH_PREQ_FLAG_AE) != 0;
    preqOut->hopCount = v[pos++];
    preqOut->ttl = v[pos++];
    preqOut->preqId = WPA_GET_LE32(v + pos); pos += 4;
    memcpy(preqOut->origAddr, v + pos, 6); pos += 6;
    preqOut->origHwmpSeq = WPA_GET_LE32(v + pos); pos += 4;
    if (preqOut->hasOrigExt) {
      if (pos + 15 > elen) return false;
      memcpy(preqOut->origExtAddr, v + pos, 6); pos += 6;
    }
    if (pos + 9 > elen) return false;
    preqOut->lifetime = WPA_GET_LE32(v + pos); pos += 4;
    preqOut->metric = WPA_GET_LE32(v + pos); pos += 4;
    preqOut->targetCount = v[pos++];
    if (!preqOut->targetCount || preqOut->targetCount > MESH_MAX_PREQ_TARGETS ||
        pos + 11u * preqOut->targetCount != elen) return false;
    for (unsigned i = 0; i < preqOut->targetCount; i++) {
      preqOut->targets[i].flags = v[pos++];
      memcpy(preqOut->targets[i].addr, v + pos, 6); pos += 6;
      preqOut->targets[i].hwmpSeq = WPA_GET_LE32(v + pos); pos += 4;
    }
    return true;
  }
  if (eid == MESH_EID_PREP && prepOut) {
    memset(prepOut, 0, sizeof(*prepOut));
    if (elen < 31) return false;
    size_t pos = 0;
    prepOut->flags = v[pos++];
    prepOut->hasTargetExt = (prepOut->flags & MESH_PREP_FLAG_AE) != 0;
    size_t expected = prepOut->hasTargetExt ? 37u : 31u;
    if (elen != expected) return false;
    prepOut->hopCount = v[pos++];
    prepOut->ttl = v[pos++];
    memcpy(prepOut->targetAddr, v + pos, 6); pos += 6;
    prepOut->targetHwmpSeq = WPA_GET_LE32(v + pos); pos += 4;
    if (prepOut->hasTargetExt) { memcpy(prepOut->targetExtAddr, v + pos, 6); pos += 6; }
    prepOut->lifetime = WPA_GET_LE32(v + pos); pos += 4;
    prepOut->metric = WPA_GET_LE32(v + pos); pos += 4;
    memcpy(prepOut->origAddr, v + pos, 6); pos += 6;
    prepOut->origHwmpSeq = WPA_GET_LE32(v + pos);
    return true;
  }
  if (eid == MESH_EID_PERR && perrOut) {
    memset(perrOut, 0, sizeof(*perrOut));
    if (elen < 15) return false;
    size_t pos = 0;
    perrOut->ttl = v[pos++];
    perrOut->numDests = v[pos++];
    if (!perrOut->numDests || perrOut->numDests > MESH_MAX_PERR_DESTS) return false;
    for (unsigned i = 0; i < perrOut->numDests; i++) {
      if (pos + 13 > elen) return false;
      struct MeshPerrDest *d = &perrOut->dests[i];
      d->flags = v[pos++];
      d->hasExt = (d->flags & MESH_PERR_FLAG_AE) != 0;
      size_t need = 12u + (d->hasExt ? 6u : 0u);
      if (pos + need > elen) return false;
      memcpy(d->addr, v + pos, 6); pos += 6;
      d->hwmpSeq = WPA_GET_LE32(v + pos); pos += 4;
      if (d->hasExt) { memcpy(d->extAddr, v + pos, 6); pos += 6; }
      d->reason = WPA_GET_LE16(v + pos); pos += 2;
    }
    return pos == elen;
  }
  return false;
}

static size_t meshInitiatePreq(struct MeshNode *n, const uint8_t target[6],
                               uint8_t txOut[512], uint8_t raOut[6]) {
  if (!n || !target || !unicastMac(target) || !memcmp(target, n->ownMac, 6) || !txOut)
    return 0;
  struct MeshPreq preq = {
    .flags = MESH_PREQ_FLAG_BCAST,
    .hopCount = 0,
    .ttl = MESH_DEFAULT_TTL,
    .preqId = n->preqId++,
    .origHwmpSeq = n->hwmpSeq++,
    .lifetime = MESH_PREQ_LIFETIME_TU,
    .metric = 0,
    .targetCount = 1,
  };
  memcpy(preq.origAddr, n->ownMac, 6);
  preq.targets[0].flags = MESH_TARGET_FLAG_TO;
  memcpy(preq.targets[0].addr, target, 6);
  preq.targets[0].hwmpSeq = 0;
  if (raOut) memset(raOut, 0xff, 6);
  return meshBuildPreqFrame(txOut, n, (const uint8_t[6]){0xff,0xff,0xff,0xff,0xff,0xff}, &preq);
}

// Process inbound HWMP Action frame (MPDU without FCS).
// Returns 1 if replyOut should be transmitted to replyRaOut, 0 if no TX, -1 if rejected.
static int meshHandleHwmp(struct MeshNode *n, const uint8_t *frame, size_t len, uint64_t nowMs,
                          uint8_t replyOut[512], size_t *replyLenOut, uint8_t replyRaOut[6]) {
  if (!n || !frame || !replyOut || !replyLenOut || !replyRaOut) return -1;
  *replyLenOut = 0;
  uint8_t eid = 0, ta[6];
  struct MeshPreq preq;
  struct MeshPrep prep;
  struct MeshPerr perr;
  if (!meshParseHwmp(frame, len, &eid, &preq, &prep, &perr, ta)) return -1;
  const uint8_t *ra = frame + 4;
  if (memcmp(ra, n->ownMac, 6) && !is_multicast_ether_addr(ra)) return -1;
  if (!unicastMac(ta) || !memcmp(ta, n->ownMac, 6)) return -1;
  struct MeshPeer *peer = meshPeerFind(n, ta);
  if (!peer || peer->state != MESH_PEER_ESTAB) return -1;
  peer->lastSeenMs = nowMs;
  uint32_t linkMetric = peer->linkMetric ? peer->linkMetric : MESH_DEFAULT_LINK_METRIC;

  if (eid == MESH_EID_PREQ) {
    if (!preq.ttl || !memcmp(preq.origAddr, n->ownMac, 6)) return -1;
    uint32_t newMetric = meshSatAdd(preq.metric, linkMetric);
    uint64_t lifeMs = preq.lifetime ? (uint64_t)preq.lifetime * 2u : MESH_PATH_LIFETIME_MS;
    bool updated = meshPathUpdate(n, preq.origAddr, ta, newMetric, preq.origHwmpSeq, lifeMs, nowMs);
    if (!updated) return -1; // Stale seqno or worse metric -> loop prevention.
    for (unsigned i = 0; i < preq.targetCount; i++) {
      if (!memcmp(preq.targets[i].addr, n->ownMac, 6)) {
        if (meshSeqNewerOrEq(preq.targets[i].hwmpSeq, n->hwmpSeq))
          n->hwmpSeq = preq.targets[i].hwmpSeq + 1u;
        else
          n->hwmpSeq++;
        struct MeshPrep rep = {
          .hopCount = 0,
          .ttl = MESH_DEFAULT_TTL,
          .targetHwmpSeq = n->hwmpSeq,
          .lifetime = MESH_PREQ_LIFETIME_TU,
          .metric = 0,
          .origHwmpSeq = preq.origHwmpSeq,
        };
        memcpy(rep.targetAddr, n->ownMac, 6);
        memcpy(rep.origAddr, preq.origAddr, 6);
        memcpy(replyRaOut, ta, 6);
        *replyLenOut = meshBuildPrepFrame(replyOut, n, ta, &rep);
        return *replyLenOut ? 1 : 0;
      }
    }
    if (preq.ttl > 1) {
      preq.hopCount++;
      preq.ttl--;
      preq.metric = newMetric;
      memset(replyRaOut, 0xff, 6);
      *replyLenOut = meshBuildPreqFrame(replyOut, n, replyRaOut, &preq);
      return *replyLenOut ? 1 : 0;
    }
    return 0;
  }

  if (eid == MESH_EID_PREP) {
    if (memcmp(ra, n->ownMac, 6)) return -1;
    if (!prep.ttl || !memcmp(prep.targetAddr, n->ownMac, 6)) return -1;
    uint32_t newMetric = meshSatAdd(prep.metric, linkMetric);
    uint64_t lifeMs = prep.lifetime ? (uint64_t)prep.lifetime * 2u : MESH_PATH_LIFETIME_MS;
    if (!meshPathUpdate(n, prep.targetAddr, ta, newMetric, prep.targetHwmpSeq, lifeMs, nowMs))
      return -1;
    if (memcmp(prep.origAddr, n->ownMac, 6) && prep.ttl > 1) {
      struct MeshPath *rev = meshPathFind(n, prep.origAddr, nowMs);
      if (rev && memcmp(rev->nextHop, ta, 6)) {
        prep.hopCount++;
        prep.ttl--;
        prep.metric = newMetric;
        memcpy(replyRaOut, rev->nextHop, 6);
        *replyLenOut = meshBuildPrepFrame(replyOut, n, rev->nextHop, &prep);
        return *replyLenOut ? 1 : 0;
      }
    }
    return 0;
  }

  if (eid == MESH_EID_PERR) {
    if (!perr.ttl) return -1;
    struct MeshPerr fwd = {.ttl = (uint8_t)(perr.ttl - 1u)};
    for (unsigned i = 0; i < perr.numDests; i++) {
      struct MeshPerrDest *d = &perr.dests[i];
      struct MeshPath *p = meshPathFind(n, d->addr, nowMs);
      if (p && !memcmp(p->nextHop, ta, 6) &&
          (!d->hwmpSeq || meshSeqNewerOrEq(d->hwmpSeq, p->hwmpSeq))) {
        meshEmitPathJson(n, p->dst, p->nextHop, p->metric, p->hwmpSeq, "perr");
        p->inUse = false;
        if (fwd.ttl && fwd.numDests < MESH_MAX_PERR_DESTS)
          fwd.dests[fwd.numDests++] = *d;
      }
    }
    if (fwd.numDests) {
      memset(replyRaOut, 0xff, 6);
      *replyLenOut = meshBuildPerrFrame(replyOut, n, replyRaOut, &fwd);
      return *replyLenOut ? 1 : 0;
    }
    return 0;
  }
  return -1;
}

// --- IEEE 802.11s 4-Address QoS Mesh Data Framing ---

static bool meshDecrementTtl(uint8_t ttl, uint8_t *outTtl) {
  if (ttl <= 1 || !outTtl) return false;
  *outTtl = (uint8_t)(ttl - 1u);
  return true;
}

// Returns true if (sa, meshSeq) is a duplicate; otherwise records it and returns false.
static bool meshDedupCheckAndAdd(struct MeshNode *n, const uint8_t sa[6], uint32_t meshSeq) {
  for (unsigned i = 0; i < MESH_DEDUP_SIZE; i++) {
    if (n->dedup[i].valid && n->dedup[i].seq == meshSeq && !memcmp(n->dedup[i].sa, sa, 6))
      return true;
  }
  struct MeshDedupEntry *e = &n->dedup[n->dedupPos % MESH_DEDUP_SIZE];
  e->valid = true;
  memcpy(e->sa, sa, 6);
  e->seq = meshSeq;
  n->dedupPos = (n->dedupPos + 1u) % MESH_DEDUP_SIZE;
  return false;
}

static size_t meshBuildDataFrame(uint8_t out[4096],
                                 const uint8_t ra[6], const uint8_t ta[6],
                                 const uint8_t da[6], const uint8_t sa[6],
                                 uint16_t seqCtrl, uint8_t ttl, uint32_t meshSeq,
                                 uint8_t aeMode, const uint8_t a5[6], const uint8_t a6[6],
                                 const uint8_t *payload, size_t payloadLen) {
  if (!out || !ra || !ta || !da || !sa || !payload || !payloadLen || payloadLen > 2300) return 0;
  if (aeMode > 2u || (aeMode >= 1u && !a5) || (aeMode == 2u && !a6)) return 0;
  size_t meshCtrlLen = 6u + (size_t)aeMode * 6u;
  size_t hdrLen = 30u + 2u + meshCtrlLen; // 4-addr(30) + QoS(2) + MeshCtrl(6/12/18)
  if (hdrLen + payloadLen > 4000u) return 0;
  memset(out, 0, hdrLen);
  out[0] = 0x88; // QoS Data
  out[1] = 0x03; // ToDS=1 | FromDS=1 (4-address), unprotected
  memcpy(out + 4, ra, 6);
  memcpy(out + 10, ta, 6);
  memcpy(out + 16, da, 6);
  WPA_PUT_LE16(out + 22, seqCtrl);
  memcpy(out + 24, sa, 6);
  WPA_PUT_LE16(out + 30, 0x0100); // QoS Control bit 8: Mesh Control Present
  out[32] = aeMode;
  out[33] = ttl;
  WPA_PUT_LE32(out + 34, meshSeq);
  if (aeMode >= 1u) memcpy(out + 38, a5, 6);
  if (aeMode == 2u) memcpy(out + 44, a6, 6);
  memcpy(out + hdrLen, payload, payloadLen);
  return hdrLen + payloadLen;
}

static bool meshParseDataFrame(const uint8_t *frame, size_t len, struct MeshDataHdr *out) {
  if (!frame || !out || len < 38 || frame[0] != 0x88) return false;
  if ((frame[1] & 0x47) != 0x03 || (WPA_GET_LE16(frame + 22) & 0x0f)) return false; // ToDS=1, FromDS=1, unprotected, unfragmented
  uint16_t qos = WPA_GET_LE16(frame + 30);
  if (!(qos & 0x0100)) return false; // Mesh Control Present bit 8
  uint8_t meshFlags = frame[32];
  uint8_t aeMode = meshFlags & 0x03u;
  if (aeMode > 2u) return false;
  size_t meshCtrlLen = 6u + (size_t)aeMode * 6u;
  size_t hdrLen = 32u + meshCtrlLen;
  if (len <= hdrLen) return false;
  memset(out, 0, sizeof(*out));
  memcpy(out->ra, frame + 4, 6);
  memcpy(out->ta, frame + 10, 6);
  memcpy(out->da, frame + 16, 6);
  out->seqCtrl = WPA_GET_LE16(frame + 22);
  memcpy(out->sa, frame + 24, 6);
  out->qosCtrl = qos;
  out->meshFlags = meshFlags;
  out->aeMode = aeMode;
  out->ttl = frame[33];
  out->meshSeq = WPA_GET_LE32(frame + 34);
  if (aeMode >= 1u) memcpy(out->a5, frame + 38, 6);
  if (aeMode == 2u) memcpy(out->a6, frame + 44, 6);
  out->payload = frame + hdrLen;
  out->payloadLen = len - hdrLen;
  return true;
}

static enum MeshDataAction meshProcessDataRx(struct MeshNode *n, const uint8_t *frame, size_t len,
                                             uint64_t nowMs, struct MeshDataHdr *hdrOut,
                                             uint8_t relayOut[4096], size_t *relayLenOut,
                                             uint8_t relayRaOut[6]) {
  if (!n || !frame || !hdrOut || !relayOut || !relayLenOut || !relayRaOut) return MESH_DATA_DROP;
  *relayLenOut = 0;
  if (!meshParseDataFrame(frame, len, hdrOut)) return MESH_DATA_DROP;
  if (!hdrOut->ttl) return MESH_DATA_DROP;
  if (!memcmp(hdrOut->sa, n->ownMac, 6) || !memcmp(hdrOut->ta, n->ownMac, 6))
    return MESH_DATA_DROP;
  struct MeshPeer *peer = meshPeerFind(n, hdrOut->ta);
  if (!peer || peer->state != MESH_PEER_ESTAB) return MESH_DATA_DROP;
  peer->lastSeenMs = nowMs;
  if (!is_multicast_ether_addr(hdrOut->ra) && memcmp(hdrOut->ra, n->ownMac, 6))
    return MESH_DATA_DROP;
  if (meshDedupCheckAndAdd(n, hdrOut->sa, hdrOut->meshSeq)) return MESH_DATA_DROP;

  if (!memcmp(hdrOut->da, n->ownMac, 6)) return MESH_DATA_LOCAL;

  uint8_t nextTtl = 0;
  if (is_multicast_ether_addr(hdrOut->da)) {
    if (!meshDecrementTtl(hdrOut->ttl, &nextTtl)) return MESH_DATA_LOCAL;
    memset(relayRaOut, 0xff, 6);
    *relayLenOut = meshBuildDataFrame(relayOut, relayRaOut, n->ownMac, hdrOut->da, hdrOut->sa,
                                      meshNextSeqCtrl(n), nextTtl, hdrOut->meshSeq,
                                      hdrOut->aeMode, hdrOut->a5, hdrOut->a6,
                                      hdrOut->payload, hdrOut->payloadLen);
    return *relayLenOut ? MESH_DATA_LOCAL_AND_RELAY : MESH_DATA_LOCAL;
  }

  // Unicast transit: strictly drop at ttl <= 1, never bounce back to TA.
  if (!meshDecrementTtl(hdrOut->ttl, &nextTtl)) return MESH_DATA_DROP;
  struct MeshPath *path = meshPathFind(n, hdrOut->da, nowMs);
  if (!path || !memcmp(path->nextHop, hdrOut->ta, 6)) return MESH_DATA_DROP;
  memcpy(relayRaOut, path->nextHop, 6);
  *relayLenOut = meshBuildDataFrame(relayOut, path->nextHop, n->ownMac, hdrOut->da, hdrOut->sa,
                                    meshNextSeqCtrl(n), nextTtl, hdrOut->meshSeq,
                                    hdrOut->aeMode, hdrOut->a5, hdrOut->a6,
                                    hdrOut->payload, hdrOut->payloadLen);
  return *relayLenOut ? MESH_DATA_RELAY : MESH_DATA_DROP;
}

static bool meshLocalReply(const struct MeshNode *n, const uint8_t *pay, size_t payLen,
                           const uint8_t srcMac[6], uint8_t replyOut[1600], size_t *replyLenOut) {
  if (!n || !pay || !srcMac || !replyOut || !replyLenOut) return false;
  *replyLenOut = 0;
  if (validArp(pay, payLen, srcMac) &&
      WPA_GET_BE16(pay + 14) == 1 && WPA_GET_BE32(pay + 32) == n->localIp) {
    uint32_t senderIp = WPA_GET_BE32(pay + 22);
    arpPacket(replyOut, 2, n->ownMac, n->localIp, srcMac, senderIp);
    *replyLenOut = 36;
    return true;
  }
  static const uint8_t ipSnap[8] = {0xaa,0xaa,3,0,0,0,8,0};
  if (payLen < 36 || payLen > 1600 || memcmp(pay, ipSnap, 8)) return false;
  const uint8_t *ip = pay + 8;
  size_t ipLen = payLen - 8;
  if ((ip[0] >> 4) != 4) return false;
  size_t ihl = (size_t)(ip[0] & 0x0f) * 4u;
  uint16_t total = WPA_GET_BE16(ip + 2);
  if (ihl < 20 || total < ihl + 8 || total > ipLen || (WPA_GET_BE16(ip + 6) & 0x3fff) ||
      ip[9] != 1 || WPA_GET_BE32(ip + 16) != n->localIp || internetChecksum(ip, ihl, 0))
    return false;
  const uint8_t *icmp = ip + ihl;
  size_t icmpLen = total - ihl;
  if (icmp[0] != 8 || icmp[1] != 0 || internetChecksum(icmp, icmpLen, 0)) return false;
  memcpy(replyOut, pay, 8 + total);
  uint8_t *rip = replyOut + 8;
  memcpy(rip + 12, ip + 16, 4);
  memcpy(rip + 16, ip + 12, 4);
  rip[10] = 0; rip[11] = 0;
  WPA_PUT_BE16(rip + 10, internetChecksum(rip, ihl, 0));
  uint8_t *ricmp = rip + ihl;
  ricmp[0] = 0; // ICMP Echo Reply
  ricmp[2] = 0; ricmp[3] = 0;
  WPA_PUT_BE16(ricmp + 2, internetChecksum(ricmp, icmpLen, 0));
  *replyLenOut = 8 + total;
  return true;
}

static unsigned meshPendingExpire(struct MeshNode *n, uint64_t nowMs) {
  unsigned expired = 0;
  if (!n || nowMs == UINT64_MAX) return 0;
  for (unsigned i = 0; i < MESH_MAX_PENDING_TX; i++) {
    struct MeshPendingTx *e = &n->pending[i];
    if (!e->inUse) continue;
    if (nowMs < e->queuedAtMs || nowMs - e->queuedAtMs >= MESH_PENDING_TIMEOUT_MS) {
      e->inUse = false;
      expired++;
    }
  }
  return expired;
}

// ponytail: fixed 8-entry rate table evicts the oldest destination on 9+ concurrent
// targets; upgrade to a larger table or global token bucket if larger meshes are needed.
static bool meshPreqAllowed(struct MeshNode *n, const uint8_t dst[6], uint64_t nowMs) {
  if (nowMs == UINT64_MAX) return false;
  struct MeshPreqRate *slot = NULL;
  struct MeshPreqRate *oldest = &n->preqRate[0];
  for (unsigned i = 0; i < MESH_MAX_PENDING_TX; i++) {
    struct MeshPreqRate *r = &n->preqRate[i];
    if (r->inUse && !memcmp(r->dst, dst, 6)) {
      if (nowMs < r->lastSentMs || nowMs - r->lastSentMs < MESH_PREQ_RATE_LIMIT_MS)
        return false;
      slot = r;
      break;
    }
    if (!r->inUse && !slot) slot = r;
    if (r->inUse && (!oldest->inUse || r->lastSentMs < oldest->lastSentMs)) oldest = r;
  }
  if (!slot) slot = oldest;
  slot->inUse = true;
  memcpy(slot->dst, dst, 6);
  slot->lastSentMs = nowMs;
  return true;
}

// Send a mesh data frame immediately if an active path exists; otherwise queue it
// in the bounded pending-TX queue and originate a rate-limited broadcast HWMP PREQ.
static enum MeshSendResult meshSendOrDiscover(struct MeshNode *n, const uint8_t dst[6],
                                              const uint8_t sa[6], const uint8_t *payload,
                                              size_t payloadLen, uint64_t nowMs,
                                              uint8_t frameOut[4096], size_t *frameLenOut,
                                              uint8_t raOut[6]) {
  if (!n || !dst || !sa || !payload || !payloadLen || payloadLen > 1600 ||
      !unicastMac(dst) || !memcmp(dst, n->ownMac, 6) || !frameOut || !frameLenOut || !raOut)
    return MESH_SEND_FAIL;
  *frameLenOut = 0;
  meshPendingExpire(n, nowMs);
  struct MeshPath *path = meshPathFind(n, dst, nowMs);
  if (path) {
    memcpy(raOut, path->nextHop, 6);
    *frameLenOut = meshBuildDataFrame(frameOut, path->nextHop, n->ownMac, dst, sa,
                                      meshNextSeqCtrl(n), MESH_DEFAULT_TTL,
                                      n->meshDataSeq++, 0, NULL, NULL, payload, payloadLen);
    return *frameLenOut ? MESH_SEND_DATA : MESH_SEND_FAIL;
  }
  struct MeshPendingTx *slot = NULL;
  struct MeshPendingTx *oldest = &n->pending[0];
  for (unsigned i = 0; i < MESH_MAX_PENDING_TX; i++) {
    if (!n->pending[i].inUse) { slot = &n->pending[i]; break; }
    if (n->pending[i].queuedAtMs < oldest->queuedAtMs) oldest = &n->pending[i];
  }
  if (!slot) slot = oldest;
  slot->inUse = true;
  memcpy(slot->dst, dst, 6);
  memcpy(slot->sa, sa, 6);
  slot->ttl = MESH_DEFAULT_TTL;
  slot->meshSeq = n->meshDataSeq++;
  slot->queuedAtMs = nowMs;
  slot->payloadLen = payloadLen;
  memcpy(slot->payload, payload, payloadLen);
  if (meshPreqAllowed(n, dst, nowMs)) {
    *frameLenOut = meshInitiatePreq(n, dst, frameOut, raOut);
    if (*frameLenOut) return MESH_SEND_PREQ;
  }
  return MESH_SEND_QUEUED;
}

// Pop the oldest pending-TX frame whose destination (optionally restricted to dst)
// now has an active mesh path, returning a ready 4-addr QoS Mesh Data frame.
static bool meshPendingPopReady(struct MeshNode *n, const uint8_t dst[6], uint64_t nowMs,
                                uint8_t frameOut[4096], size_t *frameLenOut, uint8_t raOut[6]) {
  if (!n || !frameOut || !frameLenOut || !raOut) return false;
  *frameLenOut = 0;
  meshPendingExpire(n, nowMs);
  struct MeshPendingTx *pick = NULL;
  struct MeshPath *pickPath = NULL;
  for (unsigned i = 0; i < MESH_MAX_PENDING_TX; i++) {
    struct MeshPendingTx *e = &n->pending[i];
    if (!e->inUse) continue;
    if (dst && memcmp(e->dst, dst, 6)) continue;
    struct MeshPath *path = meshPathFind(n, e->dst, nowMs);
    if (!path) continue;
    if (!pick || e->queuedAtMs < pick->queuedAtMs) {
      pick = e;
      pickPath = path;
    }
  }
  if (!pick || !pickPath) return false;
  memcpy(raOut, pickPath->nextHop, 6);
  *frameLenOut = meshBuildDataFrame(frameOut, pickPath->nextHop, n->ownMac, pick->dst, pick->sa,
                                    meshNextSeqCtrl(n), pick->ttl, pick->meshSeq,
                                    0, NULL, NULL, pick->payload, pick->payloadLen);
  pick->inUse = false;
  return *frameLenOut != 0;
}

static int meshSelftest(void) {
#define MS_CHECK(c) do { if (!(c)) { fprintf(stderr, "meshSelftest failed: %s\n", #c); return 1; } } while (0)
  const uint8_t macA[6] = {0x02,0x11,0x22,0x33,0x44,0x0a};
  const uint8_t macB[6] = {0x02,0x11,0x22,0x33,0x44,0x0b};
  const uint8_t macC[6] = {0x02,0x11,0x22,0x33,0x44,0x0c};
  struct MeshNode a, b, c;

  // 1. DFS channel refusal & valid init.
  MS_CHECK(!meshNodeInit(&a, macA, "TestMesh", 52, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "TestMesh", 64, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "TestMesh", 100, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "TestMesh", 144, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "TestMesh", 14, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "", 36, 0, false));
  MS_CHECK(!meshNodeInit(&a, macA, "123456789012345678901234567890123", 36, 0, false));
  MS_CHECK(meshNodeInit(&a, macA, "TestMesh", 36, 0, false));
  MS_CHECK(meshNodeInit(&b, macB, "TestMesh", 36, 0, false));
  MS_CHECK(meshNodeInit(&c, macC, "TestMesh", 36, 0, false));
  MS_CHECK(a.localIp == ((192u << 24) | (168u << 16) | (80u << 8) | 0x0au));

  // 2. Mesh Beacon / Probe Response / IE 113 & 114 parse/build + Probe Request match.
  uint8_t bcn[512];
  size_t bcnLen = meshBuildBeacon(bcn, &a, false, NULL);
  MS_CHECK(bcnLen > 50 && bcn[0] == 0x80 && bcn[36] == 0 && bcn[37] == 0);
  struct MeshBeaconInfo bi;
  MS_CHECK(meshParseBeacon(bcn, bcnLen, &bi));
  MS_CHECK(bi.hasMeshId && bi.meshIdLen == 8 && !memcmp(bi.meshId, "TestMesh", 8));
  MS_CHECK(bi.hasConfig && meshConfigCompatible(&bi.config) && bi.config.capability == 0x09);
  // Wildcard & matching Probe Request vs mismatched Probe Request.
  uint8_t prq[64] = {0x40};
  size_t prqLen = 24;
  prq[prqLen++] = MESH_EID_ID; prq[prqLen++] = 0;
  MS_CHECK(meshProbeReqMatches(prq, prqLen, &a));
  prqLen = 24; prq[prqLen++] = MESH_EID_ID; prq[prqLen++] = 8;
  memcpy(prq + prqLen, "TestMesh", 8); prqLen += 8;
  MS_CHECK(meshProbeReqMatches(prq, prqLen, &a));
  prq[26] = 'X';
  MS_CHECK(!meshProbeReqMatches(prq, prqLen, &a));

  // 3. Full 2-node MPM Open -> Confirm -> ESTAB -> Close state machine (+ A-B-C links).
  uint8_t tx1[512], tx2[512], rx1[512], rx2[512];
  size_t tx1Len = 0, tx2Len = 0, rx1Len = 0, rx2Len = 0;
  struct MeshMpmFrame mpm;
  struct MeshPerr perr;
  uint64_t t = 1000;
  // A initiates Open to B.
  MS_CHECK(meshPeerOpen(&a, macB, t, tx1, &tx1Len));
  MS_CHECK(meshPeerFind(&a, macB)->state == MESH_PEER_OPN_SNT);
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm) && mpm.action == MESH_ACTION_MPM_OPEN);
  // B (IDLE) receives Open -> sends Open (rx1) + Confirm (rx2), moves to OPN_RCVD.
  MS_CHECK(meshPeerHandleMpm(&b, &mpm, t + 10, rx1, &rx1Len, rx2, &rx2Len, &perr) == 2);
  MS_CHECK(meshPeerFind(&b, macA)->state == MESH_PEER_OPN_RCVD);
  // A receives B's Open -> sends Confirm (tx1), moves to OPN_RCVD.
  MS_CHECK(meshParseMpm(rx1, rx1Len, &mpm) && mpm.action == MESH_ACTION_MPM_OPEN);
  MS_CHECK(meshPeerHandleMpm(&a, &mpm, t + 20, tx1, &tx1Len, tx2, &tx2Len, &perr) == 1);
  MS_CHECK(meshPeerFind(&a, macB)->state == MESH_PEER_OPN_RCVD);
  // A receives B's Confirm -> ESTAB!
  MS_CHECK(meshParseMpm(rx2, rx2Len, &mpm) && mpm.action == MESH_ACTION_MPM_CONFIRM);
  MS_CHECK(meshPeerHandleMpm(&a, &mpm, t + 25, tx2, &tx2Len, rx2, &rx2Len, &perr) == 0);
  MS_CHECK(meshPeerFind(&a, macB)->state == MESH_PEER_ESTAB);
  // B receives A's Confirm -> ESTAB!
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm) && mpm.action == MESH_ACTION_MPM_CONFIRM);
  MS_CHECK(meshPeerHandleMpm(&b, &mpm, t + 30, rx1, &rx1Len, rx2, &rx2Len, &perr) == 0);
  MS_CHECK(meshPeerFind(&b, macA)->state == MESH_PEER_ESTAB);
  // Check CNF_RCVD path too by peering B <-> C.
  MS_CHECK(meshPeerOpen(&b, macC, t + 40, tx1, &tx1Len));
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
  MS_CHECK(meshPeerHandleMpm(&c, &mpm, t + 45, rx1, &rx1Len, rx2, &rx2Len, &perr) == 2);
  // Deliver C's Confirm FIRST to B -> CNF_RCVD, then C's Open -> ESTAB!
  MS_CHECK(meshParseMpm(rx2, rx2Len, &mpm));
  MS_CHECK(meshPeerHandleMpm(&b, &mpm, t + 50, tx1, &tx1Len, tx2, &tx2Len, &perr) == 0);
  MS_CHECK(meshPeerFind(&b, macC)->state == MESH_PEER_CNF_RCVD);
  MS_CHECK(meshParseMpm(rx1, rx1Len, &mpm));
  MS_CHECK(meshPeerHandleMpm(&b, &mpm, t + 55, tx1, &tx1Len, tx2, &tx2Len, &perr) == 1);
  MS_CHECK(meshPeerFind(&b, macC)->state == MESH_PEER_ESTAB);
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
  MS_CHECK(meshPeerHandleMpm(&c, &mpm, t + 60, rx1, &rx1Len, rx2, &rx2Len, &perr) == 0);
  MS_CHECK(meshPeerFind(&c, macB)->state == MESH_PEER_ESTAB);

  // 4. Multi-hop HWMP: A <-> B <-> C (PREQ -> forward -> PREP -> forward + stale seqno + PERR).
  uint8_t ra[6];
  tx1Len = meshInitiatePreq(&a, macC, tx1, ra);
  MS_CHECK(tx1Len > 30 && is_multicast_ether_addr(ra));
  // B receives A's PREQ -> updates reverse path A->B(direct A), forwards PREQ.
  MS_CHECK(meshHandleHwmp(&b, tx1, tx1Len, t + 100, rx1, &rx1Len, ra) == 1);
  MS_CHECK(meshPathFind(&b, macA, t + 100) && !memcmp(meshPathFind(&b, macA, t + 100)->nextHop, macA, 6));
  MS_CHECK(is_multicast_ether_addr(ra));
  // C receives B's forwarded PREQ -> updates reverse path A via B, replies PREP to B!
  MS_CHECK(meshHandleHwmp(&c, rx1, rx1Len, t + 110, tx2, &tx2Len, ra) == 1);
  MS_CHECK(meshPathFind(&c, macA, t + 110) && !memcmp(meshPathFind(&c, macA, t + 110)->nextHop, macB, 6));
  MS_CHECK(!memcmp(ra, macB, 6));
  // B receives C's PREP -> updates forward path C via C, forwards PREP unicast to A!
  MS_CHECK(meshHandleHwmp(&b, tx2, tx2Len, t + 120, rx2, &rx2Len, ra) == 1);
  MS_CHECK(!memcmp(ra, macA, 6));
  MS_CHECK(meshPathFind(&b, macC, t + 120)->metric == MESH_DEFAULT_LINK_METRIC);
  // A receives B's forwarded PREP -> updates forward path C via B with 2x metric!
  MS_CHECK(meshHandleHwmp(&a, rx2, rx2Len, t + 130, tx1, &tx1Len, ra) == 0);
  struct MeshPath *aToC = meshPathFind(&a, macC, t + 130);
  MS_CHECK(aToC && !memcmp(aToC->nextHop, macB, 6) && aToC->metric == 2u * MESH_DEFAULT_LINK_METRIC);
  // Stale-seqno PREQ rejection (loop prevention).
  struct MeshPreq stale = {
    .flags = MESH_PREQ_FLAG_BCAST, .ttl = 30, .preqId = 99,
    .origHwmpSeq = 1, .lifetime = 5000, .metric = 1, .targetCount = 1,
  };
  memcpy(stale.origAddr, macA, 6);
  memcpy(stale.targets[0].addr, macC, 6);
  uint8_t staleFrame[512];
  size_t staleLen = meshBuildPreqFrame(staleFrame, &a, macB, &stale);
  MS_CHECK(meshHandleHwmp(&b, staleFrame, staleLen, t + 140, rx1, &rx1Len, ra) == -1);
  // A restarted node may reuse a preqId: a newer seqno is forwarded once, its replay is not.
  struct MeshPreq dupPreq = {
    .flags = MESH_PREQ_FLAG_BCAST, .ttl = 30, .preqId = 1,
    .origHwmpSeq = 50, .lifetime = 5000, .metric = 1, .targetCount = 1,
  };
  memcpy(dupPreq.origAddr, macA, 6);
  memcpy(dupPreq.targets[0].addr, (const uint8_t[6]){0x02,0x11,0x22,0x33,0x44,0x0e}, 6);
  size_t dupLen = meshBuildPreqFrame(staleFrame, &a, (const uint8_t[6]){0xff,0xff,0xff,0xff,0xff,0xff}, &dupPreq);
  MS_CHECK(meshHandleHwmp(&b, staleFrame, dupLen, t + 141, rx1, &rx1Len, ra) == 1);
  MS_CHECK(meshHandleHwmp(&b, staleFrame, dupLen, t + 141, rx1, &rx1Len, ra) == -1 && rx1Len == 0);
  // Overheard HWMP frames (A1 != ownMac and non-multicast) and overheard unicast PREP rejected.
  {
    const uint8_t thirdMac[6] = {0x02,0x11,0x22,0x33,0x44,0x0e};
    struct MeshPrep ovPrep = {
      .ttl = 30, .targetHwmpSeq = 99, .lifetime = 5000, .metric = 1, .origHwmpSeq = 50,
    };
    memcpy(ovPrep.targetAddr, macC, 6);
    memcpy(ovPrep.origAddr, macA, 6);
    uint8_t ovBuf[512];
    size_t ovLen = meshBuildPrepFrame(ovBuf, &c, thirdMac, &ovPrep);
    MS_CHECK(ovLen > 30 && meshHandleHwmp(&b, ovBuf, ovLen, t + 142, rx1, &rx1Len, ra) == -1);
    memcpy(ovBuf + 4, (const uint8_t[6]){0xff,0xff,0xff,0xff,0xff,0xff}, 6);
    MS_CHECK(meshHandleHwmp(&b, ovBuf, ovLen, t + 143, rx1, &rx1Len, ra) == -1);
    dupPreq.preqId = 100; dupPreq.origHwmpSeq = 51;
    dupLen = meshBuildPreqFrame(ovBuf, &a, thirdMac, &dupPreq);
    MS_CHECK(meshHandleHwmp(&b, ovBuf, dupLen, t + 144, rx1, &rx1Len, ra) == -1);
  }
  // Airtime metric sanity (54 Mbps cheaper than 6 Mbps, loss raises cost).
  MS_CHECK(meshAirtimeMetric(108, 0) < meshAirtimeMetric(12, 0));
  MS_CHECK(meshAirtimeMetric(12, 50) > meshAirtimeMetric(12, 0));

  // 5. 4-addr Mesh Data: A -> B -> C relay, TTL decrement/drop at <=1, duplicate suppression, AE, ICMP/ARP.
  uint8_t dataBuf[4096], relayBuf[4096], icmpSnap[36] = {
    0xaa,0xaa,3,0,0,0,8,0, 0x45,0,0,28, 0,1,0,0, 64,1,0,0,
    192,168,80,10, 192,168,80,12, 8,0,0,0, 0x12,0x34,0,1
  };
  WPA_PUT_BE16(icmpSnap + 18, internetChecksum(icmpSnap + 8, 20, 0));
  WPA_PUT_BE16(icmpSnap + 30, internetChecksum(icmpSnap + 28, 8, 0));
  size_t dLen = meshBuildDataFrame(dataBuf, macB, macA, macC, macA, 0x0010,
                                   4, 777, 0, NULL, NULL, icmpSnap, sizeof(icmpSnap));
  MS_CHECK(dLen == 38 + sizeof(icmpSnap) && dataBuf[0] == 0x88 && (dataBuf[1] & 0x03) == 0x03);
  struct MeshDataHdr dh;
  size_t relayLen = 0;
  // B relays A->C with TTL 4->3.
  MS_CHECK(meshProcessDataRx(&b, dataBuf, dLen, t + 200, &dh, relayBuf, &relayLen, ra) == MESH_DATA_RELAY);
  MS_CHECK(!memcmp(ra, macC, 6) && relayBuf[33] == 3 && !memcmp(relayBuf + 24, macA, 6));
  // Duplicate (SA, meshSeq) dropped on B.
  uint8_t dropBuf[4096]; size_t dropLen = 0;
  MS_CHECK(meshProcessDataRx(&b, dataBuf, dLen, t + 205, &dh, dropBuf, &dropLen, ra) == MESH_DATA_DROP);
  // TTL == 1 unicast transit dropped on B.
  size_t ttl1Len = meshBuildDataFrame(dataBuf, macB, macA, macC, macA, 0x0020,
                                      1, 778, 0, NULL, NULL, icmpSnap, sizeof(icmpSnap));
  MS_CHECK(meshProcessDataRx(&b, dataBuf, ttl1Len, t + 210, &dh, dropBuf, &dropLen, ra) == MESH_DATA_DROP);
  // C receives relayed frame -> local delivery + ICMP Echo Reply!
  MS_CHECK(meshProcessDataRx(&c, relayBuf, relayLen, t + 220, &dh, dataBuf, &dLen, ra) == MESH_DATA_LOCAL);
  uint8_t icmpRep[1600]; size_t icmpRepLen = 0;
  MS_CHECK(meshLocalReply(&c, dh.payload, dh.payloadLen, dh.sa, icmpRep, &icmpRepLen));
  MS_CHECK(icmpRepLen == 36 && icmpRep[28] == 0 && !internetChecksum(icmpRep + 28, 8, 0));
  // AE mode 1 (6B) and mode 2 (12B) round-trip check.
  const uint8_t a5[6] = {0x02,0xaa,0,0,0,5}, a6[6] = {0x02,0xaa,0,0,0,6};
  size_t ae1Len = meshBuildDataFrame(dataBuf, macB, macA, macC, macA, 0, 2, 779, 1, a5, NULL, icmpSnap, 12);
  MS_CHECK(ae1Len == 44 + 12 && meshParseDataFrame(dataBuf, ae1Len, &dh) && dh.aeMode == 1 && !memcmp(dh.a5, a5, 6));
  size_t aeLen = meshBuildDataFrame(dataBuf, macB, macA, macC, macA, 0, 2, 780, 2, a5, a6, icmpSnap, 12);
  MS_CHECK(aeLen == 50 + 12 && meshParseDataFrame(dataBuf, aeLen, &dh));
  MS_CHECK(dh.aeMode == 2 && !memcmp(dh.a5, a5, 6) && !memcmp(dh.a6, a6, 6) && dh.payloadLen == 12);
  // Broadcast frame: TTL 2 -> LOCAL_AND_RELAY (TTL 1), TTL 1 -> LOCAL only.
  const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  size_t bcLen = meshBuildDataFrame(dataBuf, bcast, macA, bcast, macA, 0, 2, 781, 0, NULL, NULL, icmpSnap, 12);
  MS_CHECK(meshProcessDataRx(&b, dataBuf, bcLen, t + 225, &dh, dropBuf, &dropLen, ra) == MESH_DATA_LOCAL_AND_RELAY && dropBuf[33] == 1);
  bcLen = meshBuildDataFrame(dataBuf, bcast, macA, bcast, macA, 0, 1, 782, 0, NULL, NULL, icmpSnap, 12);
  MS_CHECK(meshProcessDataRx(&b, dataBuf, bcLen, t + 226, &dh, dropBuf, &dropLen, ra) == MESH_DATA_LOCAL);
  // Incompatible MPM Open config rejected with Close frame.
  struct MeshMpmFrame badMpm = {.action=MESH_ACTION_MPM_OPEN, .hasMeshId=true, .meshIdLen=8, .hasConfig=true, .hasMpm=true, .localLinkId=99};
  memcpy(badMpm.src, (const uint8_t[6]){0x02,0x11,0x22,0x33,0x44,0x0d}, 6);
  memcpy(badMpm.dst, macA, 6); memcpy(badMpm.meshId, "TestMesh", 8);
  badMpm.config = meshDefaultConfig(&a); badMpm.config.authProto = 1;
  MS_CHECK(meshPeerHandleMpm(&a, &badMpm, t + 230, tx1, &tx1Len, tx2, &tx2Len, &perr) == 1);
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm) && mpm.action == MESH_ACTION_MPM_CLOSE && mpm.reason == MESH_REASON_CONFIG_POLICY);
  // ARP request/reply round-trip.
  uint8_t arpReq[36], arpRep[1600]; size_t arpRepLen = 0;
  arpPacket(arpReq, 1, macA, a.localIp, (const uint8_t[6]){0}, c.localIp);
  MS_CHECK(meshLocalReply(&c, arpReq, sizeof(arpReq), macA, arpRep, &arpRepLen));
  MS_CHECK(arpRepLen == 36 && WPA_GET_BE16(arpRep + 14) == 2 && WPA_GET_BE32(arpRep + 22) == c.localIp);

  // Verify MPM_CLOSE link-ID bypass rejected for established peer (peerLinkId == 0 or wrong localLinkId).
  {
    struct MeshPeer *bC = meshPeerFind(&b, macC);
    MS_CHECK(bC && bC->state == MESH_PEER_ESTAB && bC->peerLinkId != 0);
    struct MeshMpmFrame spoofClose = {
      .action = MESH_ACTION_MPM_CLOSE, .hasMpm = true, .mpmProto = 0,
      .localLinkId = bC->peerLinkId, .peerLinkId = 0, .reason = MESH_REASON_CANCELLED,
    };
    memcpy(spoofClose.src, macC, 6); memcpy(spoofClose.dst, macB, 6);
    MS_CHECK(meshPeerHandleMpm(&b, &spoofClose, t + 290, tx1, &tx1Len, tx2, &tx2Len, &perr) == 0);
    MS_CHECK(meshPeerFind(&b, macC)->state == MESH_PEER_ESTAB);
    spoofClose.peerLinkId = bC->localLinkId;
    spoofClose.localLinkId = (uint16_t)(bC->peerLinkId + 1u);
    MS_CHECK(meshPeerHandleMpm(&b, &spoofClose, t + 291, tx1, &tx1Len, tx2, &tx2Len, &perr) == 0);
    MS_CHECK(meshPeerFind(&b, macC)->state == MESH_PEER_ESTAB);
    // An Open with a new link ID must not keep the stale entry alive.
    uint64_t seen = bC->lastSeenMs;
    struct MeshMpmFrame reopen;
    tx1Len = meshBuildMpm(tx1, &c, macB, MESH_ACTION_MPM_OPEN, (uint16_t)(bC->peerLinkId + 1u), 0, 0, 0);
    MS_CHECK(meshParseMpm(tx1, tx1Len, &reopen));
    MS_CHECK(meshPeerHandleMpm(&b, &reopen, t + 292, tx1, &tx1Len, tx2, &tx2Len, &perr) == 0);
    MS_CHECK(bC->lastSeenMs == seen);
  }
  // 6. Peer Close triggers HOLDING + PERR propagation that invalidates A->C!
  MS_CHECK(meshPeerClose(&b, macC, MESH_REASON_CANCELLED, t + 300, tx1, &tx1Len, &perr));
  MS_CHECK(meshPeerFind(&b, macC)->state == MESH_PEER_HOLDING && perr.numDests == 1);
  MS_CHECK(!meshPathFind(&b, macC, t + 300));
  uint8_t perrFrame[512];
  size_t perrLen = meshBuildPerrFrame(perrFrame, &b, (const uint8_t[6]){0xff,0xff,0xff,0xff,0xff,0xff}, &perr);
  MS_CHECK(perrLen > 30 && meshHandleHwmp(&a, perrFrame, perrLen, t + 310, rx1, &rx1Len, ra) == 1);
  MS_CHECK(rx1[28] == MESH_DEFAULT_TTL - 1u && !meshPathFind(&a, macC, t + 310));
  // Propagated PERR must not loop back on B (path already removed).
  MS_CHECK(meshHandleHwmp(&b, rx1, rx1Len, t + 315, rx2, &rx2Len, ra) == 0);
  // Verify Protected / More-Fragments / non-zero fragNum rejected by MPM, HWMP, and Mesh Data parsers.
  {
    uint8_t bad[512];
    memcpy(bad, tx1, tx1Len); bad[1] |= 0x40; MS_CHECK(!meshParseMpm(bad, tx1Len, &mpm));
    memcpy(bad, tx1, tx1Len); bad[1] |= 0x04; MS_CHECK(!meshParseMpm(bad, tx1Len, &mpm));
    memcpy(bad, tx1, tx1Len); bad[22] |= 0x01; MS_CHECK(!meshParseMpm(bad, tx1Len, &mpm));
    memcpy(bad, perrFrame, perrLen); bad[1] |= 0x40; MS_CHECK(!meshParseHwmp(bad, perrLen, NULL, NULL, NULL, NULL, NULL));
    memcpy(bad, perrFrame, perrLen); bad[1] |= 0x04; MS_CHECK(!meshParseHwmp(bad, perrLen, NULL, NULL, NULL, NULL, NULL));
    memcpy(bad, perrFrame, perrLen); bad[22] |= 0x01; MS_CHECK(!meshParseHwmp(bad, perrLen, NULL, NULL, NULL, NULL, NULL));
    memcpy(bad, dataBuf, bcLen); bad[1] |= 0x04; MS_CHECK(!meshParseDataFrame(bad, bcLen, &dh));
    memcpy(bad, dataBuf, bcLen); bad[22] |= 0x01; MS_CHECK(!meshParseDataFrame(bad, bcLen, &dh));
  }
  // Verify B->C close ack moves C to HOLDING.
  MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm) && mpm.action == MESH_ACTION_MPM_CLOSE);
  MS_CHECK(meshPeerHandleMpm(&c, &mpm, t + 320, rx1, &rx1Len, rx2, &rx2Len, &perr) == 1);
  MS_CHECK(meshPeerFind(&c, macB)->state == MESH_PEER_HOLDING);

  // 7. End-to-end 3-node cold-start self-initiated PREQ -> PREP -> pending-frame flush.
  {
    struct MeshNode a2, b2, c2;
    MS_CHECK(meshNodeInit(&a2, macA, "TestMesh", 36, 0, false));
    MS_CHECK(meshNodeInit(&b2, macB, "TestMesh", 36, 0, false));
    MS_CHECK(meshNodeInit(&c2, macC, "TestMesh", 36, 0, false));
    // Establish MPM peering A2 <-> B2 <-> C2 with empty path tables.
    uint64_t t2 = 5000;
    MS_CHECK(meshPeerOpen(&a2, macB, t2, tx1, &tx1Len));
    MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&b2, &mpm, t2 + 1, rx1, &rx1Len, rx2, &rx2Len, &perr) == 2);
    MS_CHECK(meshParseMpm(rx1, rx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&a2, &mpm, t2 + 2, tx1, &tx1Len, tx2, &tx2Len, &perr) == 1);
    MS_CHECK(meshParseMpm(rx2, rx2Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&a2, &mpm, t2 + 3, tx2, &tx2Len, rx2, &rx2Len, &perr) == 0);
    MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&b2, &mpm, t2 + 4, rx1, &rx1Len, rx2, &rx2Len, &perr) == 0);
    MS_CHECK(meshPeerOpen(&b2, macC, t2 + 5, tx1, &tx1Len));
    MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&c2, &mpm, t2 + 6, rx1, &rx1Len, rx2, &rx2Len, &perr) == 2);
    MS_CHECK(meshParseMpm(rx1, rx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&b2, &mpm, t2 + 7, tx1, &tx1Len, tx2, &tx2Len, &perr) == 1);
    MS_CHECK(meshParseMpm(rx2, rx2Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&b2, &mpm, t2 + 8, tx2, &tx2Len, rx2, &rx2Len, &perr) == 0);
    MS_CHECK(meshParseMpm(tx1, tx1Len, &mpm));
    MS_CHECK(meshPeerHandleMpm(&c2, &mpm, t2 + 9, rx1, &rx1Len, rx2, &rx2Len, &perr) == 0);
    MS_CHECK(!meshPathFind(&a2, macC, t2 + 10));

    // First send buffers frame and emits broadcast HWMP PREQ.
    uint8_t qOut[4096], qRa[6], preqBuf[4096];
    size_t qLen = 0, preqLen = 0;
    const uint8_t msg1[12] = {0xaa,0xaa,3,0,0,0,8,0,'M','S','G','1'};
    const uint8_t msg2[12] = {0xaa,0xaa,3,0,0,0,8,0,'M','S','G','2'};
    MS_CHECK(meshSendOrDiscover(&a2, macC, macA, msg1, sizeof(msg1), t2 + 10,
                                preqBuf, &preqLen, qRa) == MESH_SEND_PREQ);
    MS_CHECK(preqLen > 30 && is_multicast_ether_addr(qRa));
    // Second send within rate-limit window queues without re-sending PREQ.
    MS_CHECK(meshSendOrDiscover(&a2, macC, macA, msg2, sizeof(msg2), t2 + 20,
                                qOut, &qLen, qRa) == MESH_SEND_QUEUED && qLen == 0);
    // Nothing flushes before PREP arrives.
    MS_CHECK(!meshPendingPopReady(&a2, NULL, t2 + 25, qOut, &qLen, qRa));
    // B2 forwards PREQ -> C2 replies PREP -> B2 forwards PREP -> A2 learns path to C2.
    MS_CHECK(meshHandleHwmp(&b2, preqBuf, preqLen, t2 + 30, rx1, &rx1Len, ra) == 1);
    MS_CHECK(is_multicast_ether_addr(ra));
    MS_CHECK(meshHandleHwmp(&c2, rx1, rx1Len, t2 + 40, tx2, &tx2Len, ra) == 1);
    MS_CHECK(!memcmp(ra, macB, 6));
    MS_CHECK(meshHandleHwmp(&b2, tx2, tx2Len, t2 + 50, rx2, &rx2Len, ra) == 1);
    MS_CHECK(!memcmp(ra, macA, 6));
    MS_CHECK(meshHandleHwmp(&a2, rx2, rx2Len, t2 + 60, tx1, &tx1Len, ra) == 0);
    MS_CHECK(meshPathFind(&a2, macC, t2 + 60) && !memcmp(meshPathFind(&a2, macC, t2 + 60)->nextHop, macB, 6));
    // Both queued frames flush in FIFO order via B2 and relay cleanly to C2.
    MS_CHECK(meshPendingPopReady(&a2, macC, t2 + 60, qOut, &qLen, qRa) && !memcmp(qRa, macB, 6));
    MS_CHECK(meshProcessDataRx(&b2, qOut, qLen, t2 + 61, &dh, relayBuf, &relayLen, ra) == MESH_DATA_RELAY);
    MS_CHECK(meshProcessDataRx(&c2, relayBuf, relayLen, t2 + 62, &dh, dataBuf, &dLen, ra) == MESH_DATA_LOCAL);
    MS_CHECK(dh.payloadLen == sizeof(msg1) && !memcmp(dh.payload, msg1, sizeof(msg1)));
    MS_CHECK(meshPendingPopReady(&a2, NULL, t2 + 63, qOut, &qLen, qRa) && !memcmp(qRa, macB, 6));
    MS_CHECK(meshProcessDataRx(&b2, qOut, qLen, t2 + 64, &dh, relayBuf, &relayLen, ra) == MESH_DATA_RELAY);
    MS_CHECK(meshProcessDataRx(&c2, relayBuf, relayLen, t2 + 65, &dh, dataBuf, &dLen, ra) == MESH_DATA_LOCAL);
    MS_CHECK(dh.payloadLen == sizeof(msg2) && !memcmp(dh.payload, msg2, sizeof(msg2)));
    MS_CHECK(!meshPendingPopReady(&a2, NULL, t2 + 66, qOut, &qLen, qRa));
    // Bounded 8-entry pending queue eviction + stale pending expiry check.
    const uint8_t macD[6] = {0x02,0x11,0x22,0x33,0x44,0x0d};
    for (unsigned i = 0; i < MESH_MAX_PENDING_TX + 2u; i++) {
      uint8_t m[4] = {'P','0',0,(uint8_t)i};
      enum MeshSendResult sr = meshSendOrDiscover(&a2, macD, macA, m, sizeof(m),
                                                  t2 + 100 + i, qOut, &qLen, qRa);
      MS_CHECK(sr == (i == 0 ? MESH_SEND_PREQ : MESH_SEND_QUEUED));
    }
    unsigned used = 0;
    for (unsigned i = 0; i < MESH_MAX_PENDING_TX; i++) if (a2.pending[i].inUse) used++;
    MS_CHECK(used == MESH_MAX_PENDING_TX);
    MS_CHECK(meshPendingExpire(&a2, UINT64_MAX) == 0);
    MS_CHECK(meshPeerExpire(&a2, UINT64_MAX, &perr) == 0);
    meshPathExpire(&a2, UINT64_MAX);
    MS_CHECK(meshPendingExpire(&a2, t2 + 100 + MESH_PENDING_TIMEOUT_MS + 10u) == MESH_MAX_PENDING_TX);
    MS_CHECK(!meshPendingPopReady(&a2, macD, t2 + 100 + MESH_PENDING_TIMEOUT_MS + 10u, qOut, &qLen, qRa));
    MS_CHECK(!meshPreqAllowed(&a2, macD, UINT64_MAX));
    MS_CHECK(!meshPreqAllowed(&a2, macD, t2));
  }
#undef MS_CHECK
  puts("PASS: IEEE 802.11s mesh beacons/MPM/HWMP/4-addr data/DFS checks");
  return 0;
}

#endif // !T2U_MESH_RADIO && !T2U_MESH_CORE_H

#if defined(T2U_MESH_RADIO) && !defined(T2U_MESH_RADIO_H)
#define T2U_MESH_RADIO_H

static int meshTransmit(libusb_device_handle *usb, const uint8_t *mpdu, size_t mpduLen,
                        unsigned channel, unsigned queue, bool isBcast) {
  if (!mpdu || !mpduLen || mpduLen > 4000u || !apChannel(channel))
    return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t buf[4096];
  memcpy(buf + 40, mpdu, mpduLen);
  txDescriptor(buf, mpduLen, channel, queue);
  if (isBcast) WPA_PUT_LE32(buf, WPA_GET_LE32(buf) | (1u << 24));
  txChecksum(buf);
  return transmitFrame(usb, queue == 18 ? 0x09 : 0x08, buf, 40 + mpduLen);
}

static void meshBroadcastPerr(libusb_device_handle *usb, struct MeshNode *n,
                              const struct MeshPerr *perr, unsigned channel) {
  if (!perr || !perr->numDests) return;
  uint8_t frame[512];
  static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
  size_t len = meshBuildPerrFrame(frame, n, bcast, perr);
  if (len) (void)meshTransmit(usb, frame, len, channel, 18, true);
}

static int meshRadioTest(libusb_device_handle *usb, const uint8_t efuse[512],
                         const char *meshId, unsigned channel, unsigned seconds) {
  if (!meshId || !*meshId || strlen(meshId) > 32 || !apChannel(channel))
    return LIBUSB_ERROR_INVALID_PARAM;
  struct MeshNode node;
  if (!meshNodeInit(&node, activeOwnMac(efuse), meshId, channel, meshCfg.ip, jsonOutput))
    return LIBUSB_ERROR_INVALID_PARAM;
  unsigned l1 = 0;
  TRY(setRadioChannel(usb, efuse, channel, 20, &l1));
  TRY(calibrateChannelRadio(usb, channel, 20));
  forceDfsTxNotice(channel);
  TRY(programChannelTxPower(usb, efuse, channel, 20, 0));

  uint8_t bcnBuf[552];
  size_t bcnLen = meshBuildBeacon(bcnBuf + 40, &node, false, NULL);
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

  TRY(modesWriteMac(usb, 0x610, node.ownMac));
  TRY(modesWriteMac(usb, 0x618, node.ownMac));
  TRY(updateReg(usb, 0x102, 1, 3, 1)); // NET_TYPE_ADHOC for MBSS beaconing
  TRY(writeReg(usb, 0x554, 2, 100));   // Beacon interval = 100 TU
  TRY(writeReg(usb, 0x55a, 2, 0));
  TRY(writeReg(usb, 0x6a0, 2, 0xffff)); // Accept mgmt (beacons, probe req, action)
  TRY(writeReg(usb, 0x6a4, 2, 0xffff)); // Accept data
  TRY(writeReg(usb, 0x608, 4, 0x9000380e));
  TRY(writeReg(usb, 0x522, 1, 0x00));
  TRY(writeReg(usb, 0x550, 1, 0x08));

  printf("802.11s Mesh started: mesh_id=\"%s\" channel=%u mac=%02x:%02x:%02x:%02x:%02x:%02x ip=%u.%u.%u.%u\n",
         meshId, channel, node.ownMac[0], node.ownMac[1], node.ownMac[2],
         node.ownMac[3], node.ownMac[4], node.ownMac[5],
         (node.localIp >> 24) & 255, (node.localIp >> 16) & 255,
         (node.localIp >> 8) & 255, node.localIp & 255);
  int result = rxStart(usb);
  if (result < 0) goto cleanup;
  uint64_t startMs = monotonicMs();
  if (startMs == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto cleanup; }
  unsigned probes = 0, mpmRx = 0, hwmpRx = 0, dataRx = 0, relays = 0, replies = 0;
  while (!interrupted) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
    if (seconds && now - startMs >= (uint64_t)seconds * 1000) break;
    struct MeshPerr expPerr;
    if (meshPeerExpire(&node, now, &expPerr))
      meshBroadcastPerr(usb, &node, &expPerr, channel);
    meshPathExpire(&node, now);
    meshPendingExpire(&node, now);
    uint8_t *buf = NULL; int recvd = 0;
    int r = rxRead(usb, &buf, &recvd, -1, -1, 100);
    if (r == LIBUSB_ERROR_TIMEOUT) continue;
    if (r < 0) { result = r; break; }
    for (size_t off = 0; off + 24 <= (size_t)recvd; ) {
      struct RxRecord rx;
      if (decodeRx(buf + off, (size_t)recvd - off, &rx)) break;
      off += rx.consumed;
      if (rx.bad || rx.c2h || rx.length < 28) continue;
      size_t mpduLen = rx.length - 4; // Strip 4-byte FCS.
      if (rx.frame[0] == 0x40 && unicastMac(rx.frame + 10) &&
          meshProbeReqMatches(rx.frame, mpduLen, &node)) {
        uint8_t pr[512];
        size_t plen = meshBuildBeacon(pr, &node, true, rx.frame + 10);
        if (plen && !meshTransmit(usb, pr, plen, channel, 18, false)) probes++;
        continue;
      }
      if ((rx.frame[0] == 0x80 || rx.frame[0] == 0x50) && unicastMac(rx.frame + 10) &&
          memcmp(rx.frame + 10, node.ownMac, 6)) {
        struct MeshBeaconInfo bi;
        if (meshParseBeacon(rx.frame, mpduLen, &bi) &&
            meshIdMatches(&node, bi.meshId, bi.meshIdLen) && meshConfigCompatible(&bi.config)) {
          struct MeshPeer *p = meshPeerFind(&node, rx.frame + 10);
          if (!p) {
            uint8_t openFrame[512]; size_t openLen = 0;
            if (meshPeerOpen(&node, rx.frame + 10, now, openFrame, &openLen))
              (void)meshTransmit(usb, openFrame, openLen, channel, 18, false);
          }
        }
        continue;
      }
      if (rx.frame[0] == 0xd0 && mpduLen >= 26) {
        if (rx.frame[24] == MESH_CAT_SELF_PROTECTED) {
          struct MeshMpmFrame mpm;
          if (meshParseMpm(rx.frame, mpduLen, &mpm)) {
            mpmRx++;
            uint8_t r1[512], r2[512]; size_t r1Len = 0, r2Len = 0;
            struct MeshPerr perr;
            unsigned cnt = meshPeerHandleMpm(&node, &mpm, now, r1, &r1Len, r2, &r2Len, &perr);
            if (cnt >= 1 && r1Len) (void)meshTransmit(usb, r1, r1Len, channel, 18, false);
            if (cnt >= 2 && r2Len) (void)meshTransmit(usb, r2, r2Len, channel, 18, false);
            meshBroadcastPerr(usb, &node, &perr, channel);
          }
        } else if (rx.frame[24] == MESH_CAT_HWMP) {
          hwmpRx++;
          uint8_t rep[512], ra[6]; size_t repLen = 0;
          int hrc = meshHandleHwmp(&node, rx.frame, mpduLen, now, rep, &repLen, ra);
          if (hrc == 1 && repLen)
            (void)meshTransmit(usb, rep, repLen, channel, 18, is_multicast_ether_addr(ra));
          if (hrc >= 0) {
            uint8_t qtx[4096], qra[6]; size_t qtxLen = 0;
            while (meshPendingPopReady(&node, NULL, now, qtx, &qtxLen, qra))
              if (!meshTransmit(usb, qtx, qtxLen, channel, 0, false)) replies++;
          }
        }
        continue;
      }
      if (rx.frame[0] == 0x88) {
        struct MeshDataHdr dh;
        uint8_t relay[4096], ra[6]; size_t relayLen = 0;
        enum MeshDataAction act = meshProcessDataRx(&node, rx.frame, mpduLen, now,
                                                    &dh, relay, &relayLen, ra);
        if (act == MESH_DATA_DROP) continue;
        dataRx++;
        if (act == MESH_DATA_LOCAL || act == MESH_DATA_LOCAL_AND_RELAY) {
          uint8_t lrep[1600]; size_t lrepLen = 0;
          if (meshLocalReply(&node, dh.payload, dh.payloadLen, dh.sa, lrep, &lrepLen)) {
            struct MeshPath *path = meshPathFind(&node, dh.sa, now);
            uint8_t tx[4096], txRa[6]; size_t txLen = 0;
            if (!path && !memcmp(dh.sa, dh.ta, 6)) {
              txLen = meshBuildDataFrame(tx, dh.ta, node.ownMac, dh.sa, node.ownMac,
                                         meshNextSeqCtrl(&node), MESH_DEFAULT_TTL,
                                         node.meshDataSeq++, 0, NULL, NULL, lrep, lrepLen);
              if (txLen && !meshTransmit(usb, tx, txLen, channel, 0, false)) replies++;
            } else {
              enum MeshSendResult sr = meshSendOrDiscover(&node, dh.sa, node.ownMac,
                                                          lrep, lrepLen, now, tx, &txLen, txRa);
              if (sr == MESH_SEND_DATA && txLen && !meshTransmit(usb, tx, txLen, channel, 0, false))
                replies++;
              else if (sr == MESH_SEND_PREQ && txLen)
                (void)meshTransmit(usb, tx, txLen, channel, 18, true);
            }
          }
        }
        if (act == MESH_DATA_RELAY && relayLen) {
          if (!meshTransmit(usb, relay, relayLen, channel, 0, false)) relays++;
        } else if (act == MESH_DATA_LOCAL_AND_RELAY && relayLen) {
          for (unsigned i = 0; i < MESH_MAX_PEERS; i++) {
            struct MeshPeer *p = &node.peers[i];
            if (!p->inUse || p->state != MESH_PEER_ESTAB || !memcmp(p->mac, dh.ta, 6)) continue;
            memcpy(relay + 4, p->mac, 6);
            if (!meshTransmit(usb, relay, relayLen, channel, 0, false)) relays++;
          }
        }
      }
    }
  }
  result = afterCleanup(result, rxStop());
  printf("Mesh summary: peers=%u probe_replies=%u mpm_rx=%u hwmp_rx=%u data_rx=%u relays=%u replies=%u\n",
         meshActivePeerCount(&node), probes, mpmRx, hwmpRx, dataRx, relays, replies);
cleanup:
  (void)writeReg(usb, 0x550, 1, 0x10);
  (void)writeReg(usb, 0x522, 1, 0xff);
  (void)updateReg(usb, 0x102, 1, 3, 0);
  return result;
}

#endif // T2U_MESH_RADIO && !T2U_MESH_RADIO_H
