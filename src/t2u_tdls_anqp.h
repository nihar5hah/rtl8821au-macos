// 802.11u/Passpoint ANQP GAS Query, 802.11z TDLS (frames, TPK, FTIE MIC, direct CCMP),
// and offline selftests. Included by src/t2u.c in three stages:
//   default: types, pure ANQP/TDLS parsers, builders, crypto, and printers
//   T2U_TDLS_ANQP_DATA: direct ToDS=0/FromDS=0 CCMP data framing & WpaSession hooks
//   T2U_TDLS_ANQP_RADIO: anqp-scan / --anqp USB radio query helper
#if !defined(T2U_TDLS_ANQP_DATA) && !defined(T2U_TDLS_ANQP_RADIO)
#ifndef T2U_TDLS_ANQP_H
#define T2U_TDLS_ANQP_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>
#include "utils/json.h"
#include "common/ieee802_11_defs.h"
#include "crypto/crypto.h"
#include "crypto/sha256.h"
#include "crypto/aes_wrap.h"

// ---------------- 802.11u / Passpoint ANQP & GAS ----------------
// ANQP element Info IDs (LE16 on the wire inside GAS Query Response):
//   ANQP_CAPABILITY_LIST 257, ANQP_VENUE_NAME 258 (0x0102), EMERGENCY_CALL_NUMBER 259,
//   ANQP_NETWORK_AUTH_TYPE 260 (0x0104), ANQP_ROAMING_CONSORTIUM 261 (0x0105),
//   ANQP_IP_ADDR_TYPE_AVAILABILITY 262 (0x0106), ANQP_NAI_REALM 263 (0x0107),
//   ANQP_3GPP_CELLULAR_NETWORK 264 (0x0108), ANQP_DOMAIN_NAME 268 (0x010c),
//   ANQP_VENDOR_SPECIFIC 56797 (0xdddd). (Prompt values like 0x0002/0x0101 are off-by-one
//   or hex-vs-decimal slips; verified against wpa_supplicant ieee802_11_defs.h.)
// Hotspot 2.0 ANQP elements are NOT standalone numeric IDs (0x0110..0x0116 are not used):
// they ride inside ANQP_VENDOR_SPECIFIC (56797) with WFA OUI 50:6f:9a, OUI type 17 (0x11),
// then subtype (HS20_STYPE_*: Capability List 2, Operator Friendly Name 3, WAN Metrics 4,
// Connection Capability 5, NAI Home Realm Query 6, Operating Class 7; Rel 3 OSU subtypes
// not implemented by bundled wpa_supplicant are skipped cleanly), then reserved 0x00 byte.
// HS 2.0 Indication is beacon/probe-response vendor IE 221: OUI 50:6f:9a, type 16 (0x10),
// config octet (release-1 << 4, DGAF-disabled 0x01, PPS-MO-ID 0x02, ANQP-domain-id 0x04),
// optional PPS MO ID (LE16) then ANQP Domain ID (LE16); IE length octet is 5, 7, or 9.

static const char *anqpEapMethodShortName(uint8_t eapType) {
  switch (eapType) {
    case EAP_TYPE_TLS: return "tls";
    case EAP_TYPE_PEAP: return "peap";
    case EAP_TYPE_TTLS: return "ttls";
    case EAP_TYPE_FAST: return "fast";
    case EAP_TYPE_TEAP: return "teap";
    case EAP_TYPE_PWD: return "pwd";
    default: return "unknown";
  }
}

enum {
  ANQP_MAX_OIS = 8,
  ANQP_MAX_VENUES = 4,
  ANQP_MAX_AUTH_TYPES = 4,
  ANQP_MAX_REALMS = 8,
  ANQP_MAX_EAP_METHODS = 8,
  ANQP_MAX_AUTH_PARAMS = 4,
  ANQP_MAX_PLMNS = 8,
  ANQP_MAX_DOMAINS = 8,
  ANQP_MAX_CONN_CAPS = 32,
  ANQP_MAX_HS20_ITEMS = 16,
  ANQP_GAS_MAX_BUF = 4096,
  ANQP_ACCESS_NETWORK_QUERY = 0
};

struct AnqpBeaconInfo {
  bool hasInterworking, hasVenue, hasHessid;
  uint8_t accessNetworkOptions, venueGroup, venueType, hessid[6];
  bool hasAdvProto, hasAnqp, anqpPameBi;
  uint8_t anqpRespLimit;
  bool hasRoamingConsortium;
  uint8_t numAnqpOis, rcOiCount, rcOiLen[3], rcOi[3][15];
  // HS 2.0 Indication IE: vendor IE 221, WFA OUI 50:6f:9a, OUI type 0x10 (16).
  bool hasHs20Indication, hs20DgafDisabled, hs20PpsMoIdPresent, hs20DomainIdPresent;
  uint8_t hs20Release;
  uint16_t hs20PpsMoId, hs20DomainId;
};

struct GasResponse {
  uint8_t action, dialogToken, fragId;
  bool moreFrags, needComeback;
  uint16_t status, comebackDelay, queryLen;
  const uint8_t *query;
};

struct AnqpGasBuffer {
  uint8_t data[ANQP_GAS_MAX_BUF];
  size_t len;
  uint8_t nextFrag;
  bool active;
};

struct AnqpVenue {
  char lang[4];
  char name[128];
};

struct AnqpAuthType {
  uint8_t indicator;
  char url[128];
};

struct AnqpOi {
  uint8_t len, bytes[15];
};

struct AnqpAuthParam {
  uint8_t id, value; // First value octet when len >= 1; id per NAI_REALM_EAP_AUTH_*
};

struct AnqpEapMethod {
  uint8_t method, authCount;
  bool authTruncated;
  struct AnqpAuthParam auth[ANQP_MAX_AUTH_PARAMS];
};

struct AnqpRealm {
  uint8_t encoding;
  bool truncated;
  char name[128];
  uint8_t eapCount, eapMethods[ANQP_MAX_EAP_METHODS];
  struct AnqpEapMethod eaps[ANQP_MAX_EAP_METHODS]; // Auth tuples parallel to eapMethods.
};

struct AnqpConnCap {
  uint8_t proto, status; // status: 0=closed, 1=open, 2=unknown
  uint16_t port;
};

struct AnqpPlmn {
  char mcc[4];
  char mnc[4];
};

struct AnqpResult {
  bool hasVenueName, hasNetworkAuth, hasRoaming, hasIpAvail, hasNaiRealm, has3gpp, hasDomain;
  uint8_t venueGroup, venueType;
  unsigned venueCount;
  struct AnqpVenue venues[ANQP_MAX_VENUES];
  unsigned authCount;
  struct AnqpAuthType authTypes[ANQP_MAX_AUTH_TYPES];
  unsigned oiCount;
  struct AnqpOi ois[ANQP_MAX_OIS];
  uint8_t ipv4Avail, ipv6Avail;
  unsigned realmCount;
  struct AnqpRealm realms[ANQP_MAX_REALMS];
  unsigned plmnCount;
  struct AnqpPlmn plmns[ANQP_MAX_PLMNS];
  unsigned domainCount;
  bool domainTruncated[ANQP_MAX_DOMAINS];
  char domains[ANQP_MAX_DOMAINS][128];
  // Hotspot 2.0 ANQP vendor elements: ANQP_VENDOR_SPECIFIC (56797 = 0xdddd, LE16 on wire),
  // OUI 50:6f:9a, OUI type HS20_ANQP_OUI_TYPE = 17 (0x11), subtype (2/3/4/5/7), reserved=0.
  bool hs20VendorPresent;
  bool hasHs20CapabilityList;
  uint8_t hs20CapCount, hs20Caps[ANQP_MAX_HS20_ITEMS];
  bool hasOperatorFriendlyName;
  unsigned operatorCount;
  struct AnqpVenue operators[ANQP_MAX_VENUES];
  bool hasWanMetrics;
  uint8_t wanInfo, wanDownlinkLoad, wanUplinkLoad;
  uint32_t wanDownlinkSpeed, wanUplinkSpeed; // kbps
  uint16_t wanLoadDuration;                  // seconds
  bool hasConnectionCapability;
  unsigned connCapCount;
  struct AnqpConnCap connCaps[ANQP_MAX_CONN_CAPS];
  bool hasOperatingClass;
  uint8_t opClassCount, opClasses[ANQP_MAX_HS20_ITEMS];
};

static const uint16_t anqpRequestedIds[7] = {
  ANQP_VENUE_NAME,
  ANQP_NETWORK_AUTH_TYPE,
  ANQP_ROAMING_CONSORTIUM,
  ANQP_IP_ADDR_TYPE_AVAILABILITY,
  ANQP_NAI_REALM,
  ANQP_3GPP_CELLULAR_NETWORK,
  ANQP_DOMAIN_NAME
};

static bool anqpCopyStr(char *dst, size_t dstCap, const uint8_t *src, size_t srcLen) {
  bool truncated = srcLen >= dstCap;
  size_t n = truncated ? dstCap - 1 : srcLen;
  if (n) memcpy(dst, src, n);
  dst[n] = '\0';
  return truncated;
}

static int anqpParseInterworkingIe(const uint8_t *p, size_t n, struct AnqpBeaconInfo *out) {
  if (n != 1 && n != 3 && n != 7 && n != 9) return -1;
  out->hasInterworking = true;
  out->accessNetworkOptions = p[0];
  size_t off = 1;
  if (n == 3 || n == 9) {
    out->hasVenue = true;
    out->venueGroup = p[off];
    out->venueType = p[off + 1];
    off += 2;
  }
  if (n == 7 || n == 9) {
    out->hasHessid = true;
    memcpy(out->hessid, p + off, 6);
  }
  return 0;
}

static int anqpParseAdvProtoIe(const uint8_t *p, size_t n, struct AnqpBeaconInfo *out) {
  if (n < 2) return -1;
  out->hasAdvProto = true;
  for (size_t off = 0; off < n;) {
    if (n - off < 2) return -1;
    uint8_t info = p[off], protoId = p[off + 1];
    if (protoId == 221) {
      if (n - off < 4 || p[off + 2] != 221 || p[off + 3] > n - off - 4) return -1;
      off += 4u + p[off + 3];
    } else {
      if (protoId == ANQP_ACCESS_NETWORK_QUERY) {
        out->hasAnqp = true;
        out->anqpPameBi = (info & 0x80) != 0;
        out->anqpRespLimit = info & 0x7f;
      }
      off += 2;
    }
  }
  return 0;
}

static int anqpParseRoamingConsortiumIe(const uint8_t *p, size_t n, struct AnqpBeaconInfo *out) {
  if (n < 1) return -1;
  out->hasRoamingConsortium = true;
  out->numAnqpOis = p[0];
  if (n == 1) return 0;
  uint8_t oi1Len = p[1] & 0x0f, oi2Len = (uint8_t)(p[1] >> 4);
  if (oi1Len > 15 || oi2Len > 15 || 2u + oi1Len + oi2Len > n) return -1;
  size_t off = 2;
  out->rcOiCount = 0;
  if (oi1Len) {
    out->rcOiLen[out->rcOiCount] = oi1Len;
    memcpy(out->rcOi[out->rcOiCount], p + off, oi1Len);
    out->rcOiCount++;
    off += oi1Len;
  }
  if (oi2Len) {
    out->rcOiLen[out->rcOiCount] = oi2Len;
    memcpy(out->rcOi[out->rcOiCount], p + off, oi2Len);
    out->rcOiCount++;
    off += oi2Len;
  }
  size_t rem = n - off;
  if (rem > 0) {
    if (rem > 15 || out->rcOiCount >= 3) return -1;
    out->rcOiLen[out->rcOiCount] = (uint8_t)rem;
    memcpy(out->rcOi[out->rcOiCount], p + off, rem);
    out->rcOiCount++;
  }
  return 0;
}

// Parse IEs 107, 108, 111 from beacon/probe-response IE body (without FCS).
static void anqpParseBeaconIes(const uint8_t *ies, size_t len, struct AnqpBeaconInfo *out) {
  memset(out, 0, sizeof(*out));
  for (size_t p = 0; p + 2 <= len;) {
    uint8_t id = ies[p], n = ies[p + 1];
    if (n > len - p - 2) break;
    if (id == WLAN_EID_INTERWORKING) {
      struct AnqpBeaconInfo tmp = *out;
      if (!anqpParseInterworkingIe(ies + p + 2, n, &tmp)) *out = tmp;
    } else if (id == WLAN_EID_ADV_PROTO) {
      struct AnqpBeaconInfo tmp = *out;
      if (!anqpParseAdvProtoIe(ies + p + 2, n, &tmp)) *out = tmp;
    } else if (id == WLAN_EID_ROAMING_CONSORTIUM) {
      struct AnqpBeaconInfo tmp = *out;
      if (!anqpParseRoamingConsortiumIe(ies + p + 2, n, &tmp)) *out = tmp;
    }
    if (id == WLAN_EID_VENDOR_SPECIFIC && n >= 5 && n <= 9 &&
        ies[p + 2] == 0x50 && ies[p + 3] == 0x6f && ies[p + 4] == 0x9a &&
        ies[p + 5] == HS20_INDICATION_OUI_TYPE) {
      uint8_t conf = ies[p + 6];
      bool dgaf = (conf & HS20_DGAF_DISABLED) != 0;
      bool pps = (conf & HS20_PPS_MO_ID_PRESENT) != 0;
      bool domId = (conf & HS20_ANQP_DOMAIN_ID_PRESENT) != 0;
      size_t need = (pps ? 2u : 0u) + (domId ? 2u : 0u);
      if (need == n - 5u) {
        size_t q = p + 7;
        out->hasHs20Indication = true;
        out->hs20Release = (uint8_t)(((conf >> 4) & 0x0f) + 1u);
        out->hs20DgafDisabled = dgaf;
        out->hs20PpsMoIdPresent = pps;
        out->hs20DomainIdPresent = domId;
        out->hs20PpsMoId = pps ? WPA_GET_LE16(ies + q) : 0;
        q += pps ? 2u : 0u;
        out->hs20DomainId = domId ? WPA_GET_LE16(ies + q) : 0;
      }
    }
    p += 2u + n;
  }
}

// Build GAS Initial Request (Public Action Cat 4, Action 10) requesting the 7 base ANQP
// elements plus (optionally) the WFA HS 2.0 ANQP Query List for subtypes 2, 3, 4, 5, 7.
static size_t anqpBuildGasInitialReqEx(const uint8_t own[6], const uint8_t bssid[6],
                                       uint8_t dialogToken, bool includeHs20,
                                       uint8_t *out, size_t cap) {
  const size_t queryListLen = sizeof(anqpRequestedIds); // 14 bytes (7 x LE16)
  const uint8_t hsVendorQuery[] = { // ANQP_VENDOR_SPECIFIC TLV body:
    0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_QUERY_LIST, 0x00,
    HS20_STYPE_CAPABILITY_LIST, HS20_STYPE_OPERATOR_FRIENDLY_NAME,
    HS20_STYPE_WAN_METRICS, HS20_STYPE_CONNECTION_CAPABILITY, HS20_STYPE_OPERATING_CLASS
  };
  const size_t hsLen = includeHs20 ? 4u + sizeof(hsVendorQuery) : 0u;
  const size_t queryReqLen = 4u + queryListLen + hsLen;
  const size_t total = 24u + 3u + 4u + 2u + queryReqLen;
  if (!own || !bssid || !out || cap < total || queryReqLen > 65535) return 0;
  memset(out, 0, total);
  out[0] = 0xd0;
  memcpy(out + 4, bssid, 6);
  memcpy(out + 10, own, 6);
  memcpy(out + 16, bssid, 6);
  out[24] = WLAN_ACTION_PUBLIC;
  out[25] = WLAN_PA_GAS_INITIAL_REQ;
  out[26] = dialogToken;
  out[27] = WLAN_EID_ADV_PROTO;
  out[28] = 2;
  out[29] = 0x00;
  out[30] = ANQP_ACCESS_NETWORK_QUERY;
  WPA_PUT_LE16(out + 31, (uint16_t)queryReqLen);
  WPA_PUT_LE16(out + 33, ANQP_QUERY_LIST);
  WPA_PUT_LE16(out + 35, (uint16_t)queryListLen);
  for (size_t i = 0; i < 7; i++)
    WPA_PUT_LE16(out + 37 + i * 2, anqpRequestedIds[i]);
  if (includeHs20) {
    size_t p = 37u + queryListLen;
    WPA_PUT_LE16(out + p, ANQP_VENDOR_SPECIFIC);
    WPA_PUT_LE16(out + p + 2, (uint16_t)sizeof(hsVendorQuery));
    memcpy(out + p + 4, hsVendorQuery, sizeof(hsVendorQuery));
  }
  return total;
}

static size_t anqpBuildGasInitialReq(const uint8_t own[6], const uint8_t bssid[6],
                                     uint8_t dialogToken, uint8_t *out, size_t cap) {
  return anqpBuildGasInitialReqEx(own, bssid, dialogToken, false, out, cap);
}

// Build GAS Comeback Request (Public Action Cat 4, Action 12).
static size_t anqpBuildGasComebackReq(const uint8_t own[6], const uint8_t bssid[6],
                                      uint8_t dialogToken, uint8_t *out, size_t cap) {
  const size_t total = 27u;
  if (!own || !bssid || !out || cap < total) return 0;
  memset(out, 0, total);
  out[0] = 0xd0;
  memcpy(out + 4, bssid, 6);
  memcpy(out + 10, own, 6);
  memcpy(out + 16, bssid, 6);
  out[24] = WLAN_ACTION_PUBLIC;
  out[25] = WLAN_PA_GAS_COMEBACK_REQ;
  out[26] = dialogToken;
  return total;
}

// Parse GAS Initial Response (Action 11) or GAS Comeback Response (Action 13) with 4-byte FCS.
static int anqpParseGasResponse(const uint8_t *frame, size_t lenWithFcs,
                                const uint8_t own[6], const uint8_t bssid[6],
                                uint8_t dialogToken, bool checkFcs,
                                struct GasResponse *out) {
  if (!frame || !own || !bssid || !out || lenWithFcs < 24u + 13u + 4u) return -1;
  if (frame[0] != 0xd0 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return -1;
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 10, bssid, 6) || memcmp(frame + 16, bssid, 6))
    return -1;
  size_t end = lenWithFcs - 4u;
  if (checkFcs && (uint32_t)crc32(0, frame, (uInt)end) != WPA_GET_LE32(frame + end))
    return -1;
  if (frame[24] != WLAN_ACTION_PUBLIC || frame[26] != dialogToken) return -1;
  uint8_t action = frame[25];
  memset(out, 0, sizeof(*out));
  out->action = action;
  out->dialogToken = dialogToken;
  size_t off = 27;
  if (action == WLAN_PA_GAS_INITIAL_RESP) {
    if (end - off < 10) return -1;
    out->status = WPA_GET_LE16(frame + off); off += 2;
    out->comebackDelay = WPA_GET_LE16(frame + off); off += 2;
  } else if (action == WLAN_PA_GAS_COMEBACK_RESP) {
    if (end - off < 11) return -1;
    out->status = WPA_GET_LE16(frame + off); off += 2;
    uint8_t frag = frame[off++];
    out->fragId = frag & 0x7f;
    out->moreFrags = (frag & 0x80) != 0;
    out->comebackDelay = WPA_GET_LE16(frame + off); off += 2;
  } else {
    return -1;
  }
  if (frame[off] != WLAN_EID_ADV_PROTO || frame[off + 1] != 2 ||
      frame[off + 3] != ANQP_ACCESS_NETWORK_QUERY)
    return -1;
  off += 4;
  out->queryLen = WPA_GET_LE16(frame + off); off += 2;
  if (out->queryLen > end - off) return -1;
  out->query = frame + off;
  out->needComeback = ((action == WLAN_PA_GAS_INITIAL_RESP ||
                        action == WLAN_PA_GAS_COMEBACK_RESP) &&
                       out->comebackDelay > 0 && out->queryLen == 0);
  return 0;
}

static int anqpGasBufferAppend(struct AnqpGasBuffer *buf, const struct GasResponse *resp) {
  if (!buf || !resp || (resp->queryLen && !resp->query)) return -1;
  if (resp->action == WLAN_PA_GAS_COMEBACK_RESP) {
    if (buf->nextFrag >= 127 || resp->fragId != buf->nextFrag) return -1;
    buf->nextFrag++;
  }
  if (resp->queryLen > sizeof(buf->data) - buf->len) return -1;
  if (resp->queryLen) memcpy(buf->data + buf->len, resp->query, resp->queryLen);
  buf->len += resp->queryLen;
  buf->active = true;
  return 0;
}

static int anqpDecodeVenueName(const uint8_t *p, size_t n, struct AnqpResult *out) {
  if (n < 2) return -1;
  out->hasVenueName = true;
  out->venueGroup = p[0];
  out->venueType = p[1];
  for (size_t off = 2; off < n;) {
    uint8_t dlen = p[off++];
    if (dlen < 3 || dlen > n - off) return -1;
    if (out->venueCount < ANQP_MAX_VENUES) {
      struct AnqpVenue *v = &out->venues[out->venueCount++];
      size_t l = 3;
      while (l > 0 && (p[off + l - 1] == ' ' || p[off + l - 1] == '\0')) l--;
      anqpCopyStr(v->lang, sizeof(v->lang), p + off, l);
      anqpCopyStr(v->name, sizeof(v->name), p + off + 3, dlen - 3u);
    }
    off += dlen;
  }
  return 0;
}

static int anqpDecodeNetworkAuth(const uint8_t *p, size_t n, struct AnqpResult *out) {
  out->hasNetworkAuth = true;
  for (size_t off = 0; off < n;) {
    if (n - off < 3) return -1;
    uint8_t ind = p[off];
    uint16_t urlLen = WPA_GET_LE16(p + off + 1);
    off += 3;
    if (urlLen > n - off) return -1;
    if (out->authCount < ANQP_MAX_AUTH_TYPES) {
      struct AnqpAuthType *a = &out->authTypes[out->authCount++];
      a->indicator = ind;
      anqpCopyStr(a->url, sizeof(a->url), p + off, urlLen);
    }
    off += urlLen;
  }
  return 0;
}

static int anqpDecodeRoaming(const uint8_t *p, size_t n, struct AnqpResult *out) {
  out->hasRoaming = true;
  for (size_t off = 0; off < n;) {
    uint8_t oiLen = p[off++];
    if (oiLen == 0 || oiLen > 15 || oiLen > n - off) return -1;
    if (out->oiCount < ANQP_MAX_OIS) {
      struct AnqpOi *oi = &out->ois[out->oiCount++];
      oi->len = oiLen;
      memcpy(oi->bytes, p + off, oiLen);
    }
    off += oiLen;
  }
  return 0;
}

static int anqpDecodeIpAvail(const uint8_t *p, size_t n, struct AnqpResult *out) {
  if (n < 1) return -1;
  out->hasIpAvail = true;
  out->ipv6Avail = p[0] & 0x03;
  out->ipv4Avail = (uint8_t)((p[0] >> 2) & 0x3f);
  return 0;
}

static int anqpDecodeNaiRealm(const uint8_t *p, size_t n, struct AnqpResult *out) {
  if (n < 2) return -1;
  out->hasNaiRealm = true;
  uint16_t count = WPA_GET_LE16(p);
  size_t off = 2;
  for (uint16_t i = 0; i < count; i++) {
    if (n - off < 4) return -1;
    uint16_t dlen = WPA_GET_LE16(p + off); off += 2;
    if (dlen < 3 || dlen > n - off) return -1;
    size_t fEnd = off + dlen;
    uint8_t encoding = p[off++];
    uint8_t rlen = p[off++];
    if (rlen > fEnd - off) return -1;
    struct AnqpRealm *r = out->realmCount < ANQP_MAX_REALMS ? &out->realms[out->realmCount++] : NULL;
    if (r) {
      r->encoding = encoding;
      r->truncated = anqpCopyStr(r->name, sizeof(r->name), p + off, rlen);
      r->eapCount = 0;
    }
    off += rlen;
    if (off >= fEnd) return -1;
    uint8_t eapCount = p[off++];
    for (uint8_t e = 0; e < eapCount; e++) {
      if (fEnd - off < 3) return -1;
      uint8_t elen = p[off++];
      if (elen < 2 || elen > fEnd - off) return -1;
      size_t eEnd = off + elen;
      uint8_t method = p[off++];
      uint8_t authCount = p[off++];
      struct AnqpEapMethod *em = NULL;
      if (r && r->eapCount < ANQP_MAX_EAP_METHODS) {
        r->eapMethods[r->eapCount++] = method;
        em = &r->eaps[r->eapCount - 1];
        memset(em, 0, sizeof(*em));
        em->method = method;
      }
      for (uint8_t a = 0; a < authCount; a++) {
        if (eEnd - off < 2) return -1;
        uint8_t aid = p[off], alen = p[off + 1];
        if (2u + alen > eEnd - off) return -1;
        if (em) {
          if (em->authCount < ANQP_MAX_AUTH_PARAMS) {
            struct AnqpAuthParam *ap = &em->auth[em->authCount++];
            ap->id = aid;
            ap->value = alen ? p[off + 2] : 0;
          } else {
            em->authTruncated = true;
          }
        }
        off += 2u + alen;
      }
      off = eEnd;
    }
    off = fEnd;
  }
  return 0;
}

static bool anqpBcdDigit(uint8_t v, char *ch) {
  if (v > 9) return false;
  *ch = (char)('0' + v);
  return true;
}

static int anqpDecode3gpp(const uint8_t *p, size_t n, struct AnqpResult *out) {
  if (n < 2) return -1;
  uint8_t udhl = p[1];
  if (udhl > n - 2) return -1;
  out->has3gpp = true;
  size_t off = 2, end = 2u + udhl;
  while (off + 2 <= end) {
    uint8_t iei = p[off], ielen = p[off + 1];
    off += 2;
    if (ielen > end - off) return -1;
    if (iei == 0 && ielen >= 1) {
      uint8_t numPlmns = p[off];
      if (1u + (size_t)numPlmns * 3u > ielen) return -1;
      for (uint8_t i = 0; i < numPlmns; i++) {
        const uint8_t *b = p + off + 1 + i * 3;
        char c0, c1, c2, m0, m1, m2;
        if (!anqpBcdDigit(b[0] & 0x0f, &c0) || !anqpBcdDigit(b[0] >> 4, &c1) ||
            !anqpBcdDigit(b[1] & 0x0f, &c2) || !anqpBcdDigit(b[2] & 0x0f, &m0) ||
            !anqpBcdDigit(b[2] >> 4, &m1))
          return -1;
        uint8_t hi = (uint8_t)(b[1] >> 4);
        if (hi != 0x0f && !anqpBcdDigit(hi, &m2)) return -1;
        if (out->plmnCount < ANQP_MAX_PLMNS) {
          struct AnqpPlmn *pl = &out->plmns[out->plmnCount++];
          pl->mcc[0] = c0; pl->mcc[1] = c1; pl->mcc[2] = c2; pl->mcc[3] = '\0';
          pl->mnc[0] = m0; pl->mnc[1] = m1;
          if (hi == 0x0f) { pl->mnc[2] = '\0'; }
          else { pl->mnc[2] = m2; pl->mnc[3] = '\0'; }
        }
      }
    }
    off += ielen;
  }
  return 0;
}

static int anqpDecodeDomain(const uint8_t *p, size_t n, struct AnqpResult *out) {
  out->hasDomain = true;
  for (size_t off = 0; off < n;) {
    uint8_t dlen = p[off++];
    if (dlen > n - off) return -1;
    if (out->domainCount < ANQP_MAX_DOMAINS) {
      unsigned idx = out->domainCount++;
      out->domainTruncated[idx] = anqpCopyStr(out->domains[idx], sizeof(out->domains[0]), p + off, dlen);
    }
    off += dlen;
  }
  return 0;
}

// Decode HS 2.0 ANQP vendor element body: subtype (1B), reserved (1B), payload.
// Verified against hostapd gas_serv.c anqp_add_{operator_friendly_name,wan_metrics,
// connection_capability,operating_class}: all append subtype, reserved=0x00 after OUI/type.
static int anqpDecodeHs20Vendor(const uint8_t *p, size_t n, struct AnqpResult *out) {
  if (!p || !out || n < 2) return -1;
  uint8_t subtype = p[0];
  const uint8_t *b = p + 2;
  size_t bn = n - 2;
  out->hs20VendorPresent = true;
  switch (subtype) {
    case HS20_STYPE_CAPABILITY_LIST: {
      // Hostapd emits 1-byte subtype values; cap to ANQP_MAX_HS20_ITEMS without failing on extras.
      out->hasHs20CapabilityList = true;
      uint8_t cnt = 0;
      for (size_t i = 0; i < bn && cnt < ANQP_MAX_HS20_ITEMS; i++) out->hs20Caps[cnt++] = b[i];
      out->hs20CapCount = cnt;
      return 0;
    }
    case HS20_STYPE_OPERATOR_FRIENDLY_NAME: {
      // Venue-Name-style tuple list: dlen (1B) >= 3, ISO-639 3B lang, name bytes.
      out->hasOperatorFriendlyName = true;
      for (size_t off = 0; off < bn;) {
        uint8_t dlen = b[off++];
        if (dlen < 3 || dlen > bn - off) return -1;
        if (out->operatorCount < ANQP_MAX_VENUES) {
          struct AnqpVenue *v = &out->operators[out->operatorCount++];
          size_t l = 3;
          while (l > 0 && (b[off + l - 1] == ' ' || b[off + l - 1] == '\0')) l--;
          anqpCopyStr(v->lang, sizeof(v->lang), b + off, l);
          anqpCopyStr(v->name, sizeof(v->name), b + off + 3, dlen - 3u);
        }
        off += dlen;
      }
      return 0;
    }
    case HS20_STYPE_WAN_METRICS:
      // 13 bytes: wan_info(1) dl_speed LE32 kbps(4) ul_speed LE32 kbps(4) dl_load(1) ul_load(1) lmd LE16 s(2).
      if (bn != 13) return -1;
      out->hasWanMetrics = true;
      out->wanInfo = b[0];
      out->wanDownlinkSpeed = WPA_GET_LE32(b + 1);
      out->wanUplinkSpeed = WPA_GET_LE32(b + 5);
      out->wanDownlinkLoad = b[9];
      out->wanUplinkLoad = b[10];
      out->wanLoadDuration = WPA_GET_LE16(b + 11);
      return 0;
    case HS20_STYPE_CONNECTION_CAPABILITY: {
      // Tuples of proto (1B, IP protocol number), port LE16 (2B), status (1B: 0=closed, 1=open, 2=unknown).
      out->hasConnectionCapability = true;
      for (size_t off = 0; off < bn; off += 4) {
        if (bn - off < 4 || b[off + 3] > 2) return -1;
        if (out->connCapCount < ANQP_MAX_CONN_CAPS) {
          struct AnqpConnCap *c = &out->connCaps[out->connCapCount++];
          c->proto = b[off];
          c->port = WPA_GET_LE16(b + off + 1);
          c->status = b[off + 3];
        }
      }
      return 0;
    }
    case HS20_STYPE_OPERATING_CLASS: {
      if (!bn) return -1;
      out->hasOperatingClass = true;
      uint8_t cnt = 0;
      for (size_t i = 0; i < bn && cnt < ANQP_MAX_HS20_ITEMS; i++) out->opClasses[cnt++] = b[i];
      out->opClassCount = cnt;
      return 0;
    }
    default:
      // Other HS 2.0 subtypes (Query List, NAI Home Realm Query, OSU/Icon R3 subtypes) ignored safely.
      return 0;
  }
}

static int anqpDecodePayload(const uint8_t *data, size_t len, struct AnqpResult *out) {
  if (!out || (len && !data)) return -1;
  memset(out, 0, sizeof(*out));
  for (size_t off = 0; off < len;) {
    if (len - off < 4) return -1;
    uint16_t infoId = WPA_GET_LE16(data + off);
    uint16_t elemLen = WPA_GET_LE16(data + off + 2);
    off += 4;
    if (elemLen > len - off) return -1;
    const uint8_t *body = data + off;
    int r = 0;
    switch (infoId) {
      case ANQP_VENUE_NAME: r = anqpDecodeVenueName(body, elemLen, out); break;
      case ANQP_NETWORK_AUTH_TYPE: r = anqpDecodeNetworkAuth(body, elemLen, out); break;
      case ANQP_ROAMING_CONSORTIUM: r = anqpDecodeRoaming(body, elemLen, out); break;
      case ANQP_IP_ADDR_TYPE_AVAILABILITY: r = anqpDecodeIpAvail(body, elemLen, out); break;
      case ANQP_NAI_REALM: r = anqpDecodeNaiRealm(body, elemLen, out); break;
      case ANQP_3GPP_CELLULAR_NETWORK: r = anqpDecode3gpp(body, elemLen, out); break;
      case ANQP_DOMAIN_NAME: r = anqpDecodeDomain(body, elemLen, out); break;
      case ANQP_VENDOR_SPECIFIC: // 56797 (0xdddd); body starts with 24-bit BE OUI + OUI type.
        if (elemLen < 3) { r = -1; break; }
        if (WPA_GET_BE24(body) == OUI_WFA && elemLen >= 4 &&
            body[3] == HS20_ANQP_OUI_TYPE)
          r = anqpDecodeHs20Vendor(body + 4, elemLen - 4, out);
        break;
      default: break; // Skip unrecognized/vendor elements cleanly.
    }
    if (r) return -1;
    off += elemLen;
  }
  return 0;
}

static const char *anqpIpv4Name(uint8_t v) {
  switch (v) {
    case 0: return "not_available";
    case 1: return "public";
    case 2: return "port_restricted";
    case 3: return "single_nat";
    case 4: return "double_nat";
    case 5: return "port_restricted_single_nat";
    case 6: return "port_restricted_double_nat";
    case 7: return "unknown";
    default: return "reserved";
  }
}

static const char *anqpIpv6Name(uint8_t v) {
  switch (v) {
    case 0: return "not_available";
    case 1: return "available";
    case 2: return "unknown";
    default: return "reserved";
  }
}

static const char *anqpAuthTypeName(uint8_t v) {
  switch (v) {
    case 0: return "terms_acceptance";
    case 1: return "online_enrollment";
    case 2: return "http_https_redirect";
    case 3: return "dns_redirect";
    default: return "reserved";
  }
}

static void anqpPrintOiHex(const uint8_t *oi, uint8_t len) {
  for (uint8_t i = 0; i < len; i++) printf("%02x", oi[i]);
}

static void anqpPrintSanitized(const char *s) {
  if (!s) return;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++)
    putchar((*p >= 0x20 && *p < 0x7f) ? *p : '?');
}

static unsigned char anqpToLower(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool anqpValidRealmArg(const char *s) {
  if (!s || !*s) return false;
  size_t len = strlen(s);
  if (len > 127 || s[0] == '.' || s[len - 1] == '.') return false;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c <= 0x20 || c >= 0x7f || c == ';') return false;
  }
  return true;
}

// Case-insensitive exact or subdomain match against a single domain/realm label string.
static bool anqpSingleRealmMatches(const char *cand, size_t candLen, const char *target) {
  size_t tLen = strlen(target);
  if (!candLen || !tLen || candLen < tLen) return false;
  if (candLen > tLen && cand[candLen - tLen - 1] != '.') return false;
  size_t off = candLen - tLen;
  for (size_t i = 0; i < tLen; i++)
    if (anqpToLower((unsigned char)cand[off + i]) != anqpToLower((unsigned char)target[i]))
      return false;
  return true;
}

// Supports semicolon-delimited NAI Realm lists (RFC 7542 / Hotspot 2.0).
static bool anqpRealmListMatches(const char *list, const char *target) {
  if (!list || !*list || !target || !*target) return false;
  const char *p = list;
  while (*p) {
    const char *sep = strchr(p, ';');
    size_t len = sep ? (size_t)(sep - p) : strlen(p);
    if (anqpSingleRealmMatches(p, len, target)) return true;
    if (!sep) break;
    p = sep + 1;
  }
  return false;
}

struct AnqpPasspointMatch {
  bool realmMatch;
  bool roamingOiPresent;
  bool matched;
};

static struct AnqpPasspointMatch anqpMatchPasspoint(const struct AnqpBeaconInfo *bi,
                                                    const struct AnqpResult *r,
                                                    const char *realm) {
  struct AnqpPasspointMatch m = {0};
  m.roamingOiPresent = (r && r->oiCount > 0) || (bi && bi->rcOiCount > 0);
  if (!realm || !*realm || !r) return m;
  for (unsigned i = 0; i < r->domainCount && !m.realmMatch; i++)
    if (!r->domainTruncated[i] &&
        anqpSingleRealmMatches(r->domains[i], strlen(r->domains[i]), realm))
      m.realmMatch = true;
  for (unsigned i = 0; i < r->realmCount && !m.realmMatch; i++)
    if (!r->realms[i].truncated &&
        anqpRealmListMatches(r->realms[i].name, realm))
      m.realmMatch = true;
  m.matched = m.realmMatch;
  return m;
}

static void anqpPrintSummary(const uint8_t bssid[6], const struct AnqpBeaconInfo *bi,
                             const struct AnqpResult *r, const char *passpointRealm) {
  printf("anqp bssid=%02x:%02x:%02x:%02x:%02x:%02x", bssid[0], bssid[1], bssid[2],
         bssid[3], bssid[4], bssid[5]);
  if (bi && bi->hasInterworking) {
    printf(" interworking=type:%u internet:%u asra:%u esr:%u uesa:%u",
           bi->accessNetworkOptions & 0x0f, (bi->accessNetworkOptions >> 4) & 1,
           (bi->accessNetworkOptions >> 5) & 1, (bi->accessNetworkOptions >> 6) & 1,
           (bi->accessNetworkOptions >> 7) & 1);
    if (bi->hasHessid)
      printf(" hessid=%02x:%02x:%02x:%02x:%02x:%02x", bi->hessid[0], bi->hessid[1],
             bi->hessid[2], bi->hessid[3], bi->hessid[4], bi->hessid[5]);
  }
  if (bi && bi->hasAdvProto) printf(" anqp=%s", bi->hasAnqp ? "yes" : "no");
  if (bi && bi->hasRoamingConsortium) {
    printf(" beacon_ois=%u", bi->numAnqpOis);
    for (unsigned i = 0; i < bi->rcOiCount; i++) {
      putchar(i ? ',' : ':');
      anqpPrintOiHex(bi->rcOi[i], bi->rcOiLen[i]);
    }
  }
  if (passpointRealm && *passpointRealm) {
    struct AnqpPasspointMatch pm = anqpMatchPasspoint(bi, r, passpointRealm);
    printf(" passpoint_match=%s roaming_oi=%s", pm.matched ? "true" : "false",
           pm.roamingOiPresent ? "yes" : "no");
  }
  putchar('\n');
  if (!r) return;
  if (r->hasVenueName) {
    printf("  venue group=%u type=%u", r->venueGroup, r->venueType);
    for (unsigned i = 0; i < r->venueCount; i++) {
      fputs(" [", stdout); anqpPrintSanitized(r->venues[i].lang);
      fputs("]=\"", stdout); anqpPrintSanitized(r->venues[i].name);
      putchar('"');
    }
    putchar('\n');
  }
  if (r->hasNetworkAuth) {
    for (unsigned i = 0; i < r->authCount; i++) {
      printf("  auth type=%s url=\"", anqpAuthTypeName(r->authTypes[i].indicator));
      anqpPrintSanitized(r->authTypes[i].url);
      puts("\"");
    }
  }
  if (r->hasRoaming && r->oiCount) {
    fputs("  roaming_consortium=", stdout);
    for (unsigned i = 0; i < r->oiCount; i++) {
      if (i) putchar(',');
      anqpPrintOiHex(r->ois[i].bytes, r->ois[i].len);
    }
    putchar('\n');
  }
  if (r->hasIpAvail)
    printf("  ip_availability ipv4=%s ipv6=%s\n", anqpIpv4Name(r->ipv4Avail), anqpIpv6Name(r->ipv6Avail));
  if (r->hasNaiRealm && r->realmCount) {
    for (unsigned i = 0; i < r->realmCount; i++) {
      fputs("  nai_realm=\"", stdout);
      anqpPrintSanitized(r->realms[i].name);
      fputs("\" eap=", stdout);
      for (unsigned e = 0; e < r->realms[i].eapCount; e++)
        printf("%s%u", e ? "," : "", r->realms[i].eapMethods[e]);
      putchar('\n');
    }
  }
  if (r->has3gpp && r->plmnCount) {
    fputs("  3gpp_plmns=", stdout);
    for (unsigned i = 0; i < r->plmnCount; i++) {
      if (i) putchar(',');
      anqpPrintSanitized(r->plmns[i].mcc);
      putchar('-');
      anqpPrintSanitized(r->plmns[i].mnc);
    }
    putchar('\n');
  }
  if (r->hasDomain && r->domainCount) {
    fputs("  domains=", stdout);
    for (unsigned i = 0; i < r->domainCount; i++) {
      if (i) putchar(',');
      anqpPrintSanitized(r->domains[i]);
    }
    putchar('\n');
  }
  if (r->hasOperatorFriendlyName) {
    fputs("  operator_friendly_name=", stdout);
    if (r->operatorCount) {
      fputs("\"", stdout); anqpPrintSanitized(r->operators[0].name); putchar('"');
      for (unsigned i = 1; i < r->operatorCount; i++) {
        fputs(",\"", stdout); anqpPrintSanitized(r->operators[i].name); putchar('"');
      }
    }
    putchar('\n');
  }
  if (r->hasWanMetrics) {
    printf("  wan_metrics wan_info=0x%02x dl_kbps=%u ul_kbps=%u dl_load=%u ul_load=%u lmd_s=%u at_capacity=%s\n",
           r->wanInfo, r->wanDownlinkSpeed, r->wanUplinkSpeed, r->wanDownlinkLoad,
           r->wanUplinkLoad, r->wanLoadDuration, (r->wanInfo & 0x08) ? "true" : "false");
  }
  if (r->hasConnectionCapability) {
    fputs("  connection_capability=", stdout);
    for (unsigned i = 0; i < r->connCapCount; i++) {
      printf("%s%u/%u:%s", i ? "," : "", r->connCaps[i].proto, r->connCaps[i].port,
             r->connCaps[i].status == 1 ? "open" : r->connCaps[i].status == 0 ? "closed" : "unknown");
    }
    putchar('\n');
  }
  if (r->hasOperatingClass) {
    fputs("  operating_class=", stdout);
    for (unsigned i = 0; i < r->opClassCount; i++) printf("%s%u", i ? "," : "", r->opClasses[i]);
    putchar('\n');
  }
}

static void anqpAuthKeyName(uint8_t method, char out[32]) {
  const char *shortName = anqpEapMethodShortName(method);
  // Multiple unsupported EAP methods all share the "unknown" label; key them by ID
  // so the "auth" JSON object never carries duplicate keys.
  if (!strcmp(shortName, "unknown")) snprintf(out, 32, "eap_%u", method);
  else snprintf(out, 32, "%s", shortName);
}

static void anqpPrintJson(const uint8_t bssid[6], const struct AnqpBeaconInfo *bi,
                          const struct AnqpResult *r, const char *passpointRealm) {
  printf("{\"type\":\"anqp\",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\"",
         bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
  printf(",\"interworking\":%s,\"anqp_advertised\":%s",
         (bi && bi->hasInterworking) ? "true" : "false",
         (bi && bi->hasAnqp) ? "true" : "false");
  if (bi && bi->hasInterworking)
    printf(",\"access_network_type\":%u,\"internet\":%s",
           bi->accessNetworkOptions & 0x0f, (bi->accessNetworkOptions & 0x10) ? "true" : "false");
  fputs(",\"venues\":[", stdout);
  if (r) for (unsigned i = 0; i < r->venueCount; i++) {
    if (i) putchar(',');
    fputs("{\"lang\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->venues[i].lang, strlen(r->venues[i].lang));
    fputs(",\"name\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->venues[i].name, strlen(r->venues[i].name));
    putchar('}');
  }
  fputs("],\"network_auth\":[", stdout);
  if (r) for (unsigned i = 0; i < r->authCount; i++) {
    if (i) putchar(',');
    printf("{\"type\":\"%s\",\"url\":", anqpAuthTypeName(r->authTypes[i].indicator));
    jsonPrintEscaped((const uint8_t *)r->authTypes[i].url, strlen(r->authTypes[i].url));
    putchar('}');
  }
  fputs("],\"roaming_consortium\":[", stdout);
  if (r) for (unsigned i = 0; i < r->oiCount; i++) {
    if (i) putchar(',');
    putchar('"'); anqpPrintOiHex(r->ois[i].bytes, r->ois[i].len); putchar('"');
  }
  putchar(']');
  if (r && r->hasIpAvail)
    printf(",\"ipv4\":\"%s\",\"ipv6\":\"%s\"", anqpIpv4Name(r->ipv4Avail), anqpIpv6Name(r->ipv6Avail));
  fputs(",\"nai_realms\":[", stdout);
  if (r) for (unsigned i = 0; i < r->realmCount; i++) {
    if (i) putchar(',');
    fputs("{\"realm\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->realms[i].name, strlen(r->realms[i].name));
    fputs(",\"eap_methods\":[", stdout);
    for (unsigned e = 0; e < r->realms[i].eapCount; e++)
      printf("%s%u", e ? "," : "", r->realms[i].eapMethods[e]);
    fputs("]}", stdout);
  }
  fputs("],\"plmns\":[", stdout);
  if (r) for (unsigned i = 0; i < r->plmnCount; i++) {
    if (i) putchar(',');
    printf("\"%s-%s\"", r->plmns[i].mcc, r->plmns[i].mnc);
  }
  fputs("],\"domains\":[", stdout);
  if (r) for (unsigned i = 0; i < r->domainCount; i++) {
    if (i) putchar(',');
    jsonPrintEscaped((const uint8_t *)r->domains[i], strlen(r->domains[i]));
  }
  putchar(']');
  if (passpointRealm && *passpointRealm) {
    struct AnqpPasspointMatch pm = anqpMatchPasspoint(bi, r, passpointRealm);
    printf(",\"passpoint_match\":%s,\"roaming_oi_present\":%s",
           pm.matched ? "true" : "false", pm.roamingOiPresent ? "true" : "false");
  }
  if (r && r->venueCount) {
    fputs(",\"venue_name\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->venues[0].name, strlen(r->venues[0].name));
  }
  if (r && r->domainCount) {
    fputs(",\"domain_name\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->domains[0], strlen(r->domains[0]));
  }
  if (bi && bi->hasHs20Indication) {
    printf(",\"hs20_indication\":{\"release\":%u,\"dgaf_disabled\":%s,\"pps_mo_id_present\":%s,\"domain_id_present\":%s",
           bi->hs20Release, bi->hs20DgafDisabled ? "true" : "false",
           bi->hs20PpsMoIdPresent ? "true" : "false", bi->hs20DomainIdPresent ? "true" : "false");
    if (bi->hs20PpsMoIdPresent) printf(",\"pps_mo_id\":%u", bi->hs20PpsMoId);
    if (bi->hs20DomainIdPresent) printf(",\"anqp_domain_id\":%u", bi->hs20DomainId);
    putchar('}');
  }
  // Structured Passpoint / Hotspot 2.0 object (string EAP names + auth tuples + HS 2.0 vendor ANQP).
  fputs(",\"anqp\":{\"nai_realms\":[", stdout);
  if (r) for (unsigned i = 0; i < r->realmCount; i++) {
    if (i) putchar(',');
    fputs("{\"realm\":", stdout);
    jsonPrintEscaped((const uint8_t *)r->realms[i].name, strlen(r->realms[i].name));
    printf(",\"encoding\":%u,\"eap_methods\":[", r->realms[i].encoding);
    for (unsigned e = 0; e < r->realms[i].eapCount; e++) {
      if (e) putchar(',');
      fputs("\"", stdout); fputs(anqpEapMethodShortName(r->realms[i].eapMethods[e]), stdout); fputs("\"", stdout);
    }
    fputs("],\"eap_method_ids\":[", stdout);
    for (unsigned e = 0; e < r->realms[i].eapCount; e++) {
      if (e) putchar(',');
      printf("%u", r->realms[i].eapMethods[e]);
    }
    fputs("],\"auth\":{", stdout);
    bool firstAuth = true;
    for (unsigned e = 0; e < r->realms[i].eapCount; e++) {
      const struct AnqpEapMethod *em = &r->realms[i].eaps[e];
      uint8_t method = r->realms[i].eapMethods[e];
      char key[32], priorKey[32];
      anqpAuthKeyName(method, key);
      bool dupKey = false;
      for (unsigned j = 0; j < e; j++) {
        anqpAuthKeyName(r->realms[i].eapMethods[j], priorKey);
        if (!strcmp(key, priorKey)) { dupKey = true; break; }
      }
      if (dupKey) continue;
      if (!firstAuth) putchar(',');
      firstAuth = false;
      unsigned authCount = (em->method == method) ? em->authCount : 0;
      jsonPrintEscaped((const uint8_t *)key, strlen(key));
      fputs(":[", stdout);
      for (unsigned a = 0; a < authCount; a++) {
        if (a) putchar(',');
        printf("{\"type\":%u,\"value\":%u}", em->auth[a].id, em->auth[a].value);
      }
      putchar(']');
    }
    fputs("}}", stdout);
  }
  fputs("],\"domains\":[", stdout);
  if (r) for (unsigned i = 0; i < r->domainCount; i++) {
    if (i) putchar(',');
    jsonPrintEscaped((const uint8_t *)r->domains[i], strlen(r->domains[i]));
  }
  fputs("],\"venue_name\":", stdout);
  if (r && r->venueCount)
    jsonPrintEscaped((const uint8_t *)r->venues[0].name, strlen(r->venues[0].name));
  else fputs("null", stdout);
  fputs(",\"operator_friendly_name\":", stdout);
  if (r && r->operatorCount)
    jsonPrintEscaped((const uint8_t *)r->operators[0].name, strlen(r->operators[0].name));
  else fputs("null", stdout);
  fputs(",\"roaming_consortium\":[", stdout);
  if (r) for (unsigned i = 0; i < r->oiCount; i++) {
    if (i) putchar(',');
    putchar('"'); anqpPrintOiHex(r->ois[i].bytes, r->ois[i].len); putchar('"');
  }
  fputs("],\"network_auth_types\":[", stdout);
  if (r) for (unsigned i = 0; i < r->authCount; i++) {
    if (i) putchar(',');
    printf("\"%s\"", anqpAuthTypeName(r->authTypes[i].indicator));
  }
  fputs("],\"wan_metrics\":", stdout);
  if (r && r->hasWanMetrics) {
    printf("{\"wan_info\":%u,\"downlink_kbps\":%u,\"uplink_kbps\":%u,\"downlink_load\":%u,\"uplink_load\":%u,\"load_duration_s\":%u,\"at_capacity\":%s}",
           r->wanInfo, r->wanDownlinkSpeed, r->wanUplinkSpeed, r->wanDownlinkLoad,
           r->wanUplinkLoad, r->wanLoadDuration, (r->wanInfo & 0x08) ? "true" : "false");
  } else fputs("null", stdout);
  fputs(",\"connection_capability\":[", stdout);
  if (r && r->hasConnectionCapability) for (unsigned i = 0; i < r->connCapCount; i++) {
    if (i) putchar(',');
    printf("{\"proto\":%u,\"port\":%u,\"status\":\"%s\"}", r->connCaps[i].proto,
           r->connCaps[i].port,
           r->connCaps[i].status == 1 ? "open" : r->connCaps[i].status == 0 ? "closed" : "unknown");
  }
  fputs("],\"operating_classes\":[", stdout);
  if (r && r->hasOperatingClass) for (unsigned i = 0; i < r->opClassCount; i++) {
    if (i) putchar(',');
    printf("%u", r->opClasses[i]);
  }
  fputs("],\"hs20_indication\":", stdout);
  if (bi && bi->hasHs20Indication) {
    printf("{\"release\":%u,\"dgaf_disabled\":%s,\"pps_mo_id_present\":%s,\"domain_id_present\":%s",
           bi->hs20Release, bi->hs20DgafDisabled ? "true" : "false",
           bi->hs20PpsMoIdPresent ? "true" : "false", bi->hs20DomainIdPresent ? "true" : "false");
    if (bi->hs20PpsMoIdPresent) printf(",\"pps_mo_id\":%u", bi->hs20PpsMoId);
    if (bi->hs20DomainIdPresent) printf(",\"anqp_domain_id\":%u", bi->hs20DomainId);
    putchar('}');
  } else fputs("null", stdout);
  fputs("}", stdout);
  fputs("}\n", stdout);
}

// ---------------- 802.11z TDLS (Tunneled Direct Link Setup) ----------------

enum {
  TDLS_RFTYPE = 2,
  TDLS_CAT_ACTION = 12,
  TDLS_MIC_LEN = 16,
  TDLS_DEFAULT_LIFETIME_SEC = 43200,
  TDLS_MAX_IE_LEN = 80
};

static const uint8_t tdlsSnapHdr[8] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x89, 0x0d};

enum TdlsState {
  TDLS_IDLE = 0,
  TDLS_SETUP_SENT = 1,
  TDLS_SETUP_RESP_SENT = 2,
  TDLS_ACTIVE = 3
};

struct TdlsPeer {
  bool enabled, active, initiator, tpkSet, discoverySeen;
  enum TdlsState state;
  uint8_t bssid[6], ownMac[6], peerMac[6], dialogToken;
  uint8_t inonce[32], rnonce[32];
  struct {
    uint8_t kck[16];
    uint8_t tk[16];
  } tpk;
  uint8_t ownRsn[22];
  size_t ownRsnLen;
  uint8_t peerRsn[TDLS_MAX_IE_LEN];
  size_t peerRsnLen;
  uint32_t lifetimeSec;
  uint64_t txPn, rxPn[8];
  uint16_t txSeq[8];
  uint8_t pendingTx[512];
  size_t pendingTxLen;
  bool pendingTxDirect;
};

struct TdlsParsedFrame {
  uint8_t category, action, dialogToken;
  uint16_t statusOrReason, capability;
  const uint8_t *rsnIe, *ftie, *timeoutIe, *linkIdIe;
  size_t rsnLen, ftieLen, timeoutLen, linkIdLen;
};

static void tdlsClearPeer(struct TdlsPeer *p) {
  if (p) forced_memzero(p, sizeof(*p));
}

struct WpaSession;
static void tdlsInitSession(struct WpaSession *w);

static bool tdlsMicEqual(const uint8_t a[TDLS_MIC_LEN], const uint8_t b[TDLS_MIC_LEN]) {
  uint8_t diff = 0;
  for (size_t i = 0; i < TDLS_MIC_LEN; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

// IEEE 802.11z / 802.11-2020 §12.7.9.2 (matches wpa_supplicant rsn_supp/tdls.c:470):
// TPK-Key-Input = SHA-256(min(SNonce, ANonce) || max(SNonce, ANonce))
// TPK = KDF-SHA256-256(TPK-Key-Input, "TDLS PMK", min(MAC_I, MAC_R) || max(MAC_I, MAC_R) || BSSID)
// Note: CCMP-128 uses 256 bits (16B TPK-KCK + 16B TPK-TK); 384 bits was only for TKIP.
static int tdlsDeriveTpk(const uint8_t inonce[32], const uint8_t rnonce[32],
                         const uint8_t macA[6], const uint8_t macB[6], const uint8_t bssid[6],
                         uint8_t kckOut[16], uint8_t tkOut[16]) {
  if (!inonce || !rnonce || !macA || !macB || !bssid || !kckOut || !tkOut) return -1;
  uint8_t keyInput[32], ctx[18], tpk[32];
  const uint8_t *nonces[2];
  size_t lens[2] = {32, 32};
  if (memcmp(inonce, rnonce, 32) < 0) {
    nonces[0] = inonce; nonces[1] = rnonce;
  } else {
    nonces[0] = rnonce; nonces[1] = inonce;
  }
  int res = -1;
  if (!sha256_vector(2, nonces, lens, keyInput)) {
    if (memcmp(macA, macB, 6) < 0) {
      memcpy(ctx, macA, 6); memcpy(ctx + 6, macB, 6);
    } else {
      memcpy(ctx, macB, 6); memcpy(ctx + 6, macA, 6);
    }
    memcpy(ctx + 12, bssid, 6);
    if (!sha256_prf(keyInput, sizeof(keyInput), "TDLS PMK", ctx, sizeof(ctx), tpk, sizeof(tpk))) {
      memcpy(kckOut, tpk, 16);
      memcpy(tkOut, tpk + 16, 16);
      res = 0;
    }
  }
  forced_memzero(keyInput, sizeof(keyInput));
  forced_memzero(tpk, sizeof(tpk));
  return res;
}

// AES-CMAC-128 FTIE MIC for Setup Response (transSeq=2) and Setup Confirm (transSeq=3).
static int tdlsFtMic(const uint8_t kck[16], uint8_t transSeq, const uint8_t *lnkid,
                     const uint8_t *rsne, size_t rsneLen, const uint8_t *timeoutIe,
                     const uint8_t *ftie, size_t ftieLen, uint8_t micOut[TDLS_MIC_LEN]) {
  if (!kck || !lnkid || !rsne || rsneLen < 2 || !timeoutIe || !ftie || !micOut) return -1;
  if (lnkid[0] != WLAN_EID_LINK_ID || lnkid[1] != 18) return -1;
  if (timeoutIe[0] != WLAN_EID_TIMEOUT_INTERVAL || timeoutIe[1] != 5) return -1;
  if (ftie[0] != WLAN_EID_FAST_BSS_TRANSITION || ftie[1] < 82 ||
      ftieLen != 2u + ftie[1] || ftieLen > 257) return -1;
  uint8_t ftieZero[257];
  memcpy(ftieZero, ftie, ftieLen);
  memset(ftieZero + 4, 0, TDLS_MIC_LEN);
  const uint8_t *addr[7] = {lnkid + 8, lnkid + 14, &transSeq, lnkid, rsne, timeoutIe, ftieZero};
  size_t lens[7] = {6, 6, 1, 20, rsneLen, 7, ftieLen};
  int r = omac1_aes_128_vector(kck, 7, addr, lens, micOut);
  forced_memzero(ftieZero, ftieLen);
  return r;
}

// AES-CMAC-128 FTIE MIC for TDLS Teardown (transSeq=4).
static int tdlsTeardownMic(const uint8_t kck[16], uint16_t reasonCode, uint8_t dialogToken,
                           const uint8_t *lnkid, const uint8_t *ftie, size_t ftieLen,
                           uint8_t micOut[TDLS_MIC_LEN]) {
  if (!kck || !lnkid || !ftie || !micOut) return -1;
  if (lnkid[0] != WLAN_EID_LINK_ID || lnkid[1] != 18) return -1;
  if (ftie[0] != WLAN_EID_FAST_BSS_TRANSITION || ftie[1] < 82 ||
      ftieLen != 2u + ftie[1] || ftieLen > 257) return -1;
  uint8_t rcode[2], tseq = 4, ftieZero[257];
  WPA_PUT_LE16(rcode, reasonCode);
  memcpy(ftieZero, ftie, ftieLen);
  memset(ftieZero + 4, 0, TDLS_MIC_LEN);
  const uint8_t *addr[5] = {lnkid, rcode, &dialogToken, &tseq, ftieZero};
  size_t lens[5] = {20, 2, 1, 1, ftieLen};
  int r = omac1_aes_128_vector(kck, 5, addr, lens, micOut);
  forced_memzero(ftieZero, ftieLen);
  return r;
}

static size_t tdlsBuildRsnIe(uint8_t out[22]) {
  // CCMP-128 pairwise, No-Group-Addressed (00:0f:ac:7), TPK Handshake AKM (00:0f:ac:7).
  out[0] = WLAN_EID_RSN;
  out[1] = 20;
  WPA_PUT_LE16(out + 2, 1);
  out[4] = 0x00; out[5] = 0x0f; out[6] = 0xac; out[7] = 0x07;
  WPA_PUT_LE16(out + 8, 1);
  out[10] = 0x00; out[11] = 0x0f; out[12] = 0xac; out[13] = 0x04;
  WPA_PUT_LE16(out + 14, 1);
  out[16] = 0x00; out[17] = 0x0f; out[18] = 0xac; out[19] = 0x07;
  uint16_t caps = WPA_CAPABILITY_PEERKEY_ENABLED | (RSN_NUM_REPLAY_COUNTERS_16 << 2);
  WPA_PUT_LE16(out + 20, caps);
  return 22;
}

static size_t tdlsBuildLinkIdIe(const uint8_t bssid[6], const uint8_t initSta[6],
                                const uint8_t respSta[6], uint8_t out[20]) {
  out[0] = WLAN_EID_LINK_ID;
  out[1] = 18;
  memcpy(out + 2, bssid, 6);
  memcpy(out + 8, initSta, 6);
  memcpy(out + 14, respSta, 6);
  return 20;
}

static size_t tdlsBuildTimeoutIe(uint32_t lifetimeSec, uint8_t out[7]) {
  out[0] = WLAN_EID_TIMEOUT_INTERVAL;
  out[1] = 5;
  out[2] = 2; // Key Lifetime Interval
  WPA_PUT_LE32(out + 3, lifetimeSec ? lifetimeSec : TDLS_DEFAULT_LIFETIME_SEC);
  return 7;
}

static size_t tdlsBuildFtie(const uint8_t anonce[32], const uint8_t snonce[32], uint8_t out[84]) {
  memset(out, 0, 84);
  out[0] = WLAN_EID_FAST_BSS_TRANSITION;
  out[1] = 82;
  if (anonce) memcpy(out + 20, anonce, 32);
  if (snonce) memcpy(out + 52, snonce, 32);
  return 84;
}

// Encapsulated TDLS Discovery Request (sent via AP with LLC/SNAP 0x890d).
static size_t tdlsBuildDiscoveryReq(const uint8_t bssid[6], const uint8_t initSta[6],
                                    const uint8_t respSta[6], uint8_t dialogToken,
                                    uint8_t *out, size_t cap) {
  const size_t total = 8u + 3u + 1u + 20u;
  if (!bssid || !initSta || !respSta || !out || cap < total) return 0;
  memcpy(out, tdlsSnapHdr, 8);
  out[8] = TDLS_RFTYPE;
  out[9] = TDLS_CAT_ACTION;
  out[10] = WLAN_TDLS_DISCOVERY_REQUEST;
  out[11] = dialogToken;
  tdlsBuildLinkIdIe(bssid, initSta, respSta, out + 12);
  return total;
}

// Direct Public Action TDLS Discovery Response (ToDS=0/FromDS=0, Cat 4 Action 14, no FCS).
// Includes optional RSN IE (48), Timeout Interval IE (56, TPK Key Lifetime), and Link ID IE (101).
static size_t tdlsBuildDiscoveryRespEx(const uint8_t bssid[6], const uint8_t initSta[6],
                                       const uint8_t respSta[6], uint8_t dialogToken,
                                       const uint8_t *rsnIe, size_t rsnLen, uint32_t lifetimeSec,
                                       uint8_t *out, size_t cap) {
  if (!bssid || !initSta || !respSta || !out) return 0;
  if (rsnIe || rsnLen) {
    if (!rsnIe || rsnLen < 22 || rsnLen > TDLS_MAX_IE_LEN ||
        rsnIe[0] != WLAN_EID_RSN || rsnIe[1] != rsnLen - 2)
      return 0;
  }
  const size_t total = 24u + 3u + 2u + rsnLen + 7u + 20u;
  if (cap < total) return 0;
  memset(out, 0, total);
  out[0] = 0xd0;
  memcpy(out + 4, initSta, 6);
  memcpy(out + 10, respSta, 6);
  memcpy(out + 16, bssid, 6);
  out[24] = WLAN_ACTION_PUBLIC;
  out[25] = WLAN_TDLS_DISCOVERY_RESPONSE;
  out[26] = dialogToken;
  WPA_PUT_LE16(out + 27, 0x0431); // Capability (ESS | Privacy | ShortSlot)
  size_t off = 29;
  if (rsnLen) { memcpy(out + off, rsnIe, rsnLen); off += rsnLen; }
  off += tdlsBuildTimeoutIe(lifetimeSec, out + off);
  off += tdlsBuildLinkIdIe(bssid, initSta, respSta, out + off);
  return off;
}

static size_t tdlsBuildDiscoveryResp(const uint8_t bssid[6], const uint8_t initSta[6],
                                     const uint8_t respSta[6], uint8_t dialogToken,
                                     uint8_t *out, size_t cap) {
  return tdlsBuildDiscoveryRespEx(bssid, initSta, respSta, dialogToken,
                                  NULL, 0, TDLS_DEFAULT_LIFETIME_SEC, out, cap);
}

// TDLS Channel Switch Request (Cat 12 Action 5) / Response (Cat 12 Action 6) per IEEE 802.11z.
// Regulatory invariant: target channel MUST be a non-DFS apChannel().
struct TdlsChanSwitch {
  uint8_t action;
  uint8_t targetChannel;
  uint8_t regClass;
  uint16_t statusCode;
  bool hasSecChanOffset;
  uint8_t secChanOffset; // 0=none, 1=above, 3=below
  bool hasTiming;
  uint16_t switchTimeUs;
  uint16_t switchTimeoutUs;
  const uint8_t *linkIdIe;
  size_t linkIdLen;
};

static uint8_t tdlsRegClassForChannel(unsigned ch) {
  if (!apChannel(ch)) return 0;
  if (band24(ch)) return 81;
  if (ch >= 36 && ch <= 48) return 115;
  if (ch >= 149 && ch <= 165) return 125;
  return 0;
}

static size_t tdlsBuildChanSwitchReq(const struct TdlsPeer *p, unsigned targetChannel,
                                     uint8_t secChanOffset, uint16_t switchTimeUs,
                                     uint16_t switchTimeoutUs, uint8_t *out, size_t cap) {
  uint8_t regClass = tdlsRegClassForChannel(targetChannel);
  if (!p || !out || !regClass || secChanOffset > 3 || secChanOffset == 2 ||
      !switchTimeUs || switchTimeoutUs < switchTimeUs)
    return 0;
  const size_t total = 8u + 3u + 2u + 20u + (secChanOffset ? 3u : 0u) + 6u;
  if (cap < total) return 0;
  const uint8_t *initSta = p->initiator ? p->ownMac : p->peerMac;
  const uint8_t *respSta = p->initiator ? p->peerMac : p->ownMac;
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_CHANNEL_SWITCH_REQUEST;
  out[off++] = (uint8_t)targetChannel;
  out[off++] = regClass;
  off += tdlsBuildLinkIdIe(p->bssid, initSta, respSta, out + off);
  if (secChanOffset) {
    out[off++] = WLAN_EID_SECONDARY_CHANNEL_OFFSET;
    out[off++] = 1;
    out[off++] = secChanOffset;
  }
  out[off++] = WLAN_EID_CHANNEL_SWITCH_TIMING;
  out[off++] = 4;
  WPA_PUT_LE16(out + off, switchTimeUs); off += 2;
  WPA_PUT_LE16(out + off, switchTimeoutUs); off += 2;
  return off;
}

static size_t tdlsBuildChanSwitchResp(const struct TdlsPeer *p, uint16_t statusCode,
                                      uint16_t switchTimeUs, uint16_t switchTimeoutUs,
                                      uint8_t *out, size_t cap) {
  if (!p || !out) return 0;
  bool includeTiming = (statusCode == 0) || switchTimeUs || switchTimeoutUs;
  if (includeTiming && (!switchTimeUs || switchTimeoutUs < switchTimeUs)) return 0;
  const size_t total = 8u + 3u + 2u + 20u + (includeTiming ? 6u : 0u);
  if (cap < total) return 0;
  const uint8_t *initSta = p->initiator ? p->ownMac : p->peerMac;
  const uint8_t *respSta = p->initiator ? p->peerMac : p->ownMac;
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_CHANNEL_SWITCH_RESPONSE;
  WPA_PUT_LE16(out + off, statusCode); off += 2;
  off += tdlsBuildLinkIdIe(p->bssid, initSta, respSta, out + off);
  if (includeTiming) {
    out[off++] = WLAN_EID_CHANNEL_SWITCH_TIMING;
    out[off++] = 4;
    WPA_PUT_LE16(out + off, switchTimeUs); off += 2;
    WPA_PUT_LE16(out + off, switchTimeoutUs); off += 2;
  }
  return off;
}

static int tdlsParseChanSwitch(const uint8_t *payload, size_t len, struct TdlsChanSwitch *out) {
  if (!payload || !out || len < 13) return -1;
  if (memcmp(payload, tdlsSnapHdr, 8) || payload[8] != TDLS_RFTYPE || payload[9] != TDLS_CAT_ACTION)
    return -1;
  memset(out, 0, sizeof(*out));
  out->action = payload[10];
  size_t off = 11;
  if (out->action == WLAN_TDLS_CHANNEL_SWITCH_REQUEST) {
    out->targetChannel = payload[off++];
    out->regClass = payload[off++];
    uint8_t expRegClass = tdlsRegClassForChannel(out->targetChannel);
    if (!expRegClass || out->regClass != expRegClass) return -1;
  } else if (out->action == WLAN_TDLS_CHANNEL_SWITCH_RESPONSE) {
    out->statusCode = WPA_GET_LE16(payload + off); off += 2;
  } else {
    return -1;
  }
  for (; off < len;) {
    if (len - off < 2) return -1;
    uint8_t id = payload[off], elen = payload[off + 1];
    if (elen > len - off - 2) return -1;
    const uint8_t *val = payload + off + 2;
    if (id == WLAN_EID_LINK_ID) {
      if (elen != 18) return -1;
      out->linkIdIe = payload + off;
      out->linkIdLen = 2u + elen;
    } else if (id == WLAN_EID_SECONDARY_CHANNEL_OFFSET) {
      if (elen != 1 || val[0] > 3 || val[0] == 2) return -1;
      out->hasSecChanOffset = true;
      out->secChanOffset = val[0];
    } else if (id == WLAN_EID_CHANNEL_SWITCH_TIMING) {
      if (elen != 4) return -1;
      out->hasTiming = true;
      out->switchTimeUs = WPA_GET_LE16(val);
      out->switchTimeoutUs = WPA_GET_LE16(val + 2);
    }
    off += 2u + elen;
  }
  if (!out->linkIdIe || out->linkIdLen != 20) return -1;
  if (out->action == WLAN_TDLS_CHANNEL_SWITCH_REQUEST) {
    if (!out->hasTiming || !out->switchTimeUs || out->switchTimeoutUs < out->switchTimeUs)
      return -1;
  } else if (out->statusCode == 0) {
    if (!out->hasTiming || !out->switchTimeUs || out->switchTimeoutUs < out->switchTimeUs)
      return -1;
  }
  return 0;
}

static size_t tdlsBuildSetupReq(struct TdlsPeer *p, uint8_t *out, size_t cap) {
  const uint8_t ratesIe[] = {WLAN_EID_SUPP_RATES, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
  const size_t total = 8u + 3u + 1u + 2u + sizeof(ratesIe) + 22u + 84u + 7u + 20u;
  if (!p || !out || cap < total) return 0;
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_SETUP_REQUEST;
  out[off++] = p->dialogToken;
  WPA_PUT_LE16(out + off, 0x0431); off += 2;
  memcpy(out + off, ratesIe, sizeof(ratesIe)); off += sizeof(ratesIe);
  p->ownRsnLen = tdlsBuildRsnIe(p->ownRsn);
  memcpy(out + off, p->ownRsn, p->ownRsnLen); off += p->ownRsnLen;
  off += tdlsBuildFtie(NULL, p->inonce, out + off);
  off += tdlsBuildTimeoutIe(p->lifetimeSec, out + off);
  off += tdlsBuildLinkIdIe(p->bssid, p->ownMac, p->peerMac, out + off);
  p->initiator = true;
  p->state = TDLS_SETUP_SENT;
  return off;
}

static size_t tdlsBuildSetupResp(struct TdlsPeer *p, uint16_t statusCode, uint8_t *out, size_t cap) {
  const uint8_t ratesIe[] = {WLAN_EID_SUPP_RATES, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
  const size_t total = 8u + 3u + 2u + 1u + 2u + sizeof(ratesIe) + 22u + 84u + 7u + 20u;
  if (!p || !out || cap < total) return 0;
  if (statusCode == 0 && !p->tpkSet) {
    if (tdlsDeriveTpk(p->inonce, p->rnonce, p->peerMac, p->ownMac, p->bssid, p->tpk.kck, p->tpk.tk))
      return 0;
    p->tpkSet = true;
  }
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_SETUP_RESPONSE;
  WPA_PUT_LE16(out + off, statusCode); off += 2;
  out[off++] = p->dialogToken;
  WPA_PUT_LE16(out + off, 0x0431); off += 2;
  memcpy(out + off, ratesIe, sizeof(ratesIe)); off += sizeof(ratesIe);
  size_t rsnOff = off;
  p->ownRsnLen = tdlsBuildRsnIe(p->ownRsn);
  memcpy(out + off, p->ownRsn, p->ownRsnLen); off += p->ownRsnLen;
  size_t ftieOff = off;
  off += tdlsBuildFtie(p->rnonce, p->inonce, out + off);
  size_t tmoOff = off;
  off += tdlsBuildTimeoutIe(p->lifetimeSec, out + off);
  size_t lnkOff = off;
  off += tdlsBuildLinkIdIe(p->bssid, p->peerMac, p->ownMac, out + off);
  if (statusCode == 0 &&
      tdlsFtMic(p->tpk.kck, 2, out + lnkOff, out + rsnOff, p->ownRsnLen,
                out + tmoOff, out + ftieOff, 84, out + ftieOff + 4)) {
    forced_memzero(&p->tpk, sizeof(p->tpk));
    p->tpkSet = false;
    return 0;
  }
  p->initiator = false;
  p->state = statusCode == 0 ? TDLS_SETUP_RESP_SENT : TDLS_IDLE;
  return off;
}

// Require RSN IE carrying CCMP-128 pairwise cipher and TPK Handshake AKM.
static bool tdlsValidRsnIe(const uint8_t *rsn, size_t len) {
  static const uint8_t ccmp[4] = {0x00, 0x0f, 0xac, 0x04};
  static const uint8_t tpkAkm[4] = {0x00, 0x0f, 0xac, 0x07};
  if (!rsn || len < 22 || len > TDLS_MAX_IE_LEN || rsn[0] != WLAN_EID_RSN ||
      rsn[1] != len - 2 || WPA_GET_LE16(rsn + 2) != 1)
    return false;
  size_t off = 8; // ID(1) + len(1) + version(2) + group(4)
  if (off + 2 > len) return false;
  uint16_t pwCount = WPA_GET_LE16(rsn + off); off += 2;
  if (!pwCount || pwCount > (len - off) / 4) return false;
  bool hasCcmp = false;
  for (uint16_t i = 0; i < pwCount; i++, off += 4)
    if (!memcmp(rsn + off, ccmp, 4)) hasCcmp = true;
  if (!hasCcmp || off + 2 > len) return false;
  uint16_t akmCount = WPA_GET_LE16(rsn + off); off += 2;
  if (!akmCount || akmCount > (len - off) / 4) return false;
  bool hasTpk = false;
  for (uint16_t i = 0; i < akmCount; i++, off += 4)
    if (!memcmp(rsn + off, tpkAkm, 4)) hasTpk = true;
  return hasTpk;
}

static size_t tdlsBuildSetupConfirm(struct TdlsPeer *p, uint16_t statusCode, uint8_t *out, size_t cap) {
  if (!p || !out || (statusCode == 0 && !p->tpkSet)) return 0;
  if (!p->ownRsnLen) p->ownRsnLen = tdlsBuildRsnIe(p->ownRsn);
  const uint8_t *rsn = p->peerRsnLen ? p->peerRsn : p->ownRsn;
  size_t rsnLen = p->peerRsnLen ? p->peerRsnLen : p->ownRsnLen;
  if (!rsnLen || rsnLen > TDLS_MAX_IE_LEN) return 0;
  const size_t total = 8u + 3u + 2u + 1u + rsnLen + 84u + 7u + 20u;
  if (cap < total) return 0;
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_SETUP_CONFIRM;
  WPA_PUT_LE16(out + off, statusCode); off += 2;
  out[off++] = p->dialogToken;
  size_t rsnOff = off;
  memcpy(out + off, rsn, rsnLen); off += rsnLen;
  size_t ftieOff = off;
  off += tdlsBuildFtie(p->rnonce, p->inonce, out + off);
  size_t tmoOff = off;
  off += tdlsBuildTimeoutIe(p->lifetimeSec, out + off);
  size_t lnkOff = off;
  off += tdlsBuildLinkIdIe(p->bssid, p->ownMac, p->peerMac, out + off);
  if (statusCode == 0 &&
      tdlsFtMic(p->tpk.kck, 3, out + lnkOff, out + rsnOff, rsnLen,
                out + tmoOff, out + ftieOff, 84, out + ftieOff + 4))
    return 0;
  return off;
}

static size_t tdlsBuildTeardown(const struct TdlsPeer *p, uint16_t reasonCode, uint8_t *out, size_t cap) {
  const size_t base = 8u + 3u + 2u + 20u;
  const size_t total = base + (p && p->tpkSet ? 84u : 0u);
  if (!p || !out || cap < total) return 0;
  const uint8_t *initSta = p->initiator ? p->ownMac : p->peerMac;
  const uint8_t *respSta = p->initiator ? p->peerMac : p->ownMac;
  size_t off = 0;
  memcpy(out + off, tdlsSnapHdr, 8); off += 8;
  out[off++] = TDLS_RFTYPE;
  out[off++] = TDLS_CAT_ACTION;
  out[off++] = WLAN_TDLS_TEARDOWN;
  WPA_PUT_LE16(out + off, reasonCode); off += 2;
  size_t lnkOff = off;
  off += tdlsBuildLinkIdIe(p->bssid, initSta, respSta, out + off);
  if (p->tpkSet) {
    size_t ftieOff = off;
    off += tdlsBuildFtie(p->rnonce, p->inonce, out + off);
    if (tdlsTeardownMic(p->tpk.kck, reasonCode, p->dialogToken,
                        out + lnkOff, out + ftieOff, 84, out + ftieOff + 4))
      return 0;
  }
  return off;
}

static void tdlsScanIes(const uint8_t *ies, size_t len, struct TdlsParsedFrame *out) {
  for (size_t p = 0; p + 2 <= len;) {
    uint8_t id = ies[p], n = ies[p + 1];
    if (n > len - p - 2) break;
    if (id == WLAN_EID_RSN && !out->rsnIe) { out->rsnIe = ies + p; out->rsnLen = 2u + n; }
    else if (id == WLAN_EID_FAST_BSS_TRANSITION && !out->ftie) { out->ftie = ies + p; out->ftieLen = 2u + n; }
    else if (id == WLAN_EID_TIMEOUT_INTERVAL && !out->timeoutIe) { out->timeoutIe = ies + p; out->timeoutLen = 2u + n; }
    else if (id == WLAN_EID_LINK_ID && !out->linkIdIe) { out->linkIdIe = ies + p; out->linkIdLen = 2u + n; }
    p += 2u + n;
  }
}

static int tdlsParseEncapFrame(const uint8_t *payload, size_t len, struct TdlsParsedFrame *out) {
  if (!payload || !out || len < 12) return -1;
  if (memcmp(payload, tdlsSnapHdr, 8) || payload[8] != TDLS_RFTYPE || payload[9] != TDLS_CAT_ACTION)
    return -1;
  memset(out, 0, sizeof(*out));
  out->category = payload[9];
  out->action = payload[10];
  size_t off = 11;
  switch (out->action) {
    case WLAN_TDLS_SETUP_REQUEST:
      if (len - off < 3) return -1;
      out->dialogToken = payload[off++];
      out->capability = WPA_GET_LE16(payload + off); off += 2;
      break;
    case WLAN_TDLS_SETUP_RESPONSE:
      if (len - off < 5) return -1;
      out->statusOrReason = WPA_GET_LE16(payload + off); off += 2;
      out->dialogToken = payload[off++];
      out->capability = WPA_GET_LE16(payload + off); off += 2;
      break;
    case WLAN_TDLS_SETUP_CONFIRM:
      if (len - off < 3) return -1;
      out->statusOrReason = WPA_GET_LE16(payload + off); off += 2;
      out->dialogToken = payload[off++];
      break;
    case WLAN_TDLS_TEARDOWN:
      if (len - off < 2) return -1;
      out->statusOrReason = WPA_GET_LE16(payload + off); off += 2;
      break;
    case WLAN_TDLS_DISCOVERY_REQUEST:
      if (len - off < 1) return -1;
      out->dialogToken = payload[off++];
      break;
    default:
      return -1;
  }
  tdlsScanIes(payload + off, len - off, out);
  return 0;
}

static int tdlsParseDiscoveryResp(const uint8_t *frame, size_t lenWithFcs,
                                  const uint8_t own[6], const uint8_t bssid[6],
                                  bool checkFcs, struct TdlsParsedFrame *out) {
  if (!frame || !own || !bssid || !out || lenWithFcs < 24u + 5u + 20u + 4u) return -1;
  if (frame[0] != 0xd0 || (frame[1] & 0xc7) != 0 || (frame[22] & 15) != 0) return -1; // ToDS=0, FromDS=0, unfrag, unprotected
  if (memcmp(frame + 4, own, 6) || memcmp(frame + 16, bssid, 6)) return -1;
  size_t end = lenWithFcs - 4u;
  if (checkFcs && (uint32_t)crc32(0, frame, (uInt)end) != WPA_GET_LE32(frame + end)) return -1;
  if (frame[24] != WLAN_ACTION_PUBLIC || frame[25] != WLAN_TDLS_DISCOVERY_RESPONSE) return -1;
  memset(out, 0, sizeof(*out));
  out->category = frame[24];
  out->action = frame[25];
  out->dialogToken = frame[26];
  out->capability = WPA_GET_LE16(frame + 27);
  tdlsScanIes(frame + 29, end - 29u, out);
  if (!out->linkIdIe || out->linkIdLen != 20) return -1;
  return 0;
}

static bool tdlsLinkIdMatches(const uint8_t *lnkid, size_t len, const uint8_t bssid[6],
                              const uint8_t initSta[6], const uint8_t respSta[6]) {
  return lnkid && len == 20 && lnkid[0] == WLAN_EID_LINK_ID && lnkid[1] == 18 &&
         !memcmp(lnkid + 2, bssid, 6) && !memcmp(lnkid + 8, initSta, 6) && !memcmp(lnkid + 14, respSta, 6);
}

// Process a received encapsulated TDLS Action frame; queues response into p->pendingTx if needed.
// Returns 1 on valid state transition, 0 if ignored/rejected.
static int tdlsProcessEncapFrame(struct TdlsPeer *p, const uint8_t *srcMac,
                                 const uint8_t *payload, size_t len) {
  struct TdlsParsedFrame f;
  if (!p || !srcMac || memcmp(srcMac, p->peerMac, 6) || tdlsParseEncapFrame(payload, len, &f))
    return 0;
  if (f.action == WLAN_TDLS_DISCOVERY_REQUEST) {
    if (!tdlsLinkIdMatches(f.linkIdIe, f.linkIdLen, p->bssid, p->peerMac, p->ownMac)) return 0;
    uint8_t defaultRsn[22];
    const uint8_t *rsn = p->ownRsnLen ? p->ownRsn : defaultRsn;
    size_t rsnLen = p->ownRsnLen ? p->ownRsnLen : tdlsBuildRsnIe(defaultRsn);
    size_t n = tdlsBuildDiscoveryRespEx(p->bssid, p->peerMac, p->ownMac, f.dialogToken,
                                        rsn, rsnLen, p->lifetimeSec,
                                        p->pendingTx, sizeof(p->pendingTx));
    if (!n) return 0;
    p->pendingTxLen = n;
    p->pendingTxDirect = true;
    return 1;
  }
  if (f.action == WLAN_TDLS_SETUP_REQUEST) {
    if (p->state == TDLS_ACTIVE) return 0;
    if (p->state == TDLS_SETUP_SENT && memcmp(p->ownMac, p->peerMac, 6) < 0) return 0;
    if (!tdlsValidRsnIe(f.rsnIe, f.rsnLen) || !f.ftie || f.ftieLen < 84 ||
        !f.timeoutIe || f.timeoutLen != 7 || f.timeoutIe[2] != 2 ||
        WPA_GET_LE32(f.timeoutIe + 3) == 0 ||
        !tdlsLinkIdMatches(f.linkIdIe, f.linkIdLen, p->bssid, p->peerMac, p->ownMac))
      return 0;
    if (os_get_random(p->rnonce, 32)) return 0;
    p->dialogToken = f.dialogToken;
    memcpy(p->inonce, f.ftie + 52, 32);
    memcpy(p->peerRsn, f.rsnIe, f.rsnLen);
    p->peerRsnLen = f.rsnLen;
    p->lifetimeSec = WPA_GET_LE32(f.timeoutIe + 3);
    p->tpkSet = false;
    p->active = false;
    forced_memzero(&p->tpk, sizeof(p->tpk));
    size_t n = tdlsBuildSetupResp(p, 0, p->pendingTx, sizeof(p->pendingTx));
    if (!n) return 0;
    p->pendingTxLen = n;
    p->pendingTxDirect = false;
    return 1;
  }
  if (f.action == WLAN_TDLS_SETUP_RESPONSE) {
    if (p->state != TDLS_SETUP_SENT || f.dialogToken != p->dialogToken) return 0;
    if (f.statusOrReason != 0) { p->state = TDLS_IDLE; return 0; }
    if (!tdlsValidRsnIe(f.rsnIe, f.rsnLen) || !f.ftie || f.ftieLen < 84 ||
        !f.timeoutIe || f.timeoutLen != 7 || f.timeoutIe[2] != 2 ||
        WPA_GET_LE32(f.timeoutIe + 3) == 0 ||
        !tdlsLinkIdMatches(f.linkIdIe, f.linkIdLen, p->bssid, p->ownMac, p->peerMac))
      return 0;
    if (memcmp(f.ftie + 52, p->inonce, 32)) return 0;
    uint8_t candKck[16], candTk[16], mic[TDLS_MIC_LEN];
    if (tdlsDeriveTpk(p->inonce, f.ftie + 20, p->ownMac, p->peerMac, p->bssid, candKck, candTk))
      return 0;
    bool ok = !tdlsFtMic(candKck, 2, f.linkIdIe, f.rsnIe, f.rsnLen,
                         f.timeoutIe, f.ftie, f.ftieLen, mic) &&
              tdlsMicEqual(mic, f.ftie + 4);
    forced_memzero(mic, sizeof(mic));
    if (!ok) {
      forced_memzero(candKck, sizeof(candKck));
      forced_memzero(candTk, sizeof(candTk));
      return 0;
    }
    memcpy(p->rnonce, f.ftie + 20, 32);
    memcpy(p->tpk.kck, candKck, 16);
    memcpy(p->tpk.tk, candTk, 16);
    forced_memzero(candKck, sizeof(candKck));
    forced_memzero(candTk, sizeof(candTk));
    memcpy(p->peerRsn, f.rsnIe, f.rsnLen);
    p->peerRsnLen = f.rsnLen;
    p->lifetimeSec = WPA_GET_LE32(f.timeoutIe + 3);
    p->tpkSet = true;
    p->txPn = 0;
    memset(p->rxPn, 0, sizeof(p->rxPn));
    memset(p->txSeq, 0, sizeof(p->txSeq));
    size_t n = tdlsBuildSetupConfirm(p, 0, p->pendingTx, sizeof(p->pendingTx));
    if (!n) return 0;
    p->pendingTxLen = n;
    p->pendingTxDirect = false;
    p->state = TDLS_ACTIVE;
    p->active = true;
    return 1;
  }
  if (f.action == WLAN_TDLS_SETUP_CONFIRM) {
    if (p->state != TDLS_SETUP_RESP_SENT || !p->tpkSet || f.dialogToken != p->dialogToken ||
        f.statusOrReason != 0)
      return 0;
    if (!f.rsnIe || !p->ownRsnLen || f.rsnLen != p->ownRsnLen ||
        memcmp(f.rsnIe, p->ownRsn, p->ownRsnLen) ||
        !f.ftie || f.ftieLen < 84 || !f.timeoutIe || f.timeoutLen != 7 ||
        f.timeoutIe[2] != 2 || WPA_GET_LE32(f.timeoutIe + 3) == 0 ||
        !tdlsLinkIdMatches(f.linkIdIe, f.linkIdLen, p->bssid, p->peerMac, p->ownMac))
      return 0;
    if (memcmp(f.ftie + 20, p->rnonce, 32) || memcmp(f.ftie + 52, p->inonce, 32))
      return 0;
    uint8_t mic[TDLS_MIC_LEN];
    bool ok = !tdlsFtMic(p->tpk.kck, 3, f.linkIdIe, f.rsnIe, f.rsnLen,
                         f.timeoutIe, f.ftie, f.ftieLen, mic) &&
              tdlsMicEqual(mic, f.ftie + 4);
    forced_memzero(mic, sizeof(mic));
    if (!ok) return 0;
    p->txPn = 0;
    memset(p->rxPn, 0, sizeof(p->rxPn));
    memset(p->txSeq, 0, sizeof(p->txSeq));
    p->state = TDLS_ACTIVE;
    p->active = true;
    return 1;
  }
  if (f.action == WLAN_TDLS_TEARDOWN) {
    const uint8_t *initSta = p->initiator ? p->ownMac : p->peerMac;
    const uint8_t *respSta = p->initiator ? p->peerMac : p->ownMac;
    if (!tdlsLinkIdMatches(f.linkIdIe, f.linkIdLen, p->bssid, initSta, respSta)) return 0;
    if (p->tpkSet) {
      if (!f.ftie || f.ftieLen < 84) return 0;
      uint8_t mic[TDLS_MIC_LEN];
      bool ok = !tdlsTeardownMic(p->tpk.kck, f.statusOrReason, p->dialogToken,
                                 f.linkIdIe, f.ftie, f.ftieLen, mic) &&
                tdlsMicEqual(mic, f.ftie + 4);
      forced_memzero(mic, sizeof(mic));
      if (!ok) return 0;
    }
    forced_memzero(&p->tpk, sizeof(p->tpk));
    forced_memzero(p->inonce, sizeof(p->inonce));
    forced_memzero(p->rnonce, sizeof(p->rnonce));
    p->tpkSet = false;
    p->active = false;
    p->state = TDLS_IDLE;
    return 1;
  }
  return 0;
}

#endif // T2U_TDLS_ANQP_H
#endif

// ---------------- Stage 2: direct ToDS=0/FromDS=0 CCMP & WpaSession hooks ----------------
#ifdef T2U_TDLS_ANQP_DATA

#include "eap_peer/eap_methods.h"
static void ensureEapProvidersRegistered(void);

static struct {
  bool enabled;
  uint8_t peerMac[6];
} tdlsCfg;

// Encrypt direct TDLS QoS Data frame: ToDS=0, FromDS=0, A1=peer, A2=own, A3=BSSID, key=TPK-TK.
static size_t tdlsEncryptDirect(struct WpaSession *w, struct TdlsPeer *peer,
                                const uint8_t *payload, size_t length, int tid,
                                uint8_t buffer[4096]) {
  if (!w || !peer || !peer->active || !peer->tpkSet || w->open || w->state != WPA_COMPLETED ||
      !payload || !length || length > 3900 || tid < 0 || tid > 7 ||
      peer->txPn >= UINT64_C(0xffffffffffff))
    return 0;
  memset(buffer, 0, 80);
  uint8_t *frame = buffer + 40;
  frame[0] = 0x88; // QoS Data
  frame[1] = 0x40; // ToDS=0, FromDS=0, Protected=1
  uint16_t seq = peer->txSeq[tid];
  peer->txSeq[tid] = (uint16_t)((seq + 1) & 0xfff);
  WPA_PUT_LE16(frame + 22, (uint16_t)(seq << 4));
  frame[24] = (uint8_t)tid;
  memcpy(frame + 4, peer->peerMac, 6);  // A1 = RA = peer
  memcpy(frame + 10, w->own, 6);        // A2 = TA = own
  memcpy(frame + 16, w->ap->bssid, 6);  // A3 = BSSID
  uint64_t pn = ++peer->txPn;
  uint8_t *iv = frame + 26;
  iv[0] = (uint8_t)pn; iv[1] = (uint8_t)(pn >> 8); iv[2] = 0; iv[3] = 0x20;
  for (unsigned i = 2; i < 6; i++) iv[i + 2] = (uint8_t)(pn >> (8 * i));
  uint8_t aad[24], nonce[13];
  size_t aadLen = ccmpHeader(frame, 26, pn, aad, nonce);
  if (!aadLen || ccm(true, peer->tpk.tk, nonce, aad, aadLen, payload, length,
                     iv + 8, iv + 8 + length)) {
    forced_memzero(buffer, 40 + 26 + 16 + length);
    return 0;
  }
  size_t mpduLen = 26 + 16 + length;
  txDescriptor(buffer, mpduLen, w->ap->channel, (unsigned)tid);
  WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
  WPA_PUT_LE32(buffer + 32, 0);
  WPA_PUT_LE32(buffer + 36, (uint32_t)seq << 12);
  txChecksum(buffer);
  return 40 + mpduLen;
}

// Decrypt direct TDLS QoS Data frame (with 4-byte FCS) using peer->tpk.tk.
static size_t tdlsDecryptDirect(struct WpaSession *w, struct TdlsPeer *peer,
                                const uint8_t *frame, size_t length, uint8_t plain[4096]) {
  if (!w || !peer || !peer->active || !peer->tpkSet || w->open ||
      !frame || length < 47 || length > 4096 ||
      frame[0] != 0x88 || (frame[1] & 0xc7) != 0x40 || (frame[22] & 0x0f) ||
      memcmp(frame + 4, w->own, 6) || memcmp(frame + 10, peer->peerMac, 6) ||
      memcmp(frame + 16, w->ap->bssid, 6))
    return 0;
  const uint8_t *iv = frame + 26;
  if (iv[2] || iv[3] != 0x20) return 0;
  uint8_t tid = frame[24] & 15;
  if (tid >= 8) return 0;
  uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  if (pn <= peer->rxPn[tid]) return 0;
  size_t payloadLen = length - 26 - 20;
  if (!payloadLen || payloadLen > 4096) return 0;
  uint8_t aad[24], nonce[13], tag[8];
  size_t aadLen = ccmpHeader(frame, length, pn, aad, nonce);
  if (!aadLen) return 0;
  memcpy(tag, frame + length - 12, 8);
  if (ccm(false, peer->tpk.tk, nonce, aad, aadLen, iv + 8, payloadLen, plain, tag))
    return 0;
  peer->rxPn[tid] = pn;
  return payloadLen;
}

static void tdlsInitSession(struct WpaSession *w) {
  if (!tdlsCfg.enabled || !w || w->open || w->wep || w->wpa1 || !w->ap) return;
  tdlsClearPeer(&w->tdls);
  w->tdls.enabled = true;
  w->tdls.initiator = true;
  w->tdls.dialogToken = 1;
  w->tdls.lifetimeSec = TDLS_DEFAULT_LIFETIME_SEC;
  memcpy(w->tdls.bssid, w->ap->bssid, 6);
  memcpy(w->tdls.ownMac, w->own, 6);
  memcpy(w->tdls.peerMac, tdlsCfg.peerMac, 6);
  if (os_get_random(w->tdls.inonce, 32)) {
    tdlsClearPeer(&w->tdls);
    return;
  }
  size_t n = tdlsBuildSetupReq(&w->tdls, w->tdls.pendingTx, sizeof(w->tdls.pendingTx));
  if (n) {
    w->tdls.pendingTxLen = n;
    w->tdls.pendingTxDirect = false;
  }
}

static bool tdlsHandleDiscoveryResp(struct WpaSession *w, const uint8_t *frame, size_t len) {
  if (!w || !w->tdls.enabled) return false;
  struct TdlsParsedFrame f;
  if (tdlsParseDiscoveryResp(frame, len, w->own, w->ap->bssid, true, &f)) return false;
  if (memcmp(frame + 10, w->tdls.peerMac, 6)) return false;
  w->tdls.discoverySeen = true;
  puts("INFO: TDLS Discovery Response verified from peer");
  return true;
}

static bool anqpSelftestAllKeysUnique(const struct json_token *t) {
  if (!t) return false;
  if (t->type == JSON_OBJECT) {
    for (const struct json_token *a = t->child; a; a = a->sibling) {
      if (!a->name) return false;
      for (const struct json_token *b = a->sibling; b; b = b->sibling)
        if (b->name && !strcmp(a->name, b->name)) return false;
    }
  }
  for (const struct json_token *c = t->child; c; c = c->sibling)
    if (!anqpSelftestAllKeysUnique(c)) return false;
  return true;
}

static int tdlsAnqpSelftest(void) {
  const uint8_t own[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
  const uint8_t peerMac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};
  const uint8_t bssid[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};

  // 1. Beacon Interworking (107), Advertisement Protocol (108), Roaming Consortium (111).
  const uint8_t beaconIes[] = {
    107, 9, 0x12, 2, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // Interworking + Venue + HESSID
    108, 2, 0x7f, 0x00,                                     // AdvProto: ANQP, limit=127
    111, 10, 2, 0x53, 0x5a, 0x03, 0xbd, 0x00, 0x1b, 0xc5, 0x04, 0xbd // 2 ANQP OIs + 2 inline OIs
  };
  struct AnqpBeaconInfo bi;
  anqpParseBeaconIes(beaconIes, sizeof(beaconIes), &bi);
  if (!bi.hasInterworking || bi.accessNetworkOptions != 0x12 || !bi.hasVenue ||
      bi.venueGroup != 2 || bi.venueType != 1 || !bi.hasHessid ||
      bi.hessid[0] != 0x02 || bi.hessid[5] != 0x55 || !bi.hasAdvProto ||
      !bi.hasAnqp || bi.anqpPameBi || bi.anqpRespLimit != 127 ||
      !bi.hasRoamingConsortium || bi.numAnqpOis != 2 || bi.rcOiCount != 2 ||
      bi.rcOiLen[0] != 3 || bi.rcOiLen[1] != 5)
    return 1;
  // Truncated/invalid Interworking length ignored cleanly.
  const uint8_t badIw[] = {107, 2, 0x00, 0x01};
  anqpParseBeaconIes(badIw, sizeof(badIw), &bi);
  if (bi.hasInterworking) return 1;

  // HS 2.0 Indication IE (221, OUI 50:6f:9a, type 16): valid 5, 7 (PPS-only, domain-only),
  // and 9 (both optional fields) length octets; exact length/presence matching enforced.
  {
    const uint8_t hs5[] = {221, 5, 0x50, 0x6f, 0x9a, 0x10, 0x00};
    anqpParseBeaconIes(hs5, sizeof(hs5), &bi);
    if (!bi.hasHs20Indication || bi.hs20Release != 1 || bi.hs20PpsMoIdPresent ||
        bi.hs20DomainIdPresent || bi.hs20PpsMoId || bi.hs20DomainId) return 1;
    const uint8_t hs7pps[] = {221, 7, 0x50, 0x6f, 0x9a, 0x10, 0x02, 0x34, 0x12};
    anqpParseBeaconIes(hs7pps, sizeof(hs7pps), &bi);
    if (!bi.hasHs20Indication || !bi.hs20PpsMoIdPresent || bi.hs20DomainIdPresent ||
        bi.hs20PpsMoId != 0x1234 || bi.hs20DomainId) return 1;
    const uint8_t hs7dom[] = {221, 7, 0x50, 0x6f, 0x9a, 0x10, 0x14, 0x78, 0x56};
    anqpParseBeaconIes(hs7dom, sizeof(hs7dom), &bi);
    if (!bi.hasHs20Indication || bi.hs20PpsMoIdPresent || !bi.hs20DomainIdPresent ||
        bi.hs20PpsMoId || bi.hs20DomainId != 0x5678 || bi.hs20Release != 2) return 1;
    const uint8_t hs9[] = {221, 9, 0x50, 0x6f, 0x9a, 0x10, 0x27, 0x22, 0x11, 0x44, 0x33};
    anqpParseBeaconIes(hs9, sizeof(hs9), &bi);
    if (!bi.hasHs20Indication || bi.hs20Release != 3 || !bi.hs20DgafDisabled ||
        !bi.hs20PpsMoIdPresent || !bi.hs20DomainIdPresent ||
        bi.hs20PpsMoId != 0x1122 || bi.hs20DomainId != 0x3344) return 1;

    const uint8_t bad8[] = {221, 8, 0x50, 0x6f, 0x9a, 0x10, 0x06, 0x22, 0x11, 0x44};
    anqpParseBeaconIes(bad8, sizeof(bad8), &bi);
    if (bi.hasHs20Indication) return 1;
    const uint8_t bad9onlyPps[] = {221, 9, 0x50, 0x6f, 0x9a, 0x10, 0x02, 0x22, 0x11, 0, 0};
    anqpParseBeaconIes(bad9onlyPps, sizeof(bad9onlyPps), &bi);
    if (bi.hasHs20Indication) return 1;
    const uint8_t bad10[] = {221, 10, 0x50, 0x6f, 0x9a, 0x10, 0x06, 0x22, 0x11, 0x44, 0x33, 0};
    anqpParseBeaconIes(bad10, sizeof(bad10), &bi);
    if (bi.hasHs20Indication) return 1;
    // Truncated buffer with declared IE length 9 (only 8 payload bytes present).
    anqpParseBeaconIes(hs9, 10, &bi);
    if (bi.hasHs20Indication) return 1;
    const uint8_t wrongOuiType[] = {221, 9, 0x50, 0x6f, 0x9a, 0x11, 0x06, 0x22, 0x11, 0x44, 0x33};
    anqpParseBeaconIes(wrongOuiType, sizeof(wrongOuiType), &bi);
    if (bi.hasHs20Indication) return 1;
    puts("PASS: HS 2.0 Indication IE 5/7/9 length variants accepted, mismatched/truncated rejected");
  }

  // 2. GAS Initial Request & Comeback Request build + Initial/Comeback Response round-trip.
  uint8_t gasReq[128], cbReq[64];
  size_t reqLen = anqpBuildGasInitialReq(own, bssid, 7, gasReq, sizeof(gasReq));
  if (reqLen != 51 || gasReq[24] != 4 || gasReq[25] != 10 || gasReq[26] != 7 ||
      gasReq[27] != 108 || gasReq[28] != 2 || gasReq[29] != 0 || gasReq[30] != 0 ||
      WPA_GET_LE16(gasReq + 31) != 18 || WPA_GET_LE16(gasReq + 33) != 256 ||
      WPA_GET_LE16(gasReq + 35) != 14)
    return 1;
  for (size_t i = 0; i < 7; i++)
    if (WPA_GET_LE16(gasReq + 37 + i * 2) != anqpRequestedIds[i]) return 1;
  if (anqpBuildGasComebackReq(own, bssid, 7, cbReq, sizeof(cbReq)) != 27 ||
      cbReq[24] != 4 || cbReq[25] != 12 || cbReq[26] != 7)
    return 1;

  // Build synthetic payload containing all 7 ANQP elements.
  uint8_t anqpPayload[256];
  size_t apOff = 0;
  // 258 Venue Name: group=2, type=1, len=8, "eng", "Lobby"
  const uint8_t venueBody[] = {2, 1, 8, 'e', 'n', 'g', 'L', 'o', 'b', 'b', 'y'};
  WPA_PUT_LE16(anqpPayload + apOff, 258); WPA_PUT_LE16(anqpPayload + apOff + 2, sizeof(venueBody));
  memcpy(anqpPayload + apOff + 4, venueBody, sizeof(venueBody)); apOff += 4 + sizeof(venueBody);
  // 260 Network Auth Type: indicator=2 (HTTP/HTTPS redirect), url="https://hs.test"
  const char *authUrl = "https://hs.test";
  size_t authUrlLen = strlen(authUrl);
  WPA_PUT_LE16(anqpPayload + apOff, 260); WPA_PUT_LE16(anqpPayload + apOff + 2, (uint16_t)(3 + authUrlLen));
  anqpPayload[apOff + 4] = 2; WPA_PUT_LE16(anqpPayload + apOff + 5, (uint16_t)authUrlLen);
  memcpy(anqpPayload + apOff + 7, authUrl, authUrlLen); apOff += 7 + authUrlLen;
  // 261 Roaming Consortium: 3-byte OI + 5-byte OI
  const uint8_t roamBody[] = {3, 0x5a, 0x03, 0xbd, 5, 0x00, 0x1b, 0xc5, 0x04, 0xbd};
  WPA_PUT_LE16(anqpPayload + apOff, 261); WPA_PUT_LE16(anqpPayload + apOff + 2, sizeof(roamBody));
  memcpy(anqpPayload + apOff + 4, roamBody, sizeof(roamBody)); apOff += 4 + sizeof(roamBody);
  // 262 IP Addr Type Availability: IPv4=3 (single NAT -> 3<<2=12), IPv6=1 (available) -> 0x0d
  WPA_PUT_LE16(anqpPayload + apOff, 262); WPA_PUT_LE16(anqpPayload + apOff + 2, 1);
  anqpPayload[apOff + 4] = 0x0d; apOff += 5;
  // 263 NAI Realm: 1 realm "corp.example" with EAP-PEAP(25) + EAP-TLS(13)
  const uint8_t naiBody[] = {
    1, 0,       // realmCount = 1
    21, 0,      // dlen = 21 (1 + 1 + 12 + 1 + 3 + 3)
    0,          // encoding = 0
    12, 'c','o','r','p','.','e','x','a','m','p','l','e',
    2,          // eapCount = 2
    2, 25, 0,   // PEAP, 0 auth params
    2, 13, 0    // TLS, 0 auth params
  };
  WPA_PUT_LE16(anqpPayload + apOff, 263); WPA_PUT_LE16(anqpPayload + apOff + 2, sizeof(naiBody));
  memcpy(anqpPayload + apOff + 4, naiBody, sizeof(naiBody)); apOff += 4 + sizeof(naiBody);
  // 264 3GPP Cellular Network: gud=0, udhl=9, iei=0, ielen=7, num=2, 310-410 & 234-15
  const uint8_t gppBody[] = {0, 9, 0, 7, 2, 0x13, 0x00, 0x14, 0x32, 0xf4, 0x51};
  WPA_PUT_LE16(anqpPayload + apOff, 264); WPA_PUT_LE16(anqpPayload + apOff + 2, sizeof(gppBody));
  memcpy(anqpPayload + apOff + 4, gppBody, sizeof(gppBody)); apOff += 4 + sizeof(gppBody);
  // 268 Domain Name: "wifi.corp.example"
  const char *dom = "wifi.corp.example";
  size_t domLen = strlen(dom);
  WPA_PUT_LE16(anqpPayload + apOff, 268); WPA_PUT_LE16(anqpPayload + apOff + 2, (uint16_t)(1 + domLen));
  anqpPayload[apOff + 4] = (uint8_t)domLen;
  memcpy(anqpPayload + apOff + 5, dom, domLen); apOff += 5 + domLen;

  // Test Initial Response comeback-deferred + 2 fragmented Comeback Responses.
  uint8_t initResp[64] = {0xd0};
  memcpy(initResp + 4, own, 6); memcpy(initResp + 10, bssid, 6); memcpy(initResp + 16, bssid, 6);
  initResp[24] = 4; initResp[25] = 11; initResp[26] = 7;
  WPA_PUT_LE16(initResp + 27, 0); WPA_PUT_LE16(initResp + 29, 100);
  initResp[31] = 108; initResp[32] = 2; initResp[33] = 0x7f; initResp[34] = 0;
  WPA_PUT_LE16(initResp + 35, 0);
  WPA_PUT_LE32(initResp + 37, (uint32_t)crc32(0, initResp, 37));
  struct GasResponse gr;
  if (anqpParseGasResponse(initResp, 41, own, bssid, 7, true, &gr) || !gr.needComeback ||
      gr.comebackDelay != 100 || gr.queryLen != 0)
    return 1;
  // Wrong dialog token rejected.
  if (!anqpParseGasResponse(initResp, 41, own, bssid, 8, true, &gr)) return 1;
  // DS/MoreFrag/Order/fragNum rejected in GAS response.
  initResp[1] = 0x04;
  WPA_PUT_LE32(initResp + 37, (uint32_t)crc32(0, initResp, 37));
  if (!anqpParseGasResponse(initResp, 41, own, bssid, 7, true, &gr)) return 1;
  initResp[1] = 0; initResp[22] = 0x01;
  WPA_PUT_LE32(initResp + 37, (uint32_t)crc32(0, initResp, 37));
  if (!anqpParseGasResponse(initResp, 41, own, bssid, 7, true, &gr)) return 1;
  initResp[22] = 0;
  WPA_PUT_LE32(initResp + 37, (uint32_t)crc32(0, initResp, 37));

  size_t split = apOff / 2;
  struct AnqpGasBuffer gb = {0};
  for (unsigned frag = 0; frag < 2; frag++) {
    uint8_t cbResp[320] = {0xd0};
    size_t partLen = frag == 0 ? split : apOff - split;
    const uint8_t *part = frag == 0 ? anqpPayload : anqpPayload + split;
    memcpy(cbResp + 4, own, 6); memcpy(cbResp + 10, bssid, 6); memcpy(cbResp + 16, bssid, 6);
    cbResp[24] = 4; cbResp[25] = 13; cbResp[26] = 7;
    WPA_PUT_LE16(cbResp + 27, 0);
    cbResp[29] = (uint8_t)(frag | (frag == 0 ? 0x80 : 0));
    WPA_PUT_LE16(cbResp + 30, 0);
    cbResp[32] = 108; cbResp[33] = 2; cbResp[34] = 0x7f; cbResp[35] = 0;
    WPA_PUT_LE16(cbResp + 36, (uint16_t)partLen);
    memcpy(cbResp + 38, part, partLen);
    size_t fl = 38 + partLen;
    WPA_PUT_LE32(cbResp + fl, (uint32_t)crc32(0, cbResp, (uInt)fl));
    if (anqpParseGasResponse(cbResp, fl + 4, own, bssid, 7, true, &gr) ||
        gr.fragId != frag || gr.moreFrags != (frag == 0) ||
        anqpGasBufferAppend(&gb, &gr))
      return 1;
  }
  struct AnqpResult ar;
  if (anqpDecodePayload(gb.data, gb.len, &ar) ||
      !ar.hasVenueName || ar.venueCount != 1 || strcmp(ar.venues[0].lang, "eng") ||
      strcmp(ar.venues[0].name, "Lobby") ||
      !ar.hasNetworkAuth || ar.authCount != 1 || ar.authTypes[0].indicator != 2 ||
      strcmp(ar.authTypes[0].url, authUrl) ||
      !ar.hasRoaming || ar.oiCount != 2 || ar.ois[0].len != 3 || ar.ois[1].len != 5 ||
      !ar.hasIpAvail || ar.ipv4Avail != 3 || ar.ipv6Avail != 1 ||
      !ar.hasNaiRealm || ar.realmCount != 1 || strcmp(ar.realms[0].name, "corp.example") ||
      ar.realms[0].eapCount != 2 || ar.realms[0].eapMethods[0] != 25 || ar.realms[0].eapMethods[1] != 13 ||
      !ar.has3gpp || ar.plmnCount != 2 ||
      strcmp(ar.plmns[0].mcc, "310") || strcmp(ar.plmns[0].mnc, "410") ||
      strcmp(ar.plmns[1].mcc, "234") || strcmp(ar.plmns[1].mnc, "15") ||
      !ar.hasDomain || ar.domainCount != 1 || strcmp(ar.domains[0], dom))
    return 1;
  // Truncated ANQP TLV rejected cleanly.
  if (!anqpDecodePayload(gb.data, gb.len - 1, &ar)) return 1;

  // 3. TDLS Discovery, Setup Req/Resp/Confirm, TPK derivation symmetry, FTIE CMAC & Teardown.
  struct TdlsPeer initP = {0}, respP = {0};
  memcpy(initP.bssid, bssid, 6); memcpy(initP.ownMac, own, 6); memcpy(initP.peerMac, peerMac, 6);
  initP.dialogToken = 3; initP.lifetimeSec = 3600;
  memset(initP.inonce, 0x11, 32);
  memcpy(respP.bssid, bssid, 6); memcpy(respP.ownMac, peerMac, 6); memcpy(respP.peerMac, own, 6);
  respP.lifetimeSec = 3600;

  uint8_t discReq[128], discResp[128], f1[256];
  size_t drLen = tdlsBuildDiscoveryReq(bssid, own, peerMac, 3, discReq, sizeof(discReq));
  if (!drLen || !tdlsProcessEncapFrame(&respP, own, discReq, drLen) || !respP.pendingTxDirect)
    return 1;
  size_t dresLen = respP.pendingTxLen;
  memcpy(discResp, respP.pendingTx, dresLen);
  WPA_PUT_LE32(discResp + dresLen, (uint32_t)crc32(0, discResp, (uInt)dresLen));
  struct TdlsParsedFrame dpf;
  if (tdlsParseDiscoveryResp(discResp, dresLen + 4, own, bssid, true, &dpf) || dpf.dialogToken != 3 ||
      !dpf.rsnIe || dpf.rsnLen != 22 || !tdlsValidRsnIe(dpf.rsnIe, dpf.rsnLen) ||
      !dpf.timeoutIe || dpf.timeoutLen != 7 || dpf.timeoutIe[2] != 2 ||
      WPA_GET_LE32(dpf.timeoutIe + 3) != 3600)
    return 1;
  // Also verify tdlsBuildDiscoveryResp() omits RSN when unconfigured but keeps Timeout + Link ID.
  uint8_t discRespNoRsn[128];
  size_t nrLen = tdlsBuildDiscoveryResp(bssid, own, peerMac, 4, discRespNoRsn, sizeof(discRespNoRsn));
  if (!nrLen) return 1;
  WPA_PUT_LE32(discRespNoRsn + nrLen, (uint32_t)crc32(0, discRespNoRsn, (uInt)nrLen));
  if (tdlsParseDiscoveryResp(discRespNoRsn, nrLen + 4, own, bssid, true, &dpf) ||
      dpf.rsnIe != NULL || !dpf.timeoutIe || dpf.timeoutLen != 7 ||
      WPA_GET_LE32(dpf.timeoutIe + 3) != TDLS_DEFAULT_LIFETIME_SEC)
    return 1;
  respP.pendingTxLen = 0;

  size_t s1Len = tdlsBuildSetupReq(&initP, f1, sizeof(f1));
  if (!s1Len || initP.state != TDLS_SETUP_SENT) return 1;
  // Responder processes Setup Req -> builds Setup Resp with TPK + FTIE MIC.
  if (!tdlsProcessEncapFrame(&respP, own, f1, s1Len) || respP.state != TDLS_SETUP_RESP_SENT ||
      respP.pendingTxDirect || !respP.tpkSet)
    return 1;
  // Corrupt one byte of FTIE MIC in Setup Resp: initiator MUST reject it.
  uint8_t badS2[512];
  memcpy(badS2, respP.pendingTx, respP.pendingTxLen);
  struct TdlsParsedFrame pf2;
  if (tdlsParseEncapFrame(badS2, respP.pendingTxLen, &pf2) || !pf2.ftie) return 1;
  badS2[(size_t)(pf2.ftie - badS2) + 4] ^= 1;
  if (tdlsProcessEncapFrame(&initP, peerMac, badS2, respP.pendingTxLen) || initP.active)
    return 1;
  // Valid Setup Resp -> initiator derives identical TPK, becomes ACTIVE, queues Setup Confirm.
  if (!tdlsProcessEncapFrame(&initP, peerMac, respP.pendingTx, respP.pendingTxLen) ||
      !initP.active || !initP.tpkSet || initP.pendingTxDirect)
    return 1;
  if (memcmp(initP.tpk.kck, respP.tpk.kck, 16) || memcmp(initP.tpk.tk, respP.tpk.tk, 16))
    return 1;
  // Verify TPK derivation order-independence between initiator and responder.
  uint8_t chkKck[16], chkTk[16];
  if (tdlsDeriveTpk(initP.inonce, respP.rnonce, peerMac, own, bssid, chkKck, chkTk) ||
      memcmp(chkKck, initP.tpk.kck, 16) || memcmp(chkTk, initP.tpk.tk, 16))
    return 1;
  // Responder verifies Setup Confirm FTIE MIC -> becomes ACTIVE.
  if (!tdlsProcessEncapFrame(&respP, own, initP.pendingTx, initP.pendingTxLen) || !respP.active)
    return 1;

  // 4. Direct ToDS=0 / FromDS=0 QoS CCMP data round-trip + replay & wrong-address rejection.
  struct Beacon ap = {.bssid={0x02,0,0,0,0,1}, .channel=36, .qosEnabled=true};
  struct WpaSession wInit = {.ap=&ap, .state=WPA_COMPLETED};
  struct WpaSession wResp = {.ap=&ap, .state=WPA_COMPLETED};
  memcpy(wInit.own, own, 6);
  memcpy(wResp.own, peerMac, 6);
  const uint8_t msg[] = {0xaa,0xaa,3,0,0,0,8,0,0x45,0,0,20,1,2,3,4};
  uint8_t txBuf[4096], wire[256], plain[4096];
  size_t txLen = tdlsEncryptDirect(&wInit, &initP, msg, sizeof(msg), 0, txBuf);
  if (txLen != 40 + 26 + 16 + sizeof(msg)) return 1;
  // Verify ToDS=0, FromDS=0, Protected=1, A1=peer, A2=own, A3=BSSID.
  if (txBuf[40] != 0x88 || (txBuf[41] & 0x43) != 0x40 ||
      memcmp(txBuf + 44, peerMac, 6) || memcmp(txBuf + 50, own, 6) || memcmp(txBuf + 56, bssid, 6))
    return 1;
  size_t mpduLen = txLen - 40;
  memcpy(wire, txBuf + 40, mpduLen);
  WPA_PUT_LE32(wire + mpduLen, (uint32_t)crc32(0, wire, (uInt)mpduLen));
  size_t decLen = tdlsDecryptDirect(&wResp, &respP, wire, mpduLen + 4, plain);
  if (decLen != sizeof(msg) || memcmp(plain, msg, sizeof(msg))) return 1;
  // Replay rejected.
  if (tdlsDecryptDirect(&wResp, &respP, wire, mpduLen + 4, plain)) return 1;
  // Tampered BSSID (A3) rejected.
  wire[16] ^= 1;
  if (tdlsDecryptDirect(&wResp, &respP, wire, mpduLen + 4, plain)) return 1;
  wire[16] ^= 1;
  // Order/HTC bit (0x80) and non-zero fragNum (0x0f) rejected.
  wire[1] |= 0x80;
  if (tdlsDecryptDirect(&wResp, &respP, wire, mpduLen + 4, plain)) return 1;
  wire[1] &= 0x7f;
  wire[22] |= 0x01;
  if (tdlsDecryptDirect(&wResp, &respP, wire, mpduLen + 4, plain)) return 1;
  wire[22] &= 0xf0;

  // Unsolicited Setup Request while TDLS_ACTIVE must be ignored (TPK preserved).
  {
    uint8_t savedTk[16]; memcpy(savedTk, respP.tpk.tk, 16);
    if (tdlsProcessEncapFrame(&respP, own, f1, s1Len) || !respP.active ||
        memcmp(respP.tpk.tk, savedTk, 16))
      return 1;
  }
  // Simultaneous TDLS_SETUP_SENT initiation tie-break (lower MAC stays initiator, higher yields)
  // and Timeout Interval IE validation (type==2, lifetime!=0).
  {
    struct TdlsPeer lowP = {0}, highP = {0};
    memcpy(lowP.bssid, bssid, 6); memcpy(lowP.ownMac, own, 6); memcpy(lowP.peerMac, peerMac, 6);
    memcpy(highP.bssid, bssid, 6); memcpy(highP.ownMac, peerMac, 6); memcpy(highP.peerMac, own, 6);
    lowP.dialogToken = 11; highP.dialogToken = 12;
    lowP.lifetimeSec = 3600; highP.lifetimeSec = 3600;
    memset(lowP.inonce, 0x44, 32); memset(highP.inonce, 0x55, 32);
    uint8_t lowReq[256], highReq[256];
    size_t lowLen = tdlsBuildSetupReq(&lowP, lowReq, sizeof(lowReq));
    size_t highLen = tdlsBuildSetupReq(&highP, highReq, sizeof(highReq));
    if (!lowLen || !highLen || lowP.state != TDLS_SETUP_SENT || highP.state != TDLS_SETUP_SENT)
      return 1;
    // Lower MAC ignores peer Setup Req; higher MAC yields and emits Setup Resp.
    if (tdlsProcessEncapFrame(&lowP, peerMac, highReq, highLen) || lowP.state != TDLS_SETUP_SENT)
      return 1;
    // Bad timeout type or zero lifetime rejected even when yielding.
    uint8_t badTmo[256]; memcpy(badTmo, lowReq, lowLen);
    struct TdlsParsedFrame lpf;
    if (tdlsParseEncapFrame(badTmo, lowLen, &lpf) || !lpf.timeoutIe) return 1;
    size_t tmoOff = (size_t)(lpf.timeoutIe - badTmo);
    badTmo[tmoOff + 2] = 1;
    if (tdlsProcessEncapFrame(&highP, own, badTmo, lowLen) || highP.state != TDLS_SETUP_SENT)
      return 1;
    badTmo[tmoOff + 2] = 2; WPA_PUT_LE32(badTmo + tmoOff + 3, 0);
    if (tdlsProcessEncapFrame(&highP, own, badTmo, lowLen) || highP.state != TDLS_SETUP_SENT)
      return 1;
    // Valid Setup Req causes higher MAC to yield and move to TDLS_SETUP_RESP_SENT.
    if (!tdlsProcessEncapFrame(&highP, own, lowReq, lowLen) || highP.state != TDLS_SETUP_RESP_SENT)
      return 1;
    tdlsClearPeer(&lowP); tdlsClearPeer(&highP);
  }

  // Setup Confirm must carry peerRsn (not ownRsn); responder rejects missing/bad RSN or nonces.
  {
    struct TdlsPeer ci = {0}, cr = {0};
    memcpy(ci.bssid, bssid, 6); memcpy(ci.ownMac, own, 6); memcpy(ci.peerMac, peerMac, 6);
    memcpy(cr.bssid, bssid, 6); memcpy(cr.ownMac, peerMac, 6); memcpy(cr.peerMac, own, 6);
    ci.dialogToken = 9; ci.lifetimeSec = 3600; cr.lifetimeSec = 3600;
    memset(ci.inonce, 0x22, 32);
    uint8_t s1[256], badRsn[22];
    size_t l1 = tdlsBuildSetupReq(&ci, s1, sizeof(s1));
    if (!l1 || !tdlsProcessEncapFrame(&cr, own, s1, l1)) return 1;
    // Corrupt RSN AKM in Setup Resp -> initiator MUST reject.
    uint8_t badResp[512]; memcpy(badResp, cr.pendingTx, cr.pendingTxLen);
    struct TdlsParsedFrame brp;
    if (tdlsParseEncapFrame(badResp, cr.pendingTxLen, &brp) || !brp.rsnIe || brp.rsnLen != 22) return 1;
    badResp[(size_t)(brp.rsnIe - badResp) + 19] = 2; // PSK AKM instead of TPK.
    if (tdlsProcessEncapFrame(&ci, peerMac, badResp, cr.pendingTxLen) || ci.active) return 1;
    // Distinct responder RSN (same CCMP+TPK, different RSN cap bit) -> Confirm must serialize peerRsn.
    cr.ownRsnLen = tdlsBuildRsnIe(cr.ownRsn);
    cr.ownRsn[20] |= 0x01; // Distinct RSN cap byte.
    memcpy(badRsn, cr.ownRsn, 22);
    if (!memcmp(cr.ownRsn, ci.ownRsn, 22)) return 1;
    struct TdlsPeer ci2 = {0}, cr2 = {0};
    memcpy(ci2.bssid, bssid, 6); memcpy(ci2.ownMac, own, 6); memcpy(ci2.peerMac, peerMac, 6);
    memcpy(cr2.bssid, bssid, 6); memcpy(cr2.ownMac, peerMac, 6); memcpy(cr2.peerMac, own, 6);
    ci2.dialogToken = 10; ci2.lifetimeSec = 3600; cr2.lifetimeSec = 3600;
    memset(ci2.inonce, 0x33, 32);
    l1 = tdlsBuildSetupReq(&ci2, s1, sizeof(s1));
    if (!l1 || !tdlsProcessEncapFrame(&cr2, own, s1, l1)) return 1;
    // Set distinct peerRsn on initiator + ownRsn on responder and rebuild Setup Confirm.
    memcpy(ci2.peerRsn, badRsn, 22); ci2.peerRsnLen = 22;
    memcpy(cr2.ownRsn, badRsn, 22); cr2.ownRsnLen = 22;
    ci2.tpkSet = true; memcpy(ci2.tpk.kck, cr2.tpk.kck, 16);
    memcpy(ci2.rnonce, cr2.rnonce, 32);
    uint8_t m3[256];
    size_t m3Len = tdlsBuildSetupConfirm(&ci2, 0, m3, sizeof(m3));
    struct TdlsParsedFrame m3p;
    if (!m3Len || tdlsParseEncapFrame(m3, m3Len, &m3p) || !m3p.rsnIe ||
        m3p.rsnLen != 22 || memcmp(m3p.rsnIe, badRsn, 22)) return 1;
    // Corrupt ANonce in Setup Confirm -> rejected.
    uint8_t m3Bad[256]; memcpy(m3Bad, m3, m3Len);
    m3Bad[(size_t)(m3p.ftie - m3) + 20] ^= 1;
    if (tdlsProcessEncapFrame(&cr2, own, m3Bad, m3Len) || cr2.active) return 1;
    // Corrupt SNonce in Setup Confirm -> rejected.
    memcpy(m3Bad, m3, m3Len);
    m3Bad[(size_t)(m3p.ftie - m3) + 52] ^= 1;
    if (tdlsProcessEncapFrame(&cr2, own, m3Bad, m3Len) || cr2.active) return 1;
    // Valid Setup Confirm carrying peerRsn -> accepted.
    if (!tdlsProcessEncapFrame(&cr2, own, m3, m3Len) || !cr2.active) return 1;
    // Missing RSN IE in Setup Confirm -> rejected.
    {
      struct TdlsPeer cr3 = {0};
      memcpy(cr3.bssid, bssid, 6); memcpy(cr3.ownMac, peerMac, 6); memcpy(cr3.peerMac, own, 6);
      cr3.state = TDLS_SETUP_RESP_SENT; cr3.tpkSet = true; cr3.dialogToken = 10;
      memcpy(cr3.tpk.kck, cr2.tpk.kck, 16);
      memcpy(cr3.rnonce, cr2.rnonce, 32); memcpy(cr3.inonce, cr2.inonce, 32);
      cr3.ownRsnLen = tdlsBuildRsnIe(cr3.ownRsn);
      size_t preRsn = (size_t)(m3p.rsnIe - m3), postRsn = preRsn + m3p.rsnLen;
      uint8_t noRsn[256];
      memcpy(noRsn, m3, preRsn);
      memcpy(noRsn + preRsn, m3 + postRsn, m3Len - postRsn);
      if (tdlsProcessEncapFrame(&cr3, own, noRsn, m3Len - m3p.rsnLen) || cr3.active) return 1;
    }
    tdlsClearPeer(&ci); tdlsClearPeer(&cr); tdlsClearPeer(&ci2); tdlsClearPeer(&cr2);
  }

  // Deferred GAS Comeback Response sets needComeback and nextFrag >= 127 fails.
  {
    uint8_t cbFrame[64] = {0xd0, 0};
    memcpy(cbFrame + 4, own, 6); memcpy(cbFrame + 10, bssid, 6); memcpy(cbFrame + 16, bssid, 6);
    cbFrame[24] = WLAN_ACTION_PUBLIC; cbFrame[25] = WLAN_PA_GAS_COMEBACK_RESP; cbFrame[26] = 5;
    WPA_PUT_LE16(cbFrame + 27, 0); // status
    cbFrame[29] = 0;               // fragId 0
    WPA_PUT_LE16(cbFrame + 30, 50);// comebackDelay > 0
    cbFrame[32] = WLAN_EID_ADV_PROTO; cbFrame[33] = 2; cbFrame[34] = 0; cbFrame[35] = 0;
    WPA_PUT_LE16(cbFrame + 36, 0); // queryLen == 0
    struct GasResponse cgr;
    if (anqpParseGasResponse(cbFrame, 38 + 4, own, bssid, 5, false, &cgr) || !cgr.needComeback)
      return 1;
    struct AnqpGasBuffer capGb = {.nextFrag = 127};
    cgr.fragId = 127;
    if (!anqpGasBufferAppend(&capGb, &cgr)) return 1;
  }

  // 5. Authenticated TDLS Teardown zeros TPK and transitions back to IDLE.
  uint8_t tdBuf[256];
  size_t tdLen = tdlsBuildTeardown(&initP, 26, tdBuf, sizeof(tdBuf));
  if (!tdLen) return 1;
  tdBuf[tdLen - 1] ^= 1; // Bad FTIE MIC rejected.
  if (tdlsProcessEncapFrame(&respP, own, tdBuf, tdLen) || !respP.active) return 1;
  tdBuf[tdLen - 1] ^= 1;
  if (!tdlsProcessEncapFrame(&respP, own, tdBuf, tdLen) || respP.active || respP.tpkSet)
    return 1;
  uint8_t zero16[16] = {0};
  if (memcmp(respP.tpk.kck, zero16, 16) || memcmp(respP.tpk.tk, zero16, 16)) return 1;
  tdlsClearPeer(&initP);
  tdlsClearPeer(&respP);

  // 5b. TDLS Channel Switch Request (Action 5) / Response (Action 6) & non-DFS enforcement.
  {
    struct TdlsPeer csInit = {.initiator = true}, csResp = {.initiator = false};
    memcpy(csInit.bssid, bssid, 6); memcpy(csInit.ownMac, own, 6); memcpy(csInit.peerMac, peerMac, 6);
    memcpy(csResp.bssid, bssid, 6); memcpy(csResp.ownMac, peerMac, 6); memcpy(csResp.peerMac, own, 6);
    uint8_t csBuf[128];
    struct TdlsChanSwitch cs;
    // Refuse DFS and invalid target channels.
    if (tdlsBuildChanSwitchReq(&csInit, 52, 0, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 64, 0, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 100, 0, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 144, 0, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 14, 0, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 36, 2, 1000, 4000, csBuf, sizeof(csBuf)) ||
        tdlsBuildChanSwitchReq(&csInit, 36, 0, 5000, 4000, csBuf, sizeof(csBuf)))
      return 1;
    size_t csReqLen = tdlsBuildChanSwitchReq(&csInit, 149, 1, 1200, 4800, csBuf, sizeof(csBuf));
    if (!csReqLen || csBuf[10] != WLAN_TDLS_CHANNEL_SWITCH_REQUEST ||
        tdlsParseChanSwitch(csBuf, csReqLen, &cs) ||
        cs.targetChannel != 149 || cs.regClass != 125 || !cs.hasSecChanOffset ||
        cs.secChanOffset != 1 || !cs.hasTiming || cs.switchTimeUs != 1200 ||
        cs.switchTimeoutUs != 4800 || !tdlsLinkIdMatches(cs.linkIdIe, cs.linkIdLen, bssid, own, peerMac))
      return 1;
    // Parser must also reject DFS target channel, mismatched regClass, and truncated IE.
    csBuf[11] = 52;
    if (!tdlsParseChanSwitch(csBuf, csReqLen, &cs)) return 1;
    csBuf[11] = 149;
    csBuf[12] = 81;
    if (!tdlsParseChanSwitch(csBuf, csReqLen, &cs)) return 1;
    csBuf[12] = 125;
    if (!tdlsParseChanSwitch(csBuf, csReqLen - 1, &cs)) return 1;
    size_t csRespLen = tdlsBuildChanSwitchResp(&csResp, 0, 1500, 5000, csBuf, sizeof(csBuf));
    if (!csRespLen || csBuf[10] != WLAN_TDLS_CHANNEL_SWITCH_RESPONSE ||
        tdlsParseChanSwitch(csBuf, csRespLen, &cs) ||
        cs.statusCode != 0 || !cs.hasTiming || cs.switchTimeUs != 1500 ||
        cs.switchTimeoutUs != 5000 || !tdlsLinkIdMatches(cs.linkIdIe, cs.linkIdLen, bssid, own, peerMac))
      return 1;
    size_t csDeclLen = tdlsBuildChanSwitchResp(&csResp, 37, 0, 0, csBuf, sizeof(csBuf));
    if (!csDeclLen || tdlsParseChanSwitch(csBuf, csDeclLen, &cs) ||
        cs.statusCode != 37 || cs.hasTiming)
      return 1;
  }

  // 5c. Passpoint / 802.11u realm + roaming OI matching.
  {
    if (!anqpValidRealmArg("corp.example") || anqpValidRealmArg("") ||
        anqpValidRealmArg(".corp.example") || anqpValidRealmArg("corp.example.") ||
        anqpValidRealmArg("a b.example") || anqpValidRealmArg("a;b.example"))
      return 1;
    struct AnqpPasspointMatch pm = anqpMatchPasspoint(&bi, &ar, "CORP.EXAMPLE");
    if (!pm.matched || !pm.realmMatch || !pm.roamingOiPresent) return 1;
    pm = anqpMatchPasspoint(&bi, &ar, "example");
    if (!pm.matched || !pm.realmMatch) return 1;
    pm = anqpMatchPasspoint(&bi, &ar, "orp.example");
    if (pm.matched || pm.realmMatch || !pm.roamingOiPresent) return 1;
    pm = anqpMatchPasspoint(&bi, &ar, "other.net");
    if (pm.matched || pm.realmMatch || !pm.roamingOiPresent) return 1;
    struct AnqpResult naiOnly = {0};
    naiOnly.realmCount = 1;
    snprintf(naiOnly.realms[0].name, sizeof(naiOnly.realms[0].name), "guest.net;Sub.Partner.ORG");
    pm = anqpMatchPasspoint(NULL, &naiOnly, "partner.org");
    if (!pm.matched || !pm.realmMatch || pm.roamingOiPresent) return 1;
    pm = anqpMatchPasspoint(NULL, &naiOnly, "missing.org");
    if (pm.matched || pm.realmMatch) return 1;
    // Oversized (>127B) domain and NAI realm must be skipped from suffix matching.
    uint8_t longDomBody[1 + 128];
    longDomBody[0] = 128;
    memset(longDomBody + 1, 'a', 128);
    memcpy(longDomBody + 1 + 127 - 13, ".corp.example", 13);
    longDomBody[128] = 'x';
    struct AnqpResult ovDom = {0};
    if (anqpDecodeDomain(longDomBody, sizeof(longDomBody), &ovDom) ||
        !ovDom.domainTruncated[0] || anqpMatchPasspoint(NULL, &ovDom, "corp.example").matched)
      return 1;
    uint8_t longNaiBody[2 + 2 + 1 + 1 + 128 + 1];
    WPA_PUT_LE16(longNaiBody, 1);
    WPA_PUT_LE16(longNaiBody + 2, 1 + 1 + 128 + 1);
    longNaiBody[4] = 0;
    longNaiBody[5] = 128;
    memcpy(longNaiBody + 6, longDomBody + 1, 128);
    longNaiBody[134] = 0;
    struct AnqpResult ovNai = {0};
    if (anqpDecodeNaiRealm(longNaiBody, sizeof(longNaiBody), &ovNai) ||
        !ovNai.realms[0].truncated || anqpMatchPasspoint(NULL, &ovNai, "corp.example").matched)
      return 1;
  }

  // 6. Expanded 802.1X EAP methods registered (GTC, MD5, PWD).
  ensureEapProvidersRegistered();
  if (!eap_peer_get_eap_method(EAP_VENDOR_IETF, EAP_TYPE_GTC) ||
      !eap_peer_get_eap_method(EAP_VENDOR_IETF, EAP_TYPE_MD5) ||
      !eap_peer_get_eap_method(EAP_VENDOR_IETF, EAP_TYPE_PWD))
    return 1;

  // 7. anqpPrintJson must emit valid JSON with no duplicate keys even when a realm
  // lists multiple unmapped EAP methods (both map to short label "unknown") or
  // repeats a method; unknown methods key by ID and repeated methods deduplicate.
  {
    struct AnqpBeaconInfo jbi = {
      .hasHs20Indication = true, .hs20Release = 3, .hs20PpsMoIdPresent = true,
      .hs20PpsMoId = 7, .hs20DomainIdPresent = true, .hs20DomainId = 9
    };
    struct AnqpResult jr = {0};
    jr.realmCount = 1;
    snprintf(jr.realms[0].name, sizeof(jr.realms[0].name), "%s", "corp.example");
    jr.realms[0].eapCount = 4;
    jr.realms[0].eapMethods[0] = EAP_TYPE_PEAP;
    jr.realms[0].eapMethods[1] = EAP_TYPE_MD5;
    jr.realms[0].eapMethods[2] = EAP_TYPE_GTC;
    jr.realms[0].eapMethods[3] = EAP_TYPE_PEAP;
    for (unsigned e = 0; e < 4; e++) {
      jr.realms[0].eaps[e].method = jr.realms[0].eapMethods[e];
      jr.realms[0].eaps[e].authCount = 1;
      jr.realms[0].eaps[e].auth[0].id = 3;
      jr.realms[0].eaps[e].auth[0].value = (uint8_t)(20 + e);
    }

    FILE *cap = tmpfile();
    if (!cap) return 1;
    fflush(stdout);
    int savedOut = dup(STDOUT_FILENO);
    if (savedOut < 0 || dup2(fileno(cap), STDOUT_FILENO) < 0) {
      if (savedOut >= 0) close(savedOut);
      fclose(cap);
      return 1;
    }
    anqpPrintJson(bssid, &jbi, &jr, "corp.example");
    fflush(stdout);
    int restoreOk = dup2(savedOut, STDOUT_FILENO);
    close(savedOut);
    rewind(cap);
    char jbuf[8192];
    size_t jn = fread(jbuf, 1, sizeof(jbuf), cap);
    bool readOk = !ferror(cap) && jn > 0 && jn < sizeof(jbuf);
    fclose(cap);
    if (restoreOk < 0 || !readOk) return 1;

    struct json_token *root = json_parse(jbuf, jn);
    if (!root || !anqpSelftestAllKeysUnique(root)) {
      if (root) json_free(root);
      return 1;
    }
    struct json_token *anqpObj = json_get_member(root, "anqp");
    struct json_token *realmsArr = anqpObj ? json_get_member(anqpObj, "nai_realms") : NULL;
    struct json_token *realm0 = realmsArr ? realmsArr->child : NULL;
    struct json_token *authObj = realm0 ? json_get_member(realm0, "auth") : NULL;
    unsigned authKeys = 0;
    for (struct json_token *k = authObj ? authObj->child : NULL; k; k = k->sibling) authKeys++;
    bool ok = authObj && authKeys == 3 &&
              json_get_member(authObj, "peap") != NULL &&
              json_get_member(authObj, "eap_4") != NULL &&
              json_get_member(authObj, "eap_6") != NULL &&
              !json_get_member(authObj, "unknown");
    json_free(root);
    if (!ok) return 1;
    puts("PASS: anqpPrintJson emits unique auth keys and valid JSON for unknown/duplicate EAP methods");
  }

  puts("PASS: ANQP beacon/GAS/7-TLV, TDLS handshake/TPK/CMAC/ToDS=0-FromDS=0 CCMP, and EAP GTC/MD5/PWD");
  return 0;
}

#endif // T2U_TDLS_ANQP_DATA

// ---------------- Stage 3: live USB ANQP GAS Query ----------------
#ifdef T2U_TDLS_ANQP_RADIO

static bool anqpScanOptIn;
static char passpointRealm[129];

static int anqpSendAction(libusb_device_handle *usb, unsigned channel, const uint8_t *mpdu, size_t len) {
  uint8_t tx[1024];
  if (!mpdu || len < 26 || len > sizeof(tx) - 40) return LIBUSB_ERROR_INVALID_PARAM;
  memset(tx, 0, sizeof(tx));
  memcpy(tx + 40, mpdu, len);
  txDescriptor(tx, len, channel, 18);
  return transmitFrame(usb, 0x09, tx, 40 + len);
}

static int anqpQueryApEx(libusb_device_handle *usb, const uint8_t efuse[512],
                         const struct Beacon *ap, bool strict, bool emit,
                         struct AnqpResult *outAr);

static int anqpQueryAp(libusb_device_handle *usb, const uint8_t efuse[512],
                       const struct Beacon *ap, bool strict) {
  return anqpQueryApEx(usb, efuse, ap, strict, true, NULL);
}

static void anqpPrintSelectionOutput(const uint8_t bssid[6], const struct AnqpResult *ar) {
  if (!ppStoreLoaded) return;
  struct PpSelection ps = ppSelectCredential(ar, &ppActiveStore,
                                             passpointRealm[0] ? passpointRealm : NULL, 0,
                                             ppExplicitFlags);
  const char *cid = ps.matched ? ppActiveStore.creds[ps.credIndex].id : "";
  printf("  passpoint_selected matched=%s credential_id=\"", ps.matched ? "true" : "false");
  anqpPrintSanitized(cid);
  fputs("\" eap_method=\"", stdout);
  if (ps.matched) fputs(anqpEapMethodShortName(ps.eapType), stdout);
  fputs("\" realm=\"", stdout);
  anqpPrintSanitized(ps.matchedRealm);
  fputs("\" reason=\"", stdout);
  anqpPrintSanitized(ps.reason);
  fputs("\"\n", stdout);
  if (jsonOutput) {
    fputs("{\"type\":\"passpoint_selection\",\"bssid\":\"", stdout);
    printf("%02x:%02x:%02x:%02x:%02x:%02x", bssid[0], bssid[1], bssid[2],
           bssid[3], bssid[4], bssid[5]);
    printf("\",\"matched\":%s,\"credential_id\":", ps.matched ? "true" : "false");
    jsonPrintEscaped((const uint8_t *)cid, strlen(cid));
    fputs(",\"eap_method\":", stdout);
    if (ps.matched)
      jsonPrintEscaped((const uint8_t *)anqpEapMethodShortName(ps.eapType), strlen(anqpEapMethodShortName(ps.eapType)));
    else
      fputs("null", stdout);
    fputs(",\"realm\":", stdout);
    jsonPrintEscaped((const uint8_t *)ps.matchedRealm, strlen(ps.matchedRealm));
    fputs(",\"reason\":", stdout);
    jsonPrintEscaped((const uint8_t *)ps.reason, strlen(ps.reason));
    fputs("}\n", stdout);
  }
}

static int anqpQueryApEx(libusb_device_handle *usb, const uint8_t efuse[512],
                         const struct Beacon *ap, bool strict, bool emit,
                         struct AnqpResult *outAr) {
  if (!ap || !efuse) return LIBUSB_ERROR_INVALID_PARAM;
  if (!ap->anqp.hasAnqp) {
    if (emit) {
      anqpPrintSummary(ap->bssid, &ap->anqp, NULL, passpointRealm);
      if (jsonOutput) anqpPrintJson(ap->bssid, &ap->anqp, NULL, passpointRealm);
    }
    if (strict) {
      fputs("target AP does not advertise ANQP (IE 108 protocol 0)\n", stderr);
      return LIBUSB_ERROR_NOT_SUPPORTED;
    }
    return 0;
  }
  if (!stationTxChannel(ap->channel)) return LIBUSB_ERROR_NOT_SUPPORTED;
  int cckPwr = band24(ap->channel) ? staTxPower(efuse, ap->channel, POWER_CCK) : 0;
  int ofdmPwr = staTxPower(efuse, ap->channel, POWER_OFDM);
  if (cckPwr < 0 || ofdmPwr < 0) {
    fputs("missing/invalid factory TX power; refusing ANQP GAS TX\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  TRY(setChannel(usb, ap->channel, efuse));
  forceDfsTxNotice(ap->channel);
  uint32_t rb;
  if (band24(ap->channel)) {
    for (unsigned r = 0; r < 4; r++) {
      uint32_t idx = ratePower(ap, r, cckPwr);
      TRY(writeReg(usb, 0xc20 + r, 1, idx));
      TRY(readReg(usb, 0xc20 + r, 1, &rb));
      if (rb != idx) return LIBUSB_ERROR_IO;
    }
  } else {
    TRY(writeReg(usb, 0xc20, 4, 0));
  }
  for (unsigned r = 4; r < 12; r++) {
    uint32_t idx = ratePower(ap, r, ofdmPwr);
    TRY(writeReg(usb, 0xc20 + r, 1, idx));
    TRY(readReg(usb, 0xc20 + r, 1, &rb));
    if (rb != idx) return LIBUSB_ERROR_IO;
  }
  const uint8_t *own = activeOwnMac(efuse);
  TRY(writeReg(usb, 0x610, 4, WPA_GET_LE32(own)));
  TRY(writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4)));
  TRY(writeReg(usb, 0x618, 4, WPA_GET_LE32(ap->bssid)));
  TRY(writeReg(usb, 0x61c, 2, WPA_GET_LE16(ap->bssid + 4)));
  TRY(writeReg(usb, 0x608, 4, 0x9000208a));
  TRY(writeReg(usb, 0x6a0, 2, 0x2100)); // Beacon + Action
  TRY(writeReg(usb, 0x522, 1, 0x6f));
  uint8_t token = 1;
  uint8_t req[256], rxBuf[32768];
  size_t reqLen = anqpBuildGasInitialReqEx(own, ap->bssid, token, true, req, sizeof(req));
  int res = LIBUSB_ERROR_OTHER;
  if (!reqLen) goto out;
  res = anqpSendAction(usb, ap->channel, req, reqLen);
  if (res < 0) goto out;
  struct AnqpGasBuffer gb = {0};
  bool done = false, sendComeback = false;
  unsigned comebacks = 0;
  uint64_t deadline = monotonicMs() + 6000;
  while (!interrupted && !done && monotonicMs() < deadline) {
    if (sendComeback) {
      if (comebacks >= 8) { res = LIBUSB_ERROR_TIMEOUT; goto out; }
      size_t cbLen = anqpBuildGasComebackReq(own, ap->bssid, token, req, sizeof(req));
      if (!cbLen) { res = LIBUSB_ERROR_OTHER; goto out; }
      res = anqpSendAction(usb, ap->channel, req, cbLen);
      if (res < 0) goto out;
      comebacks++;
      sendComeback = false;
    }
    int received = 0;
    res = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, 100);
    if (res < 0 && res != LIBUSB_ERROR_TIMEOUT) goto out;
    if (received < 0 || received > (int)sizeof(rxBuf)) { res = LIBUSB_ERROR_IO; goto out; }
    for (size_t off = 0; off + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(rxBuf + off, (size_t)received - off, &rx)) break;
      off += rx.consumed;
      if (rx.bad || rx.c2h) continue;
      struct GasResponse gr;
      if (anqpParseGasResponse(rx.frame, rx.length, own, ap->bssid, token, true, &gr)) continue;
      if (gr.status != 0 && !gr.needComeback) {
        fprintf(stderr, "ANQP GAS query failed: status=%u\n", gr.status);
        res = LIBUSB_ERROR_ACCESS;
        goto out;
      }
      if (gr.needComeback) {
        if (comebacks >= 8) { res = LIBUSB_ERROR_TIMEOUT; goto out; }
        unsigned delayMs = (unsigned)(((uint32_t)gr.comebackDelay * 1024u + 999u) / 1000u);
        if (delayMs > 2000) delayMs = 2000;
        uint64_t now = monotonicMs();
        if (now >= deadline) { res = LIBUSB_ERROR_TIMEOUT; goto out; }
        if (delayMs > deadline - now) delayMs = (unsigned)(deadline - now);
        for (unsigned waited = 0; waited < delayMs && !interrupted; waited += 20)
          usleep(20000);
        sendComeback = true;
        break;
      }
      if (anqpGasBufferAppend(&gb, &gr)) { res = LIBUSB_ERROR_IO; goto out; }
      if (gr.action == WLAN_PA_GAS_COMEBACK_RESP && gr.moreFrags) {
        sendComeback = true;
        break;
      }
      done = true;
      break;
    }
  }
  if (!done) { res = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT; goto out; }
  struct AnqpResult ar;
  if (anqpDecodePayload(gb.data, gb.len, &ar)) {
    fputs("ANQP response malformed\n", stderr);
    res = LIBUSB_ERROR_IO;
    goto out;
  }
  if (outAr) *outAr = ar;
  if (emit) {
    anqpPrintSummary(ap->bssid, &ap->anqp, &ar, passpointRealm);
    if (jsonOutput) anqpPrintJson(ap->bssid, &ap->anqp, &ar, passpointRealm);
    anqpPrintSelectionOutput(ap->bssid, &ar);
  }
  res = 0;
out:
  (void)writeReg(usb, 0x522, 1, 0xff);
  return res;
}

static int anqpScanRadio(libusb_device_handle *usb, const uint8_t efuse[512],
                         unsigned channel, const uint8_t bssid[6]) {
  if (!stationTxChannel(channel)) return LIBUSB_ERROR_NOT_SUPPORTED;
  TRY(setChannel(usb, channel, efuse));
  uint8_t rxBuf[32768];
  struct Beacon target = {0};
  bool found = false;
  uint64_t start = monotonicMs();
  while (!interrupted && !found && monotonicMs() - start < 2000) {
    int received = 0;
    int r = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, 100);
    if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) return r;
    if (received < 0 || received > (int)sizeof(rxBuf)) return LIBUSB_ERROR_IO;
    for (size_t off = 0; off + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(rxBuf + off, (size_t)received - off, &rx)) break;
      off += rx.consumed;
      if (rx.bad || rx.c2h) continue;
      struct Beacon b;
      if (!decodeBeacon(rx.frame, rx.length, &b) && !memcmp(b.bssid, bssid, 6)) {
        target = b;
        if (!target.channel) target.channel = (uint8_t)channel;
        found = true;
        break;
      }
    }
  }
  if (!found) {
    fputs("no beacon heard from target BSSID on channel; refusing unsolicited GAS TX\n", stderr);
    return interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_NOT_FOUND;
  }
  return anqpQueryAp(usb, efuse, &target, true);
}

#endif // T2U_TDLS_ANQP_RADIO
