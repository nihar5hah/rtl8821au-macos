// Passpoint / Hotspot 2.0 credential store and provider selection.
// Included by src/t2u.c after t2u_tdls_anqp.h in three stages:
//   default: credential types, pure provider selection, JSON schema validation
//   T2U_PASSPOINT_STORE: 0600 O_NOFOLLOW file loader and secCfg application
//   T2U_PASSPOINT_SELFTEST: passpointSelftest() (hooked into selftest())

#ifndef T2U_PASSPOINT_H
#if !defined(T2U_PASSPOINT_STORE) && !defined(T2U_PASSPOINT_SELFTEST)
#define T2U_PASSPOINT_H

enum {
  PP_MAX_CREDENTIALS = 16,
  PP_MAX_METHODS = 6,
  PP_STORE_MAX_BYTES = 32768
};

enum {
  PP_EXP_EAP = 1u << 0,
  PP_EXP_IDENTITY = 1u << 1,
  PP_EXP_ANON_IDENTITY = 1u << 2,
  PP_EXP_CA_CERT = 1u << 3,
  PP_EXP_CLIENT_CERT = 1u << 4,
  PP_EXP_PRIVATE_KEY = 1u << 5,
  PP_EXP_PAC_FILE = 1u << 6,
  PP_EXP_PHASE2 = 1u << 7,
  PP_EXP_DOMAIN_MATCH = 1u << 8
};

struct PpCredential {
  char id[65];
  char realm[128];
  uint8_t methodCount, methods[PP_MAX_METHODS]; // IETF EAP types (13, 25, 21, 43, 55, 52).
  char identity[128];
  char anonIdentity[128], caCert[256], clientCert[256], privateKey[256], pacFile[256];
  char phase2[64], domain[128], plmn[8];
  int priority;
  unsigned order; // Original array position.
};

struct PpCredStore {
  struct PpCredential creds[PP_MAX_CREDENTIALS];
  unsigned count;
};

struct PpSelection {
  bool matched;
  int credIndex;          // Index into store->creds[], -1 when unmatched.
  uint8_t eapType;        // Selected IETF EAP type.
  char matchedRealm[128]; // Advertised NAI realm (or domain) that matched.
  char reason[192];       // Human-readable explanation; never contains secrets.
};

#define ppEapMethodName anqpEapMethodShortName

static uint8_t ppEapMethodFromName(const char *s) {
  if (!s) return 0;
  if (!strcmp(s, "tls")) return EAP_TYPE_TLS;
  if (!strcmp(s, "peap")) return EAP_TYPE_PEAP;
  if (!strcmp(s, "ttls")) return EAP_TYPE_TTLS;
  if (!strcmp(s, "fast")) return EAP_TYPE_FAST;
  if (!strcmp(s, "teap")) return EAP_TYPE_TEAP;
  if (!strcmp(s, "pwd")) return EAP_TYPE_PWD;
  return 0;
}

// Preference tiers: TLS (0) > PEAP/TTLS (1) > FAST/TEAP (2) > PWD (3).
static int ppMethodTier(uint8_t eapType) {
  switch (eapType) {
    case EAP_TYPE_TLS: return 0;
    case EAP_TYPE_PEAP:
    case EAP_TYPE_TTLS: return 1;
    case EAP_TYPE_FAST:
    case EAP_TYPE_TEAP: return 2;
    case EAP_TYPE_PWD: return 3;
    default: return 99;
  }
}

static int ppMethodTiebreak(uint8_t eapType) {
  switch (eapType) {
    case EAP_TYPE_TLS: return 0;
    case EAP_TYPE_PEAP: return 1;
    case EAP_TYPE_TTLS: return 2;
    case EAP_TYPE_FAST: return 3;
    case EAP_TYPE_TEAP: return 4;
    case EAP_TYPE_PWD: return 5;
    default: return 6;
  }
}

static int ppSecModeFromEapType(uint8_t eapType) {
  switch (eapType) {
    case EAP_TYPE_TLS: return EAP_MODE_TLS;
    case EAP_TYPE_PEAP: return EAP_MODE_PEAP;
    case EAP_TYPE_TTLS: return EAP_MODE_TTLS;
    case EAP_TYPE_FAST: return EAP_MODE_FAST;
    case EAP_TYPE_TEAP: return EAP_MODE_TEAP;
    case EAP_TYPE_PWD: return EAP_MODE_PWD;
    default: return EAP_MODE_NONE;
  }
}

static uint8_t ppEapTypeFromSecMode(int mode) {
  switch (mode) {
    case EAP_MODE_TLS: return EAP_TYPE_TLS;
    case EAP_MODE_PEAP: return EAP_TYPE_PEAP;
    case EAP_MODE_TTLS: return EAP_TYPE_TTLS;
    case EAP_MODE_FAST: return EAP_TYPE_FAST;
    case EAP_MODE_TEAP: return EAP_TYPE_TEAP;
    case EAP_MODE_PWD: return EAP_TYPE_PWD;
    default: return 0;
  }
}

// Label-boundary suffix match: "sub.corp.example" matches "corp.example", never "orp.example".
static bool ppDomainSuffixMatch(const char *advertised, const char *wanted) {
  if (!advertised || !wanted || !*advertised || !*wanted) return false;
  if (strlen(advertised) > 127 || strlen(wanted) > 127) return false;
  return anqpSingleRealmMatches(advertised, strlen(advertised), wanted);
}

static bool ppCredSupportsMethod(const struct PpCredential *c, uint8_t eapType) {
  if (!c) return false;
  for (unsigned i = 0; i < c->methodCount; i++)
    if (c->methods[i] == eapType) return true;
  return false;
}

// Never silently drop required credential material (TLS key pair, FAST PAC, non-empty identity).
static bool ppCredHasMaterialForMethod(const struct PpCredential *c, uint8_t eapType,
                                        unsigned explicitFlags) {
  if (!c || (!c->identity[0] && !(explicitFlags & PP_EXP_IDENTITY))) return false;
  if (eapType == EAP_TYPE_TLS)
    return (c->clientCert[0] || (explicitFlags & PP_EXP_CLIENT_CERT)) &&
           (c->privateKey[0] || (explicitFlags & PP_EXP_PRIVATE_KEY));
  if (eapType == EAP_TYPE_FAST)
    return c->pacFile[0] || (explicitFlags & PP_EXP_PAC_FILE);
  return true;
}

// Skip SIM/USIM/smartcard-only EAP tuples; this store holds identity/password + cert paths.
// Still inspect already-parsed auth entries even if authTruncated is set.
static bool ppAuthParamsCompatible(const struct AnqpEapMethod *em) {
  if (!em) return true;
  for (unsigned a = 0; a < em->authCount; a++) {
    if (em->auth[a].id == NAI_REALM_EAP_AUTH_CRED_TYPE) {
      uint8_t ct = em->auth[a].value;
      if (ct == NAI_REALM_CRED_TYPE_SIM || ct == NAI_REALM_CRED_TYPE_USIM ||
          ct == NAI_REALM_CRED_TYPE_NFC_SECURE_ELEMENT ||
          ct == NAI_REALM_CRED_TYPE_HARDWARE_TOKEN)
        return false;
    }
  }
  return true;
}

// One-way label-suffix match: advertised "wifi.corp.example" matches cred realm "corp.example",
// but a shorter/rogue advertised label like "com" must never match "corp.example".
static bool ppRealmOrDomainMatch(const char *advertised, const char *wanted) {
  return ppDomainSuffixMatch(advertised, wanted);
}

// Pure provider/credential selection. wantRealm (optional) restricts to --passpoint-realm.
// restrictEapType (optional non-zero IETF EAP type) pins to explicit --eap so explicit flags win.
// Never downgrades to PWD when a stronger intersecting method (with required material) exists.
static struct PpSelection ppSelectCredential(const struct AnqpResult *anqp,
                                             const struct PpCredStore *store,
                                             const char *wantRealm,
                                             uint8_t restrictEapType,
                                             unsigned explicitFlags) {
  struct PpSelection out = {.credIndex = -1};
  snprintf(out.reason, sizeof(out.reason), "no matching credential");
  if (!anqp || !store || !store->count) {
    snprintf(out.reason, sizeof(out.reason), "empty ANQP result or credential store");
    return out;
  }
  int bestTier = 99, bestTie = 99;
  long bestPrio = 0;
  int bestCred = -1;
  char bestRealm[128] = {0};
  unsigned methodRejections = 0;

  for (unsigned ci = 0; ci < store->count && ci < PP_MAX_CREDENTIALS; ci++) {
    const struct PpCredential *c = &store->creds[ci];
    if (!c->realm[0]) continue;
    // wantRealm pre-filter: credential realm and filter may overlap in either direction
    // (advertised NAI labels themselves are strictly suffix-matched below).
    if (wantRealm && *wantRealm && !ppRealmOrDomainMatch(c->realm, wantRealm) &&
        !ppRealmOrDomainMatch(wantRealm, c->realm))
      continue;

    bool credRealmMatched = false;
    int cBestTier = 99, cBestTie = 99;
    uint8_t cBestMethod = 0;
    char cRealm[128] = {0};

    for (unsigned ri = 0; ri < anqp->realmCount; ri++) {
      const struct AnqpRealm *ar = &anqp->realms[ri];
      if (ar->truncated || !ar->name[0]) continue;
      if (!anqpRealmListMatches(ar->name, c->realm))
        continue;
      // Explicit --passpoint-realm must also match this provider label (not just the cred realm).
      if (wantRealm && *wantRealm && !anqpRealmListMatches(ar->name, wantRealm))
        continue;
      credRealmMatched = true;
      const char *p = ar->name;
      while (*p && !cRealm[0]) {
        const char *sep = strchr(p, ';');
        size_t len = sep ? (size_t)(sep - p) : strlen(p);
        if (len < sizeof(cRealm) && len > 0) {
          char label[128];
          memcpy(label, p, len); label[len] = '\0';
          if (ppRealmOrDomainMatch(label, c->realm) &&
              (!wantRealm || !*wantRealm || ppRealmOrDomainMatch(label, wantRealm)))
            snprintf(cRealm, sizeof(cRealm), "%s", label);
        }
        if (!sep) break;
        p = sep + 1;
      }
      for (unsigned ei = 0; ei < ar->eapCount; ei++) {
        uint8_t mt = ar->eapMethods[ei];
        if ((restrictEapType && mt != restrictEapType) || !ppCredSupportsMethod(c, mt)) {
          methodRejections++;
          continue;
        }
        if (!ppCredHasMaterialForMethod(c, mt, explicitFlags)) {
          methodRejections++;
          continue;
        }
        const struct AnqpEapMethod *em = &ar->eaps[ei];
        if (em->method == mt && !ppAuthParamsCompatible(em)) {
          methodRejections++;
          continue;
        }
        int tier = ppMethodTier(mt), tie = ppMethodTiebreak(mt);
        if (tier < cBestTier || (tier == cBestTier && tie < cBestTie)) {
          cBestTier = tier; cBestTie = tie; cBestMethod = mt;
        }
      }
    }

    // Domain-only fallback: provider advertised no matching NAI realm tuple, credential pins domain.
    if (!credRealmMatched && c->domain[0] && anqp->domainCount) {
      bool domOk = false;
      for (unsigned di = 0; di < anqp->domainCount; di++) {
        if (anqp->domainTruncated[di]) continue;
        if (ppRealmOrDomainMatch(anqp->domains[di], c->domain)) domOk = true;
      }
      if (domOk && wantRealm && *wantRealm &&
          !anqpMatchPasspoint(NULL, anqp, wantRealm).matched)
        domOk = false;
      if (domOk) {
        bool anyEapAdvertised = false;
        for (unsigned ri = 0; ri < anqp->realmCount; ri++)
          if (!anqp->realms[ri].truncated && anqp->realms[ri].eapCount) { anyEapAdvertised = true; break; }
        snprintf(cRealm, sizeof(cRealm), "%s", c->domain);
        for (unsigned mi = 0; mi < c->methodCount; mi++) {
          uint8_t mt = c->methods[mi];
          if (restrictEapType && mt != restrictEapType) continue;
          if (!ppCredHasMaterialForMethod(c, mt, explicitFlags)) continue;
          if (anyEapAdvertised) {
            bool methodOk = false;
            for (unsigned ri = 0; ri < anqp->realmCount && !methodOk; ri++) {
              const struct AnqpRealm *ar = &anqp->realms[ri];
              if (ar->truncated) continue;
              for (unsigned ei = 0; ei < ar->eapCount; ei++) {
                if (ar->eapMethods[ei] == mt &&
                    (ar->eaps[ei].method != mt || ppAuthParamsCompatible(&ar->eaps[ei]))) {
                  methodOk = true; break;
                }
              }
            }
            if (!methodOk) continue;
          }
          int tier = ppMethodTier(mt), tie = ppMethodTiebreak(mt);
          if (tier < cBestTier || (tier == cBestTier && tie < cBestTie)) {
            cBestTier = tier; cBestTie = tie; cBestMethod = mt;
          }
        }
      }
    }

    if (!cBestMethod) continue;

    long prioVal = (long)c->priority;
    bool better = bestCred < 0 || cBestTier < bestTier ||
      (cBestTier == bestTier && prioVal > bestPrio) ||
      (cBestTier == bestTier && prioVal == bestPrio && cBestTie < bestTie) ||
      (cBestTier == bestTier && prioVal == bestPrio && cBestTie == bestTie && (int)ci < bestCred);
    if (better) {
      bestTier = cBestTier; bestTie = cBestTie; bestPrio = prioVal; bestCred = (int)ci;
      out.eapType = cBestMethod;
      snprintf(bestRealm, sizeof(bestRealm), "%s", cRealm[0] ? cRealm : c->realm);
    }
  }

  if (bestCred >= 0) {
    out.matched = true;
    out.credIndex = bestCred;
    snprintf(out.matchedRealm, sizeof(out.matchedRealm), "%s", bestRealm);
    snprintf(out.reason, sizeof(out.reason),
             "realm match on %s; selected %s by method preference (tier %d)",
             bestRealm, ppEapMethodName(out.eapType), bestTier);
    return out;
  }
  if (anqp->realmCount || anqp->domainCount)
    snprintf(out.reason, sizeof(out.reason),
             "no credential realm/domain and EAP method intersect advertised providers (%u method mismatches)",
             methodRejections);
  else
    snprintf(out.reason, sizeof(out.reason),
             "provider advertised no NAI realm or domain lists and no credential domain-only match");
  return out;
}

#endif // Pure stage
#endif // T2U_PASSPOINT_H

// Stage 2: JSON credential schema validation, 0600 file loader, secCfg application.
#if defined(T2U_PASSPOINT_STORE) || defined(T2U_PASSPOINT_SELFTEST)
#ifndef T2U_PASSPOINT_STORE_FUNCS
#define T2U_PASSPOINT_STORE_FUNCS
#include "utils/json.h"

static bool ppJsonIsUniqueKeys(const struct json_token *obj) {
  if (!obj || obj->type != JSON_OBJECT) return false;
  for (const struct json_token *t = obj->child; t; t = t->sibling) {
    if (!t->name) return false;
    for (const struct json_token *u = t->sibling; u; u = u->sibling)
      if (u->name && !strcmp(t->name, u->name)) return false;
  }
  return true;
}

static bool ppKeyAllowed(const char *key, const char *const *allowed) {
  if (!key) return false;
  for (unsigned i = 0; allowed[i]; i++)
    if (!strcmp(key, allowed[i])) return true;
  return false;
}

static bool ppCleanStr(const struct json_token *t, char *dst, size_t cap, bool allowEmpty) {
  if (!t || t->type != JSON_STRING || !t->string) return false;
  size_t n = strlen(t->string);
  if (n >= cap || (!allowEmpty && !n)) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)t->string[i];
    if (c < 0x20 || c == 0x7f) return false;
  }
  memcpy(dst, t->string, n + 1);
  return true;
}

static bool ppValidPlmn(const char *s) {
  if (!s || !*s) return false;
  size_t n = strlen(s);
  if (n != 6 && n != 7) return false; // MCC(3)-MNC(2|3)
  for (size_t i = 0; i < n; i++) {
    if (i == 3) { if (s[i] != '-') return false; }
    else if (s[i] < '0' || s[i] > '9') return false;
  }
  return true;
}

static int ppParseCredentialJson(const char *buf, size_t len, struct PpCredStore *out,
                                 char *err, size_t errCap) {
  memset(out, 0, sizeof(*out));
  struct json_token *root = json_parse(buf, len);
  if (!root || root->type != JSON_OBJECT) {
    if (root) json_free(root);
    snprintf(err, errCap, "credential store is not a valid JSON object");
    return -1;
  }
  static const char *const topKeys[] = {"version", "credentials", NULL};
  struct json_token *ver = json_get_member(root, "version");
  struct json_token *arr = json_get_member(root, "credentials");
  int rc = -1;
  if (!ppJsonIsUniqueKeys(root)) {
    snprintf(err, errCap, "duplicate keys in credential store root");
    goto done;
  }
  for (struct json_token *t = root->child; t; t = t->sibling) {
    if (!ppKeyAllowed(t->name, topKeys)) {
      snprintf(err, errCap, "unknown top-level key in credential store");
      goto done;
    }
  }
  if (!ver || ver->type != JSON_NUMBER || ver->number != 1) {
    snprintf(err, errCap, "credential store version must be integer 1");
    goto done;
  }
  if (!arr || arr->type != JSON_ARRAY) {
    snprintf(err, errCap, "credential store credentials must be an array");
    goto done;
  }
  unsigned count = 0;
  for (struct json_token *item = arr->child; item; item = item->sibling) {
    if (count >= PP_MAX_CREDENTIALS) {
      snprintf(err, errCap, "too many credentials (max %u)", (unsigned)PP_MAX_CREDENTIALS);
      goto done;
    }
    if (item->type != JSON_OBJECT || !ppJsonIsUniqueKeys(item)) {
      snprintf(err, errCap, "credential entry %u is not an object or has duplicate keys", count);
      goto done;
    }
    static const char *const credKeys[] = {
      "id", "realm", "eap_methods", "identity", "anonymous_identity", "ca_cert",
      "client_cert", "private_key", "pac_file", "phase2", "priority", "domain", "plmn", NULL
    };
    for (struct json_token *t = item->child; t; t = t->sibling) {
      if (!ppKeyAllowed(t->name, credKeys)) {
        snprintf(err, errCap, "credential entry %u has an unknown/disallowed key (passwords must come from --passphrase-fd or TTY)", count);
        goto done;
      }
    }
    struct PpCredential *c = &out->creds[count];
    struct json_token *jt;
    if (!ppCleanStr(json_get_member(item, "id"), c->id, sizeof(c->id), false)) {
      snprintf(err, errCap, "credential entry %u: missing or invalid id (1..64 chars)", count);
      goto done;
    }
    for (unsigned k = 0; k < count; k++) {
      if (!strcmp(out->creds[k].id, c->id)) {
        snprintf(err, errCap, "duplicate credential id '%s'", c->id);
        goto done;
      }
    }
    if (!ppCleanStr(json_get_member(item, "realm"), c->realm, sizeof(c->realm), false)) {
      snprintf(err, errCap, "credential '%s': realm must be non-empty (<128 chars)", c->id);
      goto done;
    }
    if (!anqpValidRealmArg(c->realm)) {
      snprintf(err, errCap, "credential '%s': invalid realm syntax", c->id);
      goto done;
    }
    jt = json_get_member(item, "eap_methods");
    if (!jt || jt->type != JSON_ARRAY || !jt->child) {
      snprintf(err, errCap, "credential '%s': eap_methods must be a non-empty array", c->id);
      goto done;
    }
    for (struct json_token *m = jt->child; m; m = m->sibling) {
      uint8_t type = m->type == JSON_STRING ? ppEapMethodFromName(m->string) : 0;
      if (!type || c->methodCount >= PP_MAX_METHODS || ppCredSupportsMethod(c, type)) {
        snprintf(err, errCap, "credential '%s': invalid or duplicate eap_methods entry (allowed: tls, peap, ttls, fast, teap, pwd)", c->id);
        goto done;
      }
      c->methods[c->methodCount++] = type;
    }
    if (!ppCleanStr(json_get_member(item, "identity"), c->identity, sizeof(c->identity), false)) {
      snprintf(err, errCap, "credential '%s': identity is required (non-empty, <128 chars)", c->id);
      goto done;
    }
    struct { const char *key; char *dst; size_t cap; } opts[] = {
      {"anonymous_identity", c->anonIdentity, sizeof(c->anonIdentity)},
      {"ca_cert", c->caCert, sizeof(c->caCert)},
      {"client_cert", c->clientCert, sizeof(c->clientCert)},
      {"private_key", c->privateKey, sizeof(c->privateKey)},
      {"pac_file", c->pacFile, sizeof(c->pacFile)},
      {"phase2", c->phase2, sizeof(c->phase2)},
      {"domain", c->domain, sizeof(c->domain)}
    };
    for (unsigned i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
      jt = json_get_member(item, opts[i].key);
      if (!jt) continue;
      if (!ppCleanStr(jt, opts[i].dst, opts[i].cap, true)) {
        snprintf(err, errCap, "credential '%s': invalid value for %s", c->id, opts[i].key);
        goto done;
      }
    }
    if (ppCredSupportsMethod(c, EAP_TYPE_FAST) && !c->pacFile[0]) {
      snprintf(err, errCap, "credential '%s': eap_methods includes 'fast' but pac_file is missing", c->id);
      goto done;
    }
    if (c->pacFile[0]) {
      if (!ppCredSupportsMethod(c, EAP_TYPE_FAST) || !strcmp(c->pacFile, "-") ||
          !strncmp(c->pacFile, "blob://", 7)) {
        snprintf(err, errCap, "credential '%s': pac_file requires eap_methods to include 'fast' and a regular path", c->id);
        goto done;
      }
    }
    if (c->domain[0] && !anqpValidRealmArg(c->domain)) {
      snprintf(err, errCap, "credential '%s': invalid domain syntax", c->id);
      goto done;
    }
    jt = json_get_member(item, "priority");
    if (jt) {
      if (jt->type != JSON_NUMBER || jt->number < -1000 || jt->number > 100000) {
        snprintf(err, errCap, "credential '%s': priority must be an integer in -1000..100000", c->id);
        goto done;
      }
      c->priority = jt->number;
    }
    jt = json_get_member(item, "plmn");
    if (jt) {
      if (jt->type != JSON_STRING || !ppValidPlmn(jt->string) ||
          strlen(jt->string) >= sizeof(c->plmn)) {
        snprintf(err, errCap, "credential '%s': plmn must be MCC-MNC (e.g. 310-410)", c->id);
        goto done;
      }
      snprintf(c->plmn, sizeof(c->plmn), "%s", jt->string);
    }
    c->order = count;
    count++;
  }
  out->count = count;
  rc = 0;
done:
  json_free(root);
  if (rc && out) memset(out, 0, sizeof(*out)); // Clear partial entries on failure.
  return rc;
}

static int ppLoadCredentialStore(const char *path, struct PpCredStore *out, char *err, size_t errCap) {
  if (out) memset(out, 0, sizeof(*out));
  if (!path || !*path || !out) {
    snprintf(err, errCap, "invalid credential store path");
    return -1;
  }
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) {
    if (errno == ELOOP)
      snprintf(err, errCap, "refusing symlink credential store: %s", path);
    else
      snprintf(err, errCap, "cannot open credential store %s: %s", path, strerror(errno));
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
    snprintf(err, errCap, "credential store is not a regular file: %s", path);
    close(fd);
    return -1;
  }
  if (st.st_uid != geteuid() || (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    snprintf(err, errCap, "credential store %s must be owned by you and mode 0600 (group/other permissions forbidden); run chmod 0600", path);
    close(fd);
    return -1;
  }
  if (st.st_size <= 0 || st.st_size > PP_STORE_MAX_BYTES) {
    snprintf(err, errCap, "credential store size invalid (must be 1..%u bytes)", (unsigned)PP_STORE_MAX_BYTES);
    close(fd);
    return -1;
  }
  size_t cap = (size_t)st.st_size;
  char *buf = malloc(cap);
  if (!buf) {
    snprintf(err, errCap, "out of memory reading credential store");
    close(fd);
    return -1;
  }
  size_t got = 0;
  while (got < cap) {
    ssize_t n = read(fd, buf + got, cap - got);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    got += (size_t)n;
  }
  close(fd);
  int rc = got == cap ? ppParseCredentialJson(buf, got, out, err, errCap) : -1;
  if (got != cap) snprintf(err, errCap, "short read on credential store");
  forced_memzero(buf, cap);
  free(buf);
  return rc;
}

// Explicit CLI flags win over credential values (bitmask of PP_EXP_*).
static bool ppApplyCredentialToSecCfg(const struct PpCredential *c, uint8_t eapType,
                                      unsigned explicitFlags) {
  if (!c || !c->identity[0] || !eapType) return false;
  int mode = ppSecModeFromEapType(eapType);
  if (!mode) return false;
  if (!(explicitFlags & PP_EXP_EAP)) secCfg.eapMode = (enum EapMode)mode;
  if (!(explicitFlags & PP_EXP_IDENTITY))
    snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "%s", c->identity);
  if (!(explicitFlags & PP_EXP_ANON_IDENTITY) && c->anonIdentity[0])
    snprintf(secCfg.eapAnonIdentity, sizeof(secCfg.eapAnonIdentity), "%s", c->anonIdentity);
  if (!(explicitFlags & PP_EXP_CA_CERT) && c->caCert[0])
    snprintf(secCfg.eapCaCert, sizeof(secCfg.eapCaCert), "%s", c->caCert);
  if (!(explicitFlags & PP_EXP_CLIENT_CERT) && c->clientCert[0])
    snprintf(secCfg.eapClientCert, sizeof(secCfg.eapClientCert), "%s", c->clientCert);
  if (!(explicitFlags & PP_EXP_PRIVATE_KEY) && c->privateKey[0])
    snprintf(secCfg.eapPrivateKey, sizeof(secCfg.eapPrivateKey), "%s", c->privateKey);
  if (!(explicitFlags & PP_EXP_PAC_FILE) && c->pacFile[0] && eapType == EAP_TYPE_FAST)
    snprintf(secCfg.eapPacFile, sizeof(secCfg.eapPacFile), "%s", c->pacFile);
  if (!(explicitFlags & PP_EXP_PHASE2) && c->phase2[0])
    snprintf(secCfg.eapPhase2, sizeof(secCfg.eapPhase2), "%s", c->phase2);
  if (!(explicitFlags & PP_EXP_DOMAIN_MATCH)) {
    const char *dom = c->domain[0] ? c->domain : c->realm;
    if (dom[0])
      snprintf(secCfg.eapDomainSuffix, sizeof(secCfg.eapDomainSuffix), "%s", dom);
  }
  return true;
}

static bool ppValidateResolvedEapConfig(void) {
  if (secCfg.eapMode == EAP_MODE_NONE || !secCfg.eapIdentity[0]) return false;
  if (secCfg.openMode || secCfg.wpa3Mode || secCfg.oweMode || secCfg.wepMode || secCfg.wpa1Mode)
    return false;
  if (secCfg.eapMode == EAP_MODE_TLS && (!secCfg.eapClientCert[0] || !secCfg.eapPrivateKey[0]))
    return false;
  if (secCfg.eapPacFile[0] && secCfg.eapMode != EAP_MODE_FAST) return false;
  if (secCfg.eapMode == EAP_MODE_FAST && !secCfg.eapPacFile[0]) return false;
  return true;
}

#endif // T2U_PASSPOINT_STORE_FUNCS
#endif // T2U_PASSPOINT_STORE || T2U_PASSPOINT_SELFTEST

// Stage 3: offline selftest for parser + selection + store validator.
#if defined(T2U_PASSPOINT_SELFTEST)

static size_t ppTestAppendTlv(uint8_t *buf, size_t off, uint16_t id, const uint8_t *body, size_t len) {
  WPA_PUT_LE16(buf + off, id);
  WPA_PUT_LE16(buf + off + 2, (uint16_t)len);
  if (len) memcpy(buf + off + 4, body, len);
  return off + 4 + len;
}

static int passpointSelftest(void) {
  if (ppEapMethodFromName("tls") != EAP_TYPE_TLS || ppEapMethodFromName("peap") != EAP_TYPE_PEAP ||
      ppEapMethodFromName("ttls") != EAP_TYPE_TTLS || ppEapMethodFromName("fast") != EAP_TYPE_FAST ||
      ppEapMethodFromName("teap") != EAP_TYPE_TEAP || ppEapMethodFromName("pwd") != EAP_TYPE_PWD ||
      ppEapMethodFromName("bogus") != 0 || ppEapMethodFromName("") != 0)
    return 1;;

  uint8_t payload[2048];
  size_t p = 0;
  const uint8_t venue[] = {2, 1, 10, 'e', 'n', 'g', 'C', 'a', 'f', 'e', ' ', 'L', 'a'};
  p = ppTestAppendTlv(payload, p, ANQP_VENUE_NAME, venue, sizeof(venue));
  uint8_t nauthBuf[11] = {0, 8, 0, 'h', 't', 't', 'p', ':', '/', '/', 'x'};
  p = ppTestAppendTlv(payload, p, ANQP_NETWORK_AUTH_TYPE, nauthBuf, sizeof(nauthBuf));
  const uint8_t roam[] = {3, 0x5a, 0x03, 0xbd, 3, 0x00, 0x50, 0xf2};
  p = ppTestAppendTlv(payload, p, ANQP_ROAMING_CONSORTIUM, roam, sizeof(roam));

  uint8_t nai[256];
  WPA_PUT_LE16(nai, 2);
  size_t nOff = 2;
  uint8_t r0body[128];
  size_t r0 = 0;
  r0body[r0++] = 0; r0body[r0++] = 12;
  memcpy(r0body + r0, "corp.example", 12); r0 += 12;
  r0body[r0++] = 4; // PEAP (with auth params), TLS (cert), TTLS (PAP), PWD
  r0body[r0++] = 8; r0body[r0++] = 25; r0body[r0++] = 2;
  r0body[r0++] = 3; r0body[r0++] = 1; r0body[r0++] = 26;
  r0body[r0++] = 2; r0body[r0++] = 1; r0body[r0++] = 4;
  r0body[r0++] = 5; r0body[r0++] = 13; r0body[r0++] = 1;
  r0body[r0++] = 5; r0body[r0++] = 1; r0body[r0++] = 6;
  r0body[r0++] = 5; r0body[r0++] = 21; r0body[r0++] = 1;
  r0body[r0++] = 2; r0body[r0++] = 1; r0body[r0++] = 1;
  r0body[r0++] = 2; r0body[r0++] = 52; r0body[r0++] = 0;
  WPA_PUT_LE16(nai + nOff, (uint16_t)r0); nOff += 2;
  memcpy(nai + nOff, r0body, r0); nOff += r0;

  const char *r1name = "partner.net;edu.partner.net";
  size_t r1dlen = 2 + strlen(r1name) + 1 + 6; // enc+rlen(2) + name + eapCount(1) + 2 tuples(6)
  WPA_PUT_LE16(nai + nOff, (uint16_t)r1dlen); nOff += 2;
  nai[nOff++] = 0; nai[nOff++] = (uint8_t)strlen(r1name);
  memcpy(nai + nOff, r1name, strlen(r1name)); nOff += strlen(r1name);
  nai[nOff++] = 2; nai[nOff++] = 2; nai[nOff++] = 55; nai[nOff++] = 0; nai[nOff++] = 2; nai[nOff++] = 25; nai[nOff++] = 0; // TEAP (55), PEAP (25)
  p = ppTestAppendTlv(payload, p, ANQP_NAI_REALM, nai, nOff);

  const uint8_t doms[] = {17, 'w', 'i', 'f', 'i', '.', 'c', 'o', 'r', 'p', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
  p = ppTestAppendTlv(payload, p, ANQP_DOMAIN_NAME, doms, sizeof(doms));

  uint8_t hsOp[19] = {0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_OPERATOR_FRIENDLY_NAME, 0,
                      12, 'e', 'n', 'g', 0, 0, 0, 0, 0, 0, 0, 0, 0};
  memcpy(hsOp + 10, "CafeHot2G", 9);
  p = ppTestAppendTlv(payload, p, ANQP_VENDOR_SPECIFIC, hsOp, 6 + 1 + 12);

  uint8_t hsWan[19] = {0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_WAN_METRICS, 0};
  hsWan[6] = 0x00;
  WPA_PUT_LE32(hsWan + 7, 100000);
  WPA_PUT_LE32(hsWan + 11, 50000);
  hsWan[15] = 10; hsWan[16] = 20; WPA_PUT_LE16(hsWan + 17, 30);
  p = ppTestAppendTlv(payload, p, ANQP_VENDOR_SPECIFIC, hsWan, 19);

  uint8_t hsCc[14] = {0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_CONNECTION_CAPABILITY, 0,
                      6, 0xbb, 0x01, 1, 17, 0xf4, 0x01, 2};
  p = ppTestAppendTlv(payload, p, ANQP_VENDOR_SPECIFIC, hsCc, 14);

  uint8_t hsCap[9] = {0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_CAPABILITY_LIST, 0, 2, 3, 4};
  p = ppTestAppendTlv(payload, p, ANQP_VENDOR_SPECIFIC, hsCap, 9);

  uint8_t hsOcl[8] = {0x50, 0x6f, 0x9a, HS20_ANQP_OUI_TYPE, HS20_STYPE_OPERATING_CLASS, 0, 115, 121};
  p = ppTestAppendTlv(payload, p, ANQP_VENDOR_SPECIFIC, hsOcl, 8);

  struct AnqpResult ar;
  if (anqpDecodePayload(payload, p, &ar)) return 1;;
  if (!ar.hasOperatorFriendlyName || strcmp(ar.operators[0].name, "CafeHot2G") ||
      !ar.hasWanMetrics || ar.wanDownlinkSpeed != 100000 || ar.wanUplinkSpeed != 50000 ||
      ar.wanLoadDuration != 30 || !ar.hasConnectionCapability || ar.connCapCount != 2 ||
      ar.connCaps[0].port != 443 || ar.connCaps[0].status != 1 || ar.connCaps[1].proto != 17 ||
      !ar.hasHs20CapabilityList || ar.hs20CapCount != 3 || !ar.hasOperatingClass ||
      ar.opClassCount != 2 || ar.opClasses[1] != 121)
    return 1;;
  if (ar.realmCount != 2 || strcmp(ar.realms[0].name, "corp.example") ||
      ar.realms[0].eapCount != 4 || ar.realms[0].eaps[0].method != 25 ||
      ar.realms[0].eaps[0].authCount != 2 || ar.realms[0].eaps[0].auth[0].id != 3 ||
      ar.realms[0].eaps[0].auth[0].value != 26)
    return 1;;

  struct AnqpResult bad;
  uint8_t bad1[] = {HS20_STYPE_WAN_METRICS, 0, 1, 2};
  if (!anqpDecodeHs20Vendor(bad1, sizeof(bad1), &bad)) return 1;;
  uint8_t bad2[] = {HS20_STYPE_OPERATOR_FRIENDLY_NAME, 0, 2, 'e', 'n'};
  if (!anqpDecodeHs20Vendor(bad2, sizeof(bad2), &bad)) return 1;;
  uint8_t bad3[] = {HS20_STYPE_CONNECTION_CAPABILITY, 0, 6, 0xbb, 0x01, 9};
  if (!anqpDecodeHs20Vendor(bad3, sizeof(bad3), &bad)) return 1;;
  uint8_t unkSub[] = {99, 0, 1, 2, 3};
  if (anqpDecodeHs20Vendor(unkSub, sizeof(unkSub), &bad)) return 1;;
  uint8_t unkVendTlv[4 + 6];
  size_t uvLen = ppTestAppendTlv(unkVendTlv, 0, ANQP_VENDOR_SPECIFIC,
                                 (const uint8_t[]){0x00, 0x50, 0xf2, 0x11, 3, 0}, 6);
  if (anqpDecodePayload(unkVendTlv, uvLen, &bad)) return 1;;
  uint8_t shortVend[4 + 2];
  size_t svLen = ppTestAppendTlv(shortVend, 0, ANQP_VENDOR_SPECIFIC, (const uint8_t[]){0x50, 0x6f}, 2);
  if (!anqpDecodePayload(shortVend, svLen, &bad)) return 1;;

  const uint8_t hs20Ie[] = {221, 7, 0x50, 0x6f, 0x9a, 0x10, 0x14, 0x34, 0x12};
  struct AnqpBeaconInfo bi;
  anqpParseBeaconIes(hs20Ie, sizeof(hs20Ie), &bi);
  if (!bi.hasHs20Indication || bi.hs20Release != 2 || !bi.hs20DomainIdPresent ||
      bi.hs20DgafDisabled || bi.hs20DomainId != 0x1234 || bi.hs20PpsMoIdPresent)
    return 1;;
  const uint8_t hs20BadIe[] = {221, 6, 0x50, 0x6f, 0x9a, 0x10, 0x14, 0x00};
  anqpParseBeaconIes(hs20BadIe, sizeof(hs20BadIe), &bi);
  if (bi.hasHs20Indication) return 1;;

  // Selection logic.
  struct PpCredStore store = {0};
  store.count = 4;
  struct PpCredential *c0 = &store.creds[0];
  snprintf(c0->id, sizeof(c0->id), "pwd-cred");
  snprintf(c0->realm, sizeof(c0->realm), "corp.example");
  c0->methods[0] = EAP_TYPE_PWD; c0->methodCount = 1;
  snprintf(c0->identity, sizeof(c0->identity), "u0");
  c0->priority = 100;

  struct PpCredential *c1 = &store.creds[1];
  snprintf(c1->id, sizeof(c1->id), "peap-cred");
  snprintf(c1->realm, sizeof(c1->realm), "corp.example");
  c1->methods[0] = EAP_TYPE_PEAP; c1->methods[1] = EAP_TYPE_TTLS; c1->methodCount = 2;
  snprintf(c1->identity, sizeof(c1->identity), "u1");
  c1->priority = 5;

  struct PpCredential *c2 = &store.creds[2];
  snprintf(c2->id, sizeof(c2->id), "tls-cred");
  snprintf(c2->realm, sizeof(c2->realm), "corp.example");
  c2->methods[0] = EAP_TYPE_TLS; c2->methods[1] = EAP_TYPE_TEAP; c2->methodCount = 2;
  snprintf(c2->identity, sizeof(c2->identity), "u2");

  struct PpCredential *c3 = &store.creds[3];
  snprintf(c3->id, sizeof(c3->id), "partner-cred");
  snprintf(c3->realm, sizeof(c3->realm), "partner.net");
  c3->methods[0] = EAP_TYPE_PEAP; c3->methodCount = 1;
  snprintf(c3->identity, sizeof(c3->identity), "u3");

  struct PpSelection sel = ppSelectCredential(&ar, &store, NULL, 0, 0);
  if (!sel.matched || sel.credIndex != 1 || sel.eapType != EAP_TYPE_PEAP) return 1;;
  snprintf(c2->clientCert, sizeof(c2->clientCert), "/tmp/c.pem");
  snprintf(c2->privateKey, sizeof(c2->privateKey), "/tmp/k.pem");
  sel = ppSelectCredential(&ar, &store, NULL, 0, 0);
  if (!sel.matched || sel.credIndex != 2 || sel.eapType != EAP_TYPE_TLS) return 1;;
  sel = ppSelectCredential(&ar, &store, "edu.partner.net", 0, 0);
  if (!sel.matched || sel.credIndex != 3 || sel.eapType != EAP_TYPE_PEAP) return 1;;
  sel = ppSelectCredential(&ar, &store, "partner.net", 0, 0);
  if (!sel.matched || sel.credIndex != 3 || sel.eapType != EAP_TYPE_PEAP) return 1;;
  sel = ppSelectCredential(&ar, &store, "notpartner.net", 0, 0);
  if (sel.matched) return 1;;
  // Explicit restrictEapType (user passed --eap pwd) wins over higher-tier credentials.
  sel = ppSelectCredential(&ar, &store, NULL, EAP_TYPE_PWD, 0);
  if (!sel.matched || sel.credIndex != 0 || sel.eapType != EAP_TYPE_PWD) return 1;;

  struct AnqpResult fake = {0};
  fake.hasNaiRealm = true; fake.realmCount = 1;
  snprintf(fake.realms[0].name, sizeof(fake.realms[0].name), "evilcorp.example");
  fake.realms[0].eapMethods[0] = EAP_TYPE_PEAP; fake.realms[0].eaps[0].method = EAP_TYPE_PEAP; fake.realms[0].eapCount = 1;
  sel = ppSelectCredential(&fake, &store, NULL, 0, 0);
  if (sel.matched) return 1;;
  snprintf(fake.realms[0].name, sizeof(fake.realms[0].name), "sub.corp.example");
  sel = ppSelectCredential(&fake, &store, NULL, 0, 0);
  if (!sel.matched || strcmp(sel.matchedRealm, "sub.corp.example")) return 1;;
  struct AnqpResult simOnly = fake;
  simOnly.realms[0].eaps[0].authCount = 1;
  simOnly.realms[0].eaps[0].auth[0].id = NAI_REALM_EAP_AUTH_CRED_TYPE;
  simOnly.realms[0].eaps[0].auth[0].value = NAI_REALM_CRED_TYPE_SIM;
  sel = ppSelectCredential(&simOnly, &store, NULL, 0, 0);
  if (sel.matched) return 1;
  // Truncated auth list must still reject if a parsed entry forbids the credential.
  simOnly.realms[0].eaps[0].authTruncated = true;
  sel = ppSelectCredential(&simOnly, &store, NULL, 0, 0);
  if (sel.matched) return 1;
  // Domain-only fallback must not pick an incompatible EAP method when realms advertise EAP methods.
  struct PpCredStore domStore = {0};
  domStore.count = 1;
  snprintf(domStore.creds[0].id, sizeof(domStore.creds[0].id), "dom-peap");
  snprintf(domStore.creds[0].realm, sizeof(domStore.creds[0].realm), "other.org");
  snprintf(domStore.creds[0].domain, sizeof(domStore.creds[0].domain), "wifi.corp.example");
  domStore.creds[0].methods[0] = EAP_TYPE_PEAP; domStore.creds[0].methodCount = 1;
  snprintf(domStore.creds[0].identity, sizeof(domStore.creds[0].identity), "u@other.org");
  struct AnqpResult domMismatch = {0};
  domMismatch.hasNaiRealm = true; domMismatch.realmCount = 1;
  snprintf(domMismatch.realms[0].name, sizeof(domMismatch.realms[0].name), "unrelated.example");
  domMismatch.realms[0].eapMethods[0] = EAP_TYPE_TLS; domMismatch.realms[0].eaps[0].method = EAP_TYPE_TLS;
  domMismatch.realms[0].eapCount = 1;
  domMismatch.domainCount = 1;
  snprintf(domMismatch.domains[0], sizeof(domMismatch.domains[0]), "wifi.corp.example");
  if (ppSelectCredential(&domMismatch, &domStore, NULL, 0, 0).matched) return 1;
  domMismatch.realms[0].eapMethods[0] = EAP_TYPE_PEAP; domMismatch.realms[0].eaps[0].method = EAP_TYPE_PEAP;
  if (!ppSelectCredential(&domMismatch, &domStore, NULL, 0, 0).matched) return 1;

  // Credential file permissions / schema / symlink checks.
  char dir[] = "/tmp/t2u-pp-test.XXXXXX";
  if (!mkdtemp(dir)) return 1;;
  char credPath[160], linkPath[160];
  snprintf(credPath, sizeof(credPath), "%s/cred.json", dir);
  snprintf(linkPath, sizeof(linkPath), "%s/link.json", dir);
  const char *jsonText =
    "{\"version\":1,\"credentials\":["
    "{\"id\":\"c-tls\",\"realm\":\"corp.example\",\"eap_methods\":[\"tls\"],"
    "\"identity\":\"alice@corp.example\",\"client_cert\":\"/tmp/cc.pem\",\"private_key\":\"/tmp/k.pem\","
    "\"ca_cert\":\"/tmp/ca.pem\",\"priority\":7},"
    "{\"id\":\"c-peap\",\"realm\":\"corp.example\",\"eap_methods\":[\"peap\"],"
    "\"identity\":\"bob@corp.example\",\"phase2\":\"auth=MSCHAPV2\"}]}";
  int wfd = open(credPath, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (wfd < 0 || write(wfd, jsonText, strlen(jsonText)) != (ssize_t)strlen(jsonText) || close(wfd)) return 1;;

  struct PpCredStore loaded;
  char err[256];
  if (ppLoadCredentialStore(credPath, &loaded, err, sizeof(err))) {
    fprintf(stderr, "passpointSelftest load failed: %s\n", err);
    unlink(credPath); rmdir(dir);
    return 1;;
  }
  if (loaded.count != 2 || strcmp(loaded.creds[0].id, "c-tls") || loaded.creds[0].priority != 7 ||
      loaded.creds[0].methods[0] != EAP_TYPE_TLS || strcmp(loaded.creds[1].phase2, "auth=MSCHAPV2")) {
    unlink(credPath); rmdir(dir);
    return 1;;
  }
  sel = ppSelectCredential(&ar, &loaded, NULL, 0, 0);
  if (!sel.matched || strcmp(loaded.creds[sel.credIndex].id, "c-tls") || sel.eapType != EAP_TYPE_TLS) {
    unlink(credPath); rmdir(dir);
    return 1;;
  }
  chmod(credPath, 0644);
  bool permRefused = ppLoadCredentialStore(credPath, &loaded, err, sizeof(err)) != 0;
  chmod(credPath, 0600);
  if (!permRefused || symlink(credPath, linkPath)) {
    unlink(linkPath); unlink(credPath); rmdir(dir);
    return 1;;
  }
  bool symRefused = ppLoadCredentialStore(linkPath, &loaded, err, sizeof(err)) != 0;
  unlink(linkPath);

  const char *badDocs[] = {
    "{\"version\":2,\"credentials\":[]}",
    "{\"version\":1,\"credentials\":[{\"id\":\"x\",\"realm\":\"r.example\",\"eap_methods\":[\"md5\"],\"identity\":\"u\"}]}",
    "{\"version\":1,\"credentials\":[{\"id\":\"x\",\"realm\":\"r.example\",\"eap_methods\":[\"peap\"],\"identity\":\"u\",\"password\":\"cleartext\"}]}",
    "{\"version\":1,\"credentials\":[{\"id\":\"x\",\"realm\":\"\",\"eap_methods\":[\"peap\"],\"identity\":\"u\"}]}",
    "{\"version\":1,\"credentials\":[{\"id\":\"x\",\"realm\":\"r.example\",\"eap_methods\":[\"peap\"],\"identity\":\"u\",\"pac_file\":\"/tmp/p\"}]}",
    "{\"version\":1,\"credentials\":[{\"id\":\"x\",\"realm\":\"r.example\",\"eap_methods\":[\"peap\"],\"identity\":\"u\"},{\"id\":\"x\",\"realm\":\"r2.example\",\"eap_methods\":[\"peap\"],\"identity\":\"u2\"}]}"
  };
  int badOk = 1;
  for (unsigned i = 0; i < sizeof(badDocs) / sizeof(badDocs[0]); i++) {
    int fd = open(credPath, O_WRONLY | O_TRUNC | O_NOFOLLOW);
    if (fd < 0) { badOk = 0; break; }
    ssize_t wn = write(fd, badDocs[i], strlen(badDocs[i]));
    close(fd);
    if (wn != (ssize_t)strlen(badDocs[i]) ||
        !ppLoadCredentialStore(credPath, &loaded, err, sizeof(err))) { badOk = 0; break; }
  }
  unlink(credPath); rmdir(dir);
  if (!symRefused || !badOk) return 1;;

  puts("PASS: Passpoint ANQP HS 2.0 vendor parsing, bounds checks, 0600 store validation, and provider/credential selection");
  return 0;
}

#endif // T2U_PASSPOINT_SELFTEST
