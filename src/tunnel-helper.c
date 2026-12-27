// SPDX-License-Identifier: BSD-3-Clause
// Temporary privileged setup only: no USB, Wi-Fi keys or packet parsing.
#include <arpa/inet.h>
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t interrupted;
// Async-signal-safe: only records the request. The main loop and command()
// observe the flag and run cleanup on the normal path.
static void stop(int sig) { (void)sig; interrupted = 1; }

static void installSignalHandlers(void) {
  struct sigaction stopAction = {0};
  stopAction.sa_handler = stop;
  sigemptyset(&stopAction.sa_mask);
  stopAction.sa_flags = 0; // No SA_RESTART: poll()/recv()/waitpid() must wake promptly.
  (void)sigaction(SIGINT, &stopAction, NULL);
  (void)sigaction(SIGTERM, &stopAction, NULL);
  (void)sigaction(SIGHUP, &stopAction, NULL);
  struct sigaction ignore = {0};
  ignore.sa_handler = SIG_IGN;
  sigemptyset(&ignore.sa_mask);
  ignore.sa_flags = 0;
  (void)sigaction(SIGPIPE, &ignore, NULL);
}

static bool validAddress(uint32_t ip) {
  return ip >> 24 && ip >> 24 != 127 && ip >> 24 < 224;
}

// Kernel-assigned utun names are "utun" followed by decimal digits. Reject
// anything else before using the name in argv or a DynamicStore key.
static bool validInterfaceName(const char *name) {
  if (!name || strncmp(name, "utun", 4)) return false;
  const char *p = name + 4;
  if (!*p) return false;
  for (; *p; p++) if (*p < '0' || *p > '9') return false;
  return (size_t)(p - name) < IFNAMSIZ;
}

// Builds State:/Network/Service/t2u-<ifName>/<suffix>; the same key list is
// used for registration and for removal in clearSessionDns().
static bool serviceKey(char *out, size_t size, const char *ifName, const char *suffix) {
  if (!out || !size || !validInterfaceName(ifName) || !suffix || !*suffix) return false;
  int n = snprintf(out, size, "State:/Network/Service/t2u-%s/%s", ifName, suffix);
  return n > 0 && (size_t)n < size;
}

static bool validIpv6(const struct in6_addr *addr, bool allowLinkLocal) {
  if (!addr || IN6_IS_ADDR_UNSPECIFIED(addr) || IN6_IS_ADDR_LOOPBACK(addr) ||
      IN6_IS_ADDR_MULTICAST(addr) || IN6_IS_ADDR_V4MAPPED(addr)) return false;
  if (!allowLinkLocal && IN6_IS_ADDR_LINKLOCAL(addr)) return false;
  return true;
}

static int command(char *const argv[], unsigned timeoutMs, bool cancelable) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (!pid) {
    int nullFd = open("/dev/null", O_RDONLY);
    if (nullFd >= 0) {
      if (dup2(nullFd, STDIN_FILENO) < 0) _exit(127);
      if (nullFd != STDIN_FILENO) close(nullFd);
    }
    // Keep the helper's stdout clean (it may be t2u NDJSON); child diagnostics
    // still reach the terminal through stderr.
    if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) _exit(127);
    char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    execve(argv[0], argv, env);
    _exit(127);
  }
  int status;
  struct timespec start, now;
  if (clock_gettime(CLOCK_MONOTONIC, &start)) {
    // Without a monotonic clock the timeout cannot be bounded: kill and reap
    // synchronously so no zombie is left behind.
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return -1;
  }
  bool killed = false;
  for (;;) {
    pid_t finished = waitpid(pid, &status, WNOHANG);
    if (finished == pid) {
      if (killed) return -2;
      return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
    }
    if (finished < 0 && errno != EINTR) return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
      if (!killed) kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      return -2;
    }
    int64_t elapsed = (now.tv_sec - start.tv_sec) * 1000 +
      (now.tv_nsec - start.tv_nsec) / 1000000;
    if (!killed && (elapsed >= timeoutMs || (cancelable && interrupted))) {
      kill(pid, SIGKILL);
      killed = true; start = now;
    } else if (killed && elapsed >= 1000) {
      (void)waitpid(pid, &status, WNOHANG);
      return -2;
    }
    usleep(10000);
  }
}

static int parseSudoUid(const char *raw, uid_t *out) {
  if (!raw || !out || *raw < '1' || *raw > '9') return -1;
  errno = 0;
  char *end = NULL;
  unsigned long long parsed = strtoull(raw, &end, 10);
  if (errno || !end || *end || parsed == 0 || parsed > (unsigned long long)UINT32_MAX) return -1;
  uid_t uid = (uid_t)parsed;
  if ((unsigned long long)uid != parsed) return -1;
  *out = uid;
  return 0;
}

static int openVerifiedSocketDir(const char *path, char *name, size_t nameSize, uid_t *owner) {
  struct sockaddr_un address;
  size_t length = path ? strlen(path) : 0;
  if (!length || length >= sizeof(address.sun_path)) return -1;
  if (strncmp(path, "/tmp/t2u-", 9) != 0 || strstr(path, "..")) return -1;
  const char *dirStart = path + 5;
  const char *slash = strchr(dirStart, '/');
  if (!slash || slash <= dirStart + 4) return -1;
  const char *base = slash + 1;
  if (!*base || strchr(base, '/') || !strcmp(base, ".")) return -1;
  for (const unsigned char *p = (const unsigned char *)dirStart; *p; p++)
    if (*p <= 0x20 || *p >= 0x7f) return -1;
  char parent[sizeof(address.sun_path)];
  size_t parentLength = (size_t)(slash - path);
  memcpy(parent, path, parentLength);
  parent[parentLength] = 0;
  int dirFd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirFd < 0) return -1;
  struct stat dirInfo, info;
  if (fstat(dirFd, &dirInfo) || !S_ISDIR(dirInfo.st_mode) ||
      !dirInfo.st_uid || (dirInfo.st_mode & 0777) != 0700 ||
      fstatat(dirFd, base, &info, AT_SYMLINK_NOFOLLOW) || !S_ISSOCK(info.st_mode) ||
      info.st_uid != dirInfo.st_uid || (info.st_mode & 077)) {
    close(dirFd);
    return -1;
  }
  if (name && nameSize) {
    size_t baseLength = strlen(base);
    if (baseLength >= nameSize) { close(dirFd); return -1; }
    memcpy(name, base, baseLength + 1);
  }
  *owner = info.st_uid;
  return dirFd;
}

static bool validSocketPath(const char *path, uid_t *owner) {
  int dirFd = openVerifiedSocketDir(path, NULL, 0, owner);
  if (dirFd < 0) return false;
  close(dirFd);
  return true;
}

static int sendDescriptor(int socket, int fd, const char name[IFNAMSIZ]) {
  struct iovec iov = {.iov_base=(void *)name, .iov_len=IFNAMSIZ};
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
  struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
    .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(header), &fd, sizeof(fd));
  return sendmsg(socket, &message, 0) == IFNAMSIZ ? 0 : -1;
}

// One transition at a time; configuration is forbidden until old-session cleanup.
// Active sessions also accept '6' (IPv6 SLAAC/LL update) and 'N' (DNS server list).
static int watchPeer(int peer, int timeoutMs, bool active) {
  while (!interrupted) {
    struct pollfd p = {.fd=peer, .events=POLLIN};
    int ready = poll(&p, 1, timeoutMs);
    if (ready < 0) { if (errno == EINTR) continue; return -1; }
    if (ready == 0) return -1;
    char byte;
    ssize_t n = recv(peer, &byte, 1, 0);
    if (!n) return 0;
    if (n != 1) return -1;
    if (active && (byte == 'D' || byte == '6' || byte == 'N')) return byte;
    if (!active && byte == 'C') return byte;
    if (byte != 'H') return -1;
  }
  return -1;
}

struct Request { struct in_addr local, remote; };
struct Request6 {
  uint8_t flags; // bit 0: has link-local, bit 1: has global, bit 2: has dns6[0], bit 3: has dns6[1]
  uint8_t reserved;
  struct in6_addr ll6, global6, dns6[2];
};

// Pure bounds-checked parsers for the fixed-size IPC messages. The wire size
// must match exactly; a short or oversized buffer is rejected.
static int parseRequest(const void *data, size_t length, uint32_t pinnedTarget,
                        struct Request *request) {
  if (!data || !request || length != sizeof(*request)) return -1;
  memcpy(request, data, sizeof(*request));
  if (request->local.s_addr) {
    if (!validAddress(ntohl(request->local.s_addr)) ||
        (request->remote.s_addr && !validAddress(ntohl(request->remote.s_addr))) ||
        request->local.s_addr == request->remote.s_addr ||
        (pinnedTarget != UINT32_MAX && pinnedTarget != request->remote.s_addr)) return -1;
  } else {
    // IPv6-only session: local=0, remote=0.
    if (request->remote.s_addr || (pinnedTarget != UINT32_MAX && pinnedTarget != 0)) return -1;
  }
  return 0;
}

static int parseRequest6(const void *data, size_t length, struct Request6 *req) {
  if (!data || !req || length != sizeof(*req)) return -1;
  memcpy(req, data, sizeof(*req));
  if ((req->flags & ~0x0fu) || req->reserved) return -1;
  if (!(req->flags & 1) || !IN6_IS_ADDR_LINKLOCAL(&req->ll6)) return -1;
  if ((req->flags & 2) && !validIpv6(&req->global6, false)) return -1;
  if ((req->flags & 4) && !validIpv6(&req->dns6[0], true)) return -1;
  if ((req->flags & 8) && !validIpv6(&req->dns6[1], true)) return -1;
  return 0;
}

static int readRequest(int peer, uint32_t pinnedTarget, struct Request *request) {
  struct Request raw;
  if (recv(peer, &raw, sizeof(raw), MSG_WAITALL) != sizeof(raw)) return -1;
  return parseRequest(&raw, sizeof(raw), pinnedTarget, request);
}

static int readRequest6(int peer, struct Request6 *req) {
  struct Request6 raw;
  if (recv(peer, &raw, sizeof(raw), MSG_WAITALL) != sizeof(raw)) return -1;
  return parseRequest6(&raw, sizeof(raw), req);
}

static void routeArguments(char *args[10], char *operation, char *target, char *name,
                           bool general) {
  char *values[] = {"/sbin/route", "-n", operation, general ? "-net" : "-host",
    general ? "0.0.0.0/0" : target, "-interface", name, "-ifscope", name, NULL};
  memcpy(args, values, sizeof(values));
}

static void splitDefaultArgs(char *args[8], char *operation, bool ipv6, bool highHalf, char *name) {
  char *values[] = {"/sbin/route", "-n", operation, ipv6 ? "-inet6" : "-net",
    ipv6 ? (highHalf ? "8000::/1" : "::/1") : (highHalf ? "128.0.0.0/1" : "0.0.0.0/1"),
    "-interface", name, NULL};
  memcpy(args, values, sizeof(values));
}

// Ephemeral DynamicStore network service (Interface, IPv4, IPv6, DNS) using
// kSCDynamicStoreUseSessionKeys so even SIGKILL automatically removes every key.
struct DnsState {
  SCDynamicStoreRef store;
  CFStringRef key, ipv4Key, ipv6Key, ifKey;
  bool active, ipv4Active, ipv6Active, ifActive;
};

static bool ensureSessionStore(struct DnsState *dns) {
  if (dns->store) return true;
  const void *optKeys[] = {kSCDynamicStoreUseSessionKeys};
  const void *optVals[] = {kCFBooleanTrue};
  CFDictionaryRef opts = CFDictionaryCreate(kCFAllocatorDefault, optKeys, optVals, 1,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (!opts) return false;
  dns->store = SCDynamicStoreCreateWithOptions(kCFAllocatorDefault, CFSTR("t2u-tunnel"), opts, NULL, NULL);
  CFRelease(opts);
  return dns->store != NULL;
}

static void setSessionIpv4(struct DnsState *dns, const char *ifName,
                           const char *localIp, bool overridePrimary) {
  if (!ensureSessionStore(dns)) return;
  char keyBuf[64];
  if (!dns->ifKey && serviceKey(keyBuf, sizeof(keyBuf), ifName, "Interface"))
    dns->ifKey = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
  if (!dns->ipv4Key && serviceKey(keyBuf, sizeof(keyBuf), ifName, "IPv4"))
    dns->ipv4Key = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
  CFStringRef ifStr = CFStringCreateWithCString(kCFAllocatorDefault, ifName, kCFStringEncodingUTF8);
  CFStringRef ipStr = CFStringCreateWithCString(kCFAllocatorDefault, localIp, kCFStringEncodingUTF8);
  if (dns->ifKey && ifStr && !dns->ifActive) {
    const void *ik[] = {CFSTR("DeviceName"), CFSTR("Type"), CFSTR("UserDefinedName")};
    const void *iv[] = {ifStr, CFSTR("PPP"), CFSTR("T2U Wi-Fi")};
    CFDictionaryRef idict = CFDictionaryCreate(kCFAllocatorDefault, ik, iv, 3,
      &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (idict) {
      if (SCDynamicStoreSetValue(dns->store, dns->ifKey, idict)) dns->ifActive = true;
      CFRelease(idict);
    }
  }
  if (dns->ipv4Key && ifStr && ipStr) {
    const void *aVal[] = {ipStr}, *mVal[] = {CFSTR("255.255.255.255")};
    CFArrayRef addrs = CFArrayCreate(kCFAllocatorDefault, aVal, 1, &kCFTypeArrayCallBacks);
    CFArrayRef masks = CFArrayCreate(kCFAllocatorDefault, mVal, 1, &kCFTypeArrayCallBacks);
    int one = 1;
    CFNumberRef primNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &one);
    if (addrs && masks && primNum) {
      const void *keys[7] = {kSCPropNetIPv4Addresses, kSCPropNetIPv4SubnetMasks,
        kSCPropNetIPv4DestAddresses, kSCPropNetIPv4Router, kSCPropNetIPv4ConfigMethod,
        kSCPropInterfaceName, kSCPropNetOverridePrimary};
      const void *vals[7] = {addrs, masks, addrs, ipStr, kSCValNetIPv4ConfigMethodManual,
        ifStr, primNum};
      CFIndex cnt = overridePrimary ? 7 : 6;
      CFDictionaryRef dict = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, cnt,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
      if (dict) {
        if (SCDynamicStoreSetValue(dns->store, dns->ipv4Key, dict)) dns->ipv4Active = true;
        CFRelease(dict);
      }
    }
    if (primNum) CFRelease(primNum);
    if (masks) CFRelease(masks);
    if (addrs) CFRelease(addrs);
  }
  if (ipStr) CFRelease(ipStr);
  if (ifStr) CFRelease(ifStr);
}

static void setSessionIpv6(struct DnsState *dns, const char *ifName,
                           const char *ll6, const char *global6, bool overridePrimary) {
  if (!ensureSessionStore(dns)) return;
  if (!dns->ipv6Key) {
    char keyBuf[64];
    if (serviceKey(keyBuf, sizeof(keyBuf), ifName, "IPv6"))
      dns->ipv6Key = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
  }
  CFStringRef ifStr = CFStringCreateWithCString(kCFAllocatorDefault, ifName, kCFStringEncodingUTF8);
  CFStringRef llStr = CFStringCreateWithCString(kCFAllocatorDefault, ll6, kCFStringEncodingUTF8);
  CFStringRef glStr = (global6 && *global6) ?
    CFStringCreateWithCString(kCFAllocatorDefault, global6, kCFStringEncodingUTF8) : NULL;
  int pfx = 64, one = 1;
  CFNumberRef pfxNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &pfx);
  CFNumberRef primNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &one);
  if (dns->ipv6Key && ifStr && llStr && pfxNum && primNum) {
    const void *aVals[2] = {llStr, glStr};
    const void *pVals[2] = {pfxNum, pfxNum};
    CFIndex n = glStr ? 2 : 1;
    CFArrayRef addrs = CFArrayCreate(kCFAllocatorDefault, aVals, n, &kCFTypeArrayCallBacks);
    CFArrayRef pfxs = CFArrayCreate(kCFAllocatorDefault, pVals, n, &kCFTypeArrayCallBacks);
    if (addrs && pfxs) {
      const void *keys[5] = {kSCPropNetIPv6Addresses, kSCPropNetIPv6PrefixLength,
        kSCPropNetIPv6ConfigMethod, kSCPropInterfaceName, kSCPropNetOverridePrimary};
      const void *vals[5] = {addrs, pfxs, kSCValNetIPv6ConfigMethodManual, ifStr, primNum};
      CFIndex cnt = (overridePrimary && glStr) ? 5 : 4;
      CFDictionaryRef dict = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, cnt,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
      if (dict) {
        if (SCDynamicStoreSetValue(dns->store, dns->ipv6Key, dict)) dns->ipv6Active = true;
        CFRelease(dict);
      }
    }
    if (pfxs) CFRelease(pfxs);
    if (addrs) CFRelease(addrs);
  }
  if (primNum) CFRelease(primNum);
  if (pfxNum) CFRelease(pfxNum);
  if (glStr) CFRelease(glStr);
  if (llStr) CFRelease(llStr);
  if (ifStr) CFRelease(ifStr);
}

static int setSessionDns(struct DnsState *dns, const char *ifName,
                         const char servers[][INET6_ADDRSTRLEN], unsigned count) {
  if (!count) return 0;
  if (!ensureSessionStore(dns)) return -1;
  if (!dns->key) {
    char keyBuf[64];
    if (!serviceKey(keyBuf, sizeof(keyBuf), ifName, "DNS")) return -1;
    dns->key = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
    if (!dns->key) return -1;
  }
  CFMutableArrayRef addrArray = CFArrayCreateMutable(kCFAllocatorDefault, (CFIndex)count, &kCFTypeArrayCallBacks);
  CFMutableArrayRef domains = CFArrayCreateMutable(kCFAllocatorDefault, 1, &kCFTypeArrayCallBacks);
  CFMutableArrayRef orders = CFArrayCreateMutable(kCFAllocatorDefault, 1, &kCFTypeArrayCallBacks);
  CFStringRef ifStr = CFStringCreateWithCString(kCFAllocatorDefault, ifName, kCFStringEncodingUTF8);
  int one = 1;
  CFNumberRef orderNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &one);
  int rc = -1;
  if (addrArray && domains && orders && ifStr && orderNum) {
    bool ok = true;
    for (unsigned i = 0; i < count; i++) {
      CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, servers[i], kCFStringEncodingUTF8);
      if (!s) { ok = false; break; }
      CFArrayAppendValue(addrArray, s);
      CFRelease(s);
    }
    CFArrayAppendValue(domains, CFSTR(""));
    CFArrayAppendValue(orders, orderNum);
    if (ok) {
      const void *keys[] = {kSCPropNetDNSServerAddresses, kSCPropNetDNSSupplementalMatchDomains,
                            kSCPropNetDNSSupplementalMatchOrders, kSCPropInterfaceName};
      const void *vals[] = {addrArray, domains, orders, ifStr};
      CFDictionaryRef dict = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
      if (dict) {
        if (SCDynamicStoreSetValue(dns->store, dns->key, dict)) {
          dns->active = true;
          rc = 0;
        }
        CFRelease(dict);
      }
    }
  }
  if (orderNum) CFRelease(orderNum);
  if (ifStr) CFRelease(ifStr);
  if (orders) CFRelease(orders);
  if (domains) CFRelease(domains);
  if (addrArray) CFRelease(addrArray);
  return rc;
}

static void clearSessionDns(struct DnsState *dns) {
  if (dns->store) {
    if (dns->key && dns->active) { (void)SCDynamicStoreRemoveValue(dns->store, dns->key); dns->active = false; }
    if (dns->ipv6Key && dns->ipv6Active) { (void)SCDynamicStoreRemoveValue(dns->store, dns->ipv6Key); dns->ipv6Active = false; }
    if (dns->ipv4Key && dns->ipv4Active) { (void)SCDynamicStoreRemoveValue(dns->store, dns->ipv4Key); dns->ipv4Active = false; }
    if (dns->ifKey && dns->ifActive) { (void)SCDynamicStoreRemoveValue(dns->store, dns->ifKey); dns->ifActive = false; }
  }
  if (dns->key) { CFRelease(dns->key); dns->key = NULL; }
  if (dns->ipv6Key) { CFRelease(dns->ipv6Key); dns->ipv6Key = NULL; }
  if (dns->ipv4Key) { CFRelease(dns->ipv4Key); dns->ipv4Key = NULL; }
  if (dns->ifKey) { CFRelease(dns->ifKey); dns->ifKey = NULL; }
  if (dns->store) { CFRelease(dns->store); dns->store = NULL; }
}

#define DNS_ARG_MAX 159 // t2u.c dnsSpec is 160 bytes including the terminator.

static bool dnsTokenChar(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         c == '.' || c == ',' || c == ':' || c == '_' || c == '-';
}

// Strict parser for the --dns value shared with t2u: "auto" or 1..4 comma-
// separated IPv4/IPv6 addresses. Only [0-9a-zA-Z.,:_-] is accepted, the whole
// argument is length-bounded, and trailing or empty entries are rejected.
static int parseDnsList(const char *arg, char servers[4][INET6_ADDRSTRLEN], unsigned *count) {
  *count = 0;
  if (!arg || !*arg) return -1;
  size_t total = strlen(arg);
  if (total > DNS_ARG_MAX) return -1;
  for (size_t i = 0; i < total; i++) if (!dnsTokenChar(arg[i])) return -1;
  if (!strcmp(arg, "auto")) return 0;
  const char *p = arg;
  for (;;) {
    if (*count >= 4) return -1; // More than four entries: never silently truncate.
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (!len || len >= INET6_ADDRSTRLEN) return -1;
    char buf[INET6_ADDRSTRLEN];
    memcpy(buf, p, len);
    buf[len] = 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, buf, &v4) == 1 && validAddress(ntohl(v4.s_addr))) {
      if (!inet_ntop(AF_INET, &v4, servers[*count], INET6_ADDRSTRLEN)) return -1;
    } else if (inet_pton(AF_INET6, buf, &v6) == 1 && validIpv6(&v6, true)) {
      if (!inet_ntop(AF_INET6, &v6, servers[*count], INET6_ADDRSTRLEN)) return -1;
    } else {
      return -1;
    }
    (*count)++;
    if (!comma) break;
    p = comma + 1;
    if (!*p) return -1;
  }
  return *count > 0 && *count <= 4 ? 0 : -1;
}

static int selftest(void) {
  char *ok[] = {"/usr/bin/true", NULL}, *fail[] = {"/usr/bin/false", NULL};
  char *stall[] = {"/bin/sleep", "10", NULL};
  if (command(ok, 2000, false) || command(fail, 2000, false) != -1 ||
      command(stall, 50, false) != -2) return 1;
  interrupted = 1;
  if (command(stall, 2000, true) != -2 || command(ok, 2000, false)) return 1;
  interrupted = 0;
  int childStatus;
  if (waitpid(-1, &childStatus, WNOHANG) != -1 || errno != ECHILD) return 1;
  puts("PASS: helper child success, failure, timeout, cancellation and reaping");
  if (!validAddress(0xc0000202) || validAddress(0) || validAddress(0x7f000001) ||
      validAddress(0xe0000001) || !validAddress(0x01010101) || validAddress(UINT32_MAX)) return 1;
  if (!validInterfaceName("utun0") || !validInterfaceName("utun123") ||
      validInterfaceName("utun") || validInterfaceName("utunX") ||
      validInterfaceName("utun0;rm") || validInterfaceName("utun0/evil") ||
      validInterfaceName("en0") || validInterfaceName("") || validInterfaceName(NULL)) return 1;
  {
    char key[64] = {0};
    if (!serviceKey(key, sizeof(key), "utun7", "Interface") ||
        strcmp(key, "State:/Network/Service/t2u-utun7/Interface") ||
        !serviceKey(key, sizeof(key), "utun7", "IPv4") ||
        strcmp(key, "State:/Network/Service/t2u-utun7/IPv4") ||
        !serviceKey(key, sizeof(key), "utun7", "IPv6") ||
        strcmp(key, "State:/Network/Service/t2u-utun7/IPv6") ||
        !serviceKey(key, sizeof(key), "utun7", "DNS") ||
        strcmp(key, "State:/Network/Service/t2u-utun7/DNS") ||
        serviceKey(key, sizeof(key), "utun7", "") ||
        serviceKey(key, 8, "utun7", "DNS") ||
        serviceKey(key, sizeof(key), "utun0/evil", "DNS") ||
        serviceKey(NULL, sizeof(key), "utun7", "DNS")) return 1;
  }
  puts("PASS: helper interface-name and session-key validation");
  char parsed[4][INET6_ADDRSTRLEN]; unsigned parsedCount = 0;
  if (parseDnsList("1.1.1.1,2606:4700:4700::1111", parsed, &parsedCount) || parsedCount != 2 ||
      strcmp(parsed[0], "1.1.1.1") || strcmp(parsed[1], "2606:4700:4700::1111") ||
      parseDnsList("auto", parsed, &parsedCount) || parsedCount != 0 ||
      parseDnsList("9.9.9.9,149.112.112.112,1.0.0.1,1.1.1.1", parsed, &parsedCount) ||
      parsedCount != 4 || strcmp(parsed[3], "1.1.1.1") ||
      parseDnsList("fe80::1", parsed, &parsedCount) || parsedCount != 1 ||
      strcmp(parsed[0], "fe80::1") ||
      !parseDnsList("", parsed, &parsedCount) ||
      !parseDnsList(NULL, parsed, &parsedCount) ||
      !parseDnsList("auto,", parsed, &parsedCount) ||
      !parseDnsList("auto,1.1.1.1", parsed, &parsedCount) ||
      !parseDnsList("127.0.0.1", parsed, &parsedCount) ||
      !parseDnsList("bad-ip", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1,", parsed, &parsedCount) ||
      !parseDnsList(",1.1.1.1", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1,,8.8.8.8", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1 ", parsed, &parsedCount) ||
      !parseDnsList(" 1.1.1.1", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1\n", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1\t", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1;reboot", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1|id", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1&&id", parsed, &parsedCount) ||
      !parseDnsList("$(id)", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1`id`", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1<8.8.8.8", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1>8.8.8.8", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1\\", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1\"", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1'", parsed, &parsedCount) ||
      !parseDnsList("0.0.0.0", parsed, &parsedCount) ||
      !parseDnsList("224.0.0.1", parsed, &parsedCount) ||
      !parseDnsList("::1", parsed, &parsedCount) ||
      !parseDnsList("::ffff:1.1.1.1", parsed, &parsedCount) ||
      !parseDnsList("ff02::1", parsed, &parsedCount)) return 1;
  {
    char overlong[200];
    memset(overlong, '1', sizeof(overlong) - 1);
    overlong[sizeof(overlong) - 1] = 0;
    if (!parseDnsList(overlong, parsed, &parsedCount)) return 1;
  }
  puts("PASS: helper strict DNS list parser");
  installSignalHandlers();
  if (interrupted) return 1;
  if (raise(SIGINT) || !interrupted) return 1;
  interrupted = 0;
  if (raise(SIGTERM) || !interrupted) return 1;
  interrupted = 0;
  if (raise(SIGHUP) || !interrupted) return 1;
  interrupted = 0;
  if (raise(SIGPIPE)) return 1;
  puts("PASS: helper signal flags (SIGINT/SIGTERM/SIGHUP) and ignored SIGPIPE");
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
  int fd = open("/dev/null", O_RDONLY), received = -1, result = 1;
  if (fd < 0) goto done;
  char name[IFNAMSIZ] = "fixture";
  if (sendDescriptor(pair[0], fd, name)) goto done;
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
  struct iovec iov = {.iov_base=name, .iov_len=sizeof(name)};
  struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
    .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
  if (recvmsg(pair[1], &message, 0) != IFNAMSIZ) goto done;
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
      header->cmsg_len != CMSG_LEN(sizeof(int))) goto done;
  memcpy(&received, CMSG_DATA(header), sizeof(received));
  char byte;
  if (read(received, &byte, 1) != 0 || strcmp(name, "fixture") ||
      watchPeer(pair[1], 10, false) != -1 || send(pair[0], "X", 1, 0) != 1 ||
      watchPeer(pair[1], 10, false) != -1 || send(pair[0], "D", 1, 0) != 1 ||
      watchPeer(pair[1], 10, false) != -1 || send(pair[0], "C", 1, 0) != 1 ||
      watchPeer(pair[1], 10, true) != -1) goto done;
  for (unsigned i = 0; i < 2; i++) {
    if (send(pair[0], "HHC", 3, 0) != 3 || watchPeer(pair[1], 10, false) != 'C' ||
        send(pair[0], "HH6ND", 5, 0) != 5 || watchPeer(pair[1], 10, true) != '6' ||
        watchPeer(pair[1], 10, true) != 'N' || watchPeer(pair[1], 10, true) != 'D') goto done;
  }
  const unsigned char wire[8] = {192,0,2,2,1,1,1,1};
  struct Request request;
  if (send(pair[0], wire, sizeof(wire), 0) != sizeof(wire) ||
      readRequest(pair[1], UINT32_MAX, &request) || ntohl(request.local.s_addr) != 0xc0000202 ||
      ntohl(request.remote.s_addr) != 0x01010101) goto done;
  if (send(pair[0], wire, sizeof(wire), 0) != sizeof(wire) ||
      readRequest(pair[1], htonl(0x01010101), &request)) goto done;
  if (send(pair[0], wire, sizeof(wire), 0) != sizeof(wire) ||
      readRequest(pair[1], htonl(0x08080808), &request) != -1) goto done;
  unsigned char invalid[8]; memcpy(invalid, wire, sizeof(wire)); invalid[0] = 127;
  if (send(pair[0], invalid, sizeof(invalid), 0) != sizeof(invalid) ||
      readRequest(pair[1], UINT32_MAX, &request) != -1) goto done;
  const unsigned char v6only[8] = {0};
  if (send(pair[0], v6only, sizeof(v6only), 0) != sizeof(v6only) ||
      readRequest(pair[1], UINT32_MAX, &request) || request.local.s_addr || request.remote.s_addr) goto done;
  struct Request6 r6 = {.flags=3};
  inet_pton(AF_INET6, "fe80::200:ff:fe00:1", &r6.ll6);
  inet_pton(AF_INET6, "2001:db8::200:ff:fe00:1", &r6.global6);
  struct Request6 r6out = {0};
  if (send(pair[0], &r6, sizeof(r6), 0) != (ssize_t)sizeof(r6) ||
      readRequest6(pair[1], &r6out) || memcmp(&r6, &r6out, sizeof(r6))) goto done;
  const unsigned char general[8] = {192,0,2,2,0,0,0,0};
  for (unsigned i = 0; i < 4; i++) {
    const void *bytes = i == 3 ? (const void *)wire : (const void *)general;
    uint32_t pin = i == 0 ? UINT32_MAX : i == 2 ? htonl(0x01010101) : 0;
    if (send(pair[0], bytes, 8, 0) != 8 ||
        readRequest(pair[1], pin, &request) != (i >= 2 ? -1 : 0)) goto done;
  }
  {
    // Pure IPC parsers: exact wire length, invalid addresses and flag bits.
    const unsigned char good[8] = {192,0,2,2,1,1,1,1};
    const unsigned char loopback[8] = {127,0,0,1,1,1,1,1};
    const unsigned char same[8] = {192,0,2,2,192,0,2,2};
    const unsigned char badRemote[8] = {192,0,2,2,127,0,0,1};
    const unsigned char remoteOnly[8] = {0,0,0,0,1,1,1,1};
    const unsigned char v6only[8] = {0};
    struct Request parsedRequest = {0};
    if (parseRequest(good, sizeof(good), UINT32_MAX, &parsedRequest) ||
        ntohl(parsedRequest.local.s_addr) != 0xc0000202 ||
        ntohl(parsedRequest.remote.s_addr) != 0x01010101 ||
        parseRequest(good, sizeof(good), htonl(0x01010101), &parsedRequest) ||
        parseRequest(good, sizeof(good), htonl(0x08080808), &parsedRequest) != -1 ||
        parseRequest(good, sizeof(good) - 1, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(good, sizeof(good) + 1, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(good, 0, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(good, 64, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(NULL, sizeof(good), UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(good, sizeof(good), UINT32_MAX, NULL) != -1 ||
        parseRequest(v6only, sizeof(v6only), UINT32_MAX, &parsedRequest) ||
        parsedRequest.local.s_addr || parsedRequest.remote.s_addr ||
        parseRequest(v6only, sizeof(v6only), htonl(0x01010101), &parsedRequest) != -1 ||
        parseRequest(loopback, 8, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(same, 8, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(badRemote, 8, UINT32_MAX, &parsedRequest) != -1 ||
        parseRequest(remoteOnly, 8, UINT32_MAX, &parsedRequest) != -1) goto done;
    struct Request6 valid6 = {.flags=3}, out6 = {0}, bad6;
    inet_pton(AF_INET6, "fe80::200:ff:fe00:1", &valid6.ll6);
    inet_pton(AF_INET6, "2001:db8::200:ff:fe00:1", &valid6.global6);
    inet_pton(AF_INET6, "2606:4700:4700::1111", &valid6.dns6[0]);
    inet_pton(AF_INET6, "2001:4860:4860::8888", &valid6.dns6[1]);
    if (parseRequest6(&valid6, sizeof(valid6), &out6) || memcmp(&valid6, &out6, sizeof(valid6)) ||
        parseRequest6(&valid6, sizeof(valid6) - 1, &out6) != -1 ||
        parseRequest6(&valid6, sizeof(valid6) + 1, &out6) != -1 ||
        parseRequest6(&valid6, 0, &out6) != -1 ||
        parseRequest6(NULL, sizeof(valid6), &out6) != -1 ||
        parseRequest6(&valid6, sizeof(valid6), NULL) != -1) goto done;
    bad6 = valid6; bad6.flags = 0;
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.flags = 2;
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; inet_pton(AF_INET6, "2001:db8::1", &bad6.ll6);
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; inet_pton(AF_INET6, "ff02::1", &bad6.global6);
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.flags = 7; inet_pton(AF_INET6, "::1", &bad6.dns6[0]);
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.flags = 11; inet_pton(AF_INET6, "ff02::1", &bad6.dns6[1]);
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.flags = 1; inet_pton(AF_INET6, "2001:db8::1", &bad6.dns6[1]);
    if (parseRequest6(&bad6, sizeof(bad6), &out6)) goto done;
    bad6 = valid6; bad6.flags = 0x11;
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.flags = 0x81;
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
    bad6 = valid6; bad6.reserved = 1;
    if (parseRequest6(&bad6, sizeof(bad6), &out6) != -1) goto done;
  }
  puts("PASS: helper request/request6 parser bounds and validation");
  for (unsigned mode = 0; mode < 2; mode++) {
    char *args[10];
    for (unsigned deleting = 0; deleting < 2; deleting++) {
      routeArguments(args, deleting ? "delete" : "add", "1.1.1.1", "utun9999", mode);
      const char *expected[] = {"/sbin/route", "-n", deleting ? "delete" : "add",
        mode ? "-net" : "-host", mode ? "0.0.0.0/0" : "1.1.1.1",
        "-interface", "utun9999", "-ifscope", "utun9999"};
      for (unsigned j = 0; j < 9; j++) if (strcmp(args[j], expected[j])) goto done;
      if (args[9]) goto done;
    }
  }
  {
    char *sargs[8];
    splitDefaultArgs(sargs, "add", false, false, "utun9");
    if (strcmp(sargs[3], "-net") || strcmp(sargs[4], "0.0.0.0/1") || sargs[7]) goto done;
    splitDefaultArgs(sargs, "delete", true, true, "utun9");
    if (strcmp(sargs[3], "-inet6") || strcmp(sargs[4], "8000::/1") || sargs[7]) goto done;
  }
  if (send(pair[0], "HH", 2, 0) != 2 || shutdown(pair[0], SHUT_WR) ||
      watchPeer(pair[1], 10, false) || watchPeer(pair[1], 10, true)) goto done;
  close(pair[0]); close(pair[1]);
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) { pair[0] = pair[1] = -1; goto done; }
  if (send(pair[0], wire, 7, 0) != 7 || shutdown(pair[0], SHUT_WR) ||
      readRequest(pair[1], UINT32_MAX, &request) != -1) goto done;
  char dirTemplate[] = "/tmp/t2u-tsock.XXXXXX";
  char sockPath[128] = {0}, linkPath[128] = {0}, dirLink[128] = {0}, dirLinkSock[160] = {0};
  char extraSlash[160] = {0}, dotdotPath[160] = {0}, spacePath[160] = {0};
  int ls = -1;
  bool madeDirLink = false;
  if (!mkdtemp(dirTemplate)) goto done;
  snprintf(sockPath, sizeof(sockPath), "%s/control", dirTemplate);
  snprintf(linkPath, sizeof(linkPath), "%s/link", dirTemplate);
  snprintf(dirLink, sizeof(dirLink), "%s-l", dirTemplate);
  snprintf(dirLinkSock, sizeof(dirLinkSock), "%s/control", dirLink);
  snprintf(extraSlash, sizeof(extraSlash), "%s/sub/control", dirTemplate);
  snprintf(dotdotPath, sizeof(dotdotPath), "%s/../t2u-x/control", dirTemplate);
  snprintf(spacePath, sizeof(spacePath), "%s/bad name", dirTemplate);
  struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_len=sizeof(addr)};
  strcpy(addr.sun_path, sockPath);
  ls = socket(AF_UNIX, SOCK_STREAM, 0);
  uid_t owner = 0, parsedUid = 0;
  if (symlink(dirTemplate, dirLink)) goto sockdone;
  madeDirLink = true;
  if (ls < 0 || bind(ls, (struct sockaddr *)&addr, sizeof(addr)) ||
      chmod(sockPath, 0600) || symlink(sockPath, linkPath) ||
      !validSocketPath(sockPath, &owner) || owner != geteuid() ||
      validSocketPath(linkPath, &owner) || validSocketPath(dirLinkSock, &owner) ||
      validSocketPath("relative", &owner) || validSocketPath("/tmp/other/control", &owner) ||
      validSocketPath("/tmp/t2u-/control", &owner) || validSocketPath(extraSlash, &owner) ||
      validSocketPath(dotdotPath, &owner) || validSocketPath(spacePath, &owner) ||
      chmod(dirTemplate, 0755) || validSocketPath(sockPath, &owner) ||
      chmod(dirTemplate, 0700) ||
      parseSudoUid("501", &parsedUid) || parsedUid != 501 ||
      !parseSudoUid("", &parsedUid) || !parseSudoUid("0", &parsedUid) ||
      !parseSudoUid("0501", &parsedUid) || !parseSudoUid("-1", &parsedUid) ||
      !parseSudoUid(" 501", &parsedUid) || !parseSudoUid("+501", &parsedUid) ||
      !parseSudoUid("501x", &parsedUid) || !parseSudoUid("99999999999999999", &parsedUid)) goto sockdone;
  result = 0;
sockdone:
  if (ls >= 0) close(ls);
  if (madeDirLink) unlink(dirLink);
  unlink(linkPath); unlink(sockPath); rmdir(dirTemplate);
done:
  if (received >= 0) close(received);
  if (fd >= 0) close(fd);
  close(pair[0]); close(pair[1]);
  if (!result) puts("PASS: helper v4 descriptor transfer, IPv6/DNS/default-route args, EOF, watchdog and socket checks");
  return result;
}

struct TunnelPolicy {
  bool defaultRoute;
  bool dnsAuto;
  bool dnsStatic;
  char staticDns[4][INET6_ADDRSTRLEN];
  unsigned staticDnsCount;
};

// Returns 1 after drop cleanup, 0 on EOF, -1 on any setup/cleanup error.
static int tunnelSession(int peer, const struct Request *request, const struct TunnelPolicy *policy) {
  int tunnel = -1, result = -1;
  bool routeAdded = false, configured = false, hasV4 = request->local.s_addr != 0;
  bool split4Low = false, split4High = false, split6Low = false, split6High = false;
  bool ll6Added = false, global6Added = false, route6Added = false;
  char name[IFNAMSIZ] = {0}, address[INET_ADDRSTRLEN] = {0}, target[INET_ADDRSTRLEN] = {0};
  char ll6Text[INET6_ADDRSTRLEN] = {0}, global6Text[INET6_ADDRSTRLEN] = {0};
  char dnsRoutes[4][INET6_ADDRSTRLEN] = {{0}};
  bool dnsRouteV6[4] = {0};
  unsigned dnsRouteCount = 0;
  struct DnsState dns = {0};
  if (interrupted) goto done;
  if (hasV4) {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces)) goto done;
    bool duplicate = false;
    for (struct ifaddrs *i = interfaces; i; i = i->ifa_next)
      if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET &&
          ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr == request->local.s_addr) duplicate = true;
    freeifaddrs(interfaces);
    if (duplicate || !inet_ntop(AF_INET, &request->local, address, sizeof(address)) ||
        !inet_ntop(AF_INET, &request->remote, target, sizeof(target))) goto done;
  }
  tunnel = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  struct ctl_info info = {0}; strcpy(info.ctl_name, UTUN_CONTROL_NAME);
  if (tunnel < 0 || fcntl(tunnel, F_SETFD, FD_CLOEXEC) || ioctl(tunnel, CTLIOCGINFO, &info)) goto done;
  struct sockaddr_ctl ctl = {.sc_len=sizeof(ctl), .sc_family=AF_SYSTEM,
    .ss_sysaddr=AF_SYS_CONTROL, .sc_id=info.ctl_id, .sc_unit=0};
  socklen_t nameLength = sizeof(name);
  if (connect(tunnel, (struct sockaddr *)&ctl, sizeof(ctl)) ||
      getsockopt(tunnel, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &nameLength) ||
      !memchr(name, 0, sizeof(name)) || !validInterfaceName(name)) goto done;
  if (hasV4) {
    char *config[] = {"/sbin/ifconfig", name, "inet", address, address,
      "netmask", "255.255.255.255", "mtu", "1500", "up", NULL};
    int rc = command(config, 2000, true);
    if (rc == 0 || rc == -2) configured = true;
    if (rc) goto done;
  } else {
    char *config[] = {"/sbin/ifconfig", name, "mtu", "1500", "up", NULL};
    int rc = command(config, 2000, true);
    if (rc == 0 || rc == -2) configured = true;
    if (rc) goto done;
  }
  if (hasV4) {
    char *add[10];
    routeArguments(add, "add", target, name, !request->remote.s_addr);
    int rc = command(add, 2000, true);
    if (rc == 0 || rc == -2) routeAdded = true;
    if (rc) goto done;
    if (policy->defaultRoute && !request->remote.s_addr) {
      char *low[8], *high[8];
      splitDefaultArgs(low, "add", false, false, name);
      splitDefaultArgs(high, "add", false, true, name);
      rc = command(low, 2000, true);
      if (rc == 0 || rc == -2) split4Low = true;
      if (rc) goto done;
      rc = command(high, 2000, true);
      if (rc == 0 || rc == -2) split4High = true;
      if (rc) goto done;
    }
    setSessionIpv4(&dns, name, address, policy->defaultRoute && !request->remote.s_addr);
  }
  if (policy->dnsStatic && policy->staticDnsCount) {
    if (setSessionDns(&dns, name, policy->staticDns, policy->staticDnsCount)) goto done;
    if (!policy->defaultRoute) {
      for (unsigned i = 0; i < policy->staticDnsCount && dnsRouteCount < 4; i++) {
        bool isV6 = strchr(policy->staticDns[i], ':') != NULL;
        char *rArgs[] = {"/sbin/route", "-n", "add", isV6 ? "-inet6" : "-host",
          (char *)policy->staticDns[i], "-interface", name, NULL};
        int rc = command(rArgs, 2000, true);
        if (rc == 0 || rc == -2) {
          strcpy(dnsRoutes[dnsRouteCount], policy->staticDns[i]);
          dnsRouteV6[dnsRouteCount] = isV6;
          dnsRouteCount++;
        }
        if (rc == -2) goto done;
      }
    }
  }
  if (sendDescriptor(peer, tunnel, name)) goto done;
  for (;;) {
    int transition = watchPeer(peer, 45000, true);
    if (transition == 'D') { result = 1; break; }
    if (!transition) { result = 0; break; }
    if (transition == '6') {
      struct Request6 r6;
      if (readRequest6(peer, &r6)) break;
      if (!ll6Added) {
        if (!inet_ntop(AF_INET6, &r6.ll6, ll6Text, sizeof(ll6Text))) break;
        char *cfg6[] = {"/sbin/ifconfig", name, "inet6", ll6Text, "prefixlen", "64", "alias", NULL};
        int rc = command(cfg6, 2000, true);
        if (rc == 0 || rc == -2) ll6Added = true;
        if (rc) { (void)send(peer, "E", 1, 0); break; }
      }
      if ((r6.flags & 2) && !global6Added) {
        if (!inet_ntop(AF_INET6, &r6.global6, global6Text, sizeof(global6Text))) break;
        char *cfgG[] = {"/sbin/ifconfig", name, "inet6", global6Text, "prefixlen", "64", "alias", NULL};
        int rc = command(cfgG, 2000, true);
        if (rc == 0 || rc == -2) global6Added = true;
        if (rc) { (void)send(peer, "E", 1, 0); break; }
      }
      if (!route6Added) {
        char *r6add[] = {"/sbin/route", "-n", "add", "-inet6", "default",
          "-interface", name, "-ifscope", name, NULL};
        int rc = command(r6add, 2000, true);
        if (rc == 0 || rc == -2) route6Added = true;
        if (rc) { (void)send(peer, "E", 1, 0); break; }
      }
      if (policy->defaultRoute && global6Added && (!split6Low || !split6High)) {
        char *low6[8], *high6[8];
        splitDefaultArgs(low6, "add", true, false, name);
        splitDefaultArgs(high6, "add", true, true, name);
        if (!split6Low) {
          int rc = command(low6, 2000, true);
          if (rc == 0 || rc == -2) split6Low = true;
          if (rc) { (void)send(peer, "E", 1, 0); break; }
        }
        if (!split6High) {
          int rc = command(high6, 2000, true);
          if (rc == 0 || rc == -2) split6High = true;
          if (rc) { (void)send(peer, "E", 1, 0); break; }
        }
      }
      if (policy->dnsAuto && !dns.active && (r6.flags & (4 | 8))) {
        char servers[2][INET6_ADDRSTRLEN]; unsigned n = 0;
        if ((r6.flags & 4) && inet_ntop(AF_INET6, &r6.dns6[0], servers[n], sizeof(servers[n]))) n++;
        if ((r6.flags & 8) && inet_ntop(AF_INET6, &r6.dns6[1], servers[n], sizeof(servers[n]))) n++;
        if (n) (void)setSessionDns(&dns, name, servers, n);
      }
      setSessionIpv6(&dns, name, ll6Text, global6Added ? global6Text : NULL, policy->defaultRoute && global6Added);
      if (send(peer, "K", 1, 0) != 1) break;
    } else if (transition == 'N') {
      uint8_t count = 0;
      if (recv(peer, &count, 1, MSG_WAITALL) != 1 || count < 1 || count > 4) break;
      uint32_t ips[4];
      if (recv(peer, ips, count * 4, MSG_WAITALL) != (ssize_t)(count * 4)) break;
      char servers[4][INET6_ADDRSTRLEN]; unsigned valid = 0;
      for (unsigned i = 0; i < count; i++) {
        struct in_addr a = {.s_addr=ips[i]};
        if (validAddress(ntohl(a.s_addr)) && inet_ntop(AF_INET, &a, servers[valid], sizeof(servers[valid])))
          valid++;
      }
      if (policy->dnsAuto && valid) (void)setSessionDns(&dns, name, servers, valid);
      if (send(peer, "K", 1, 0) != 1) break;
    } else {
      break;
    }
  }
done:
  clearSessionDns(&dns);
  for (unsigned i = 0; i < dnsRouteCount; i++) {
    char *rDel[] = {"/sbin/route", "-n", "delete", dnsRouteV6[i] ? "-inet6" : "-host",
      dnsRoutes[i], "-interface", name, NULL};
    (void)command(rDel, 2000, false);
  }
  if (split6High) { char *d[8]; splitDefaultArgs(d, "delete", true, true, name); if (command(d, 2000, false)) result = -1; }
  if (split6Low)  { char *d[8]; splitDefaultArgs(d, "delete", true, false, name); if (command(d, 2000, false)) result = -1; }
  if (route6Added) {
    char *r6del[] = {"/sbin/route", "-n", "delete", "-inet6", "default",
      "-interface", name, "-ifscope", name, NULL};
    if (command(r6del, 2000, false)) result = -1;
  }
  if (global6Added) {
    char *delG[] = {"/sbin/ifconfig", name, "inet6", global6Text, "delete", NULL};
    (void)command(delG, 2000, false);
  }
  if (ll6Added) {
    char *delL[] = {"/sbin/ifconfig", name, "inet6", ll6Text, "delete", NULL};
    (void)command(delL, 2000, false);
  }
  if (split4High) { char *d[8]; splitDefaultArgs(d, "delete", false, true, name); if (command(d, 2000, false)) result = -1; }
  if (split4Low)  { char *d[8]; splitDefaultArgs(d, "delete", false, false, name); if (command(d, 2000, false)) result = -1; }
  if (routeAdded) {
    char *del[10];
    routeArguments(del, "delete", target, name, !request->remote.s_addr);
    if (command(del, 2000, false)) result = -1;
  }
  if (configured) {
    char *down[] = {"/sbin/ifconfig", name, "down", NULL};
    if (command(down, 2000, false)) result = -1;
  }
  if (tunnel >= 0) close(tunnel);
  return result;
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "selftest")) {
    if (geteuid() == 0) {
      fputs("selftest refuses to run as root\n", stderr);
      return 2;
    }
    return selftest();
  }
  if (argc < 2 || geteuid() != 0) {
    fputs("This temporary helper requires local administrator authorization.\n", stderr);
    return 1;
  }
  struct TunnelPolicy policy = {0};
  const char *socketPath = argv[1];
  for (int i = 2; i < argc; i++) {
    if (!strcmp(argv[i], "--default-route")) {
      policy.defaultRoute = true;
    } else if (!strcmp(argv[i], "--dns") && i + 1 < argc) {
      const char *val = argv[++i];
      if (!strcmp(val, "auto")) {
        if (policy.dnsStatic) {
          fputs("cannot mix --dns auto with static --dns\n", stderr);
          return 2;
        }
        policy.dnsAuto = true;
      } else if (parseDnsList(val, policy.staticDns, &policy.staticDnsCount) == 0) {
        if (policy.dnsAuto) {
          fputs("cannot mix --dns auto with static --dns\n", stderr);
          return 2;
        }
        policy.dnsStatic = true;
      } else {
        fputs("invalid --dns argument\n", stderr);
        return 1;
      }
    } else {
      return 1;
    }
  }
  installSignalHandlers();
  int peer = -1, dirFd = -1, result = 1;
  uid_t owner = 0;
  char sockName[sizeof(((struct sockaddr_un *)0)->sun_path)];
  struct sockaddr_un socketAddress = {.sun_family=AF_UNIX};
  dirFd = openVerifiedSocketDir(socketPath, sockName, sizeof(sockName), &owner);
  if (dirFd < 0) goto done;
  const char *sudoUid = getenv("SUDO_UID");
  if (sudoUid) {
    uid_t expected = 0;
    if (parseSudoUid(sudoUid, &expected) || owner != expected) goto done;
  }
  strcpy(socketAddress.sun_path, sockName); socketAddress.sun_len = sizeof(socketAddress);
  peer = socket(AF_UNIX, SOCK_STREAM, 0);
  if (peer < 0 || fcntl(peer, F_SETFD, FD_CLOEXEC) || fchdir(dirFd)) goto done;
  int connRc = connect(peer, (struct sockaddr *)&socketAddress, sizeof(socketAddress));
  int chdirRc = chdir("/");
  if (connRc || chdirRc) goto done;
  uid_t uid; gid_t gid;
  if (getpeereid(peer, &uid, &gid) || uid != owner) goto done;
  close(dirFd);
  dirFd = -1;
  struct timeval timeout = {.tv_sec=5};
  if (setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
      send(peer, "4", 1, 0) != 1) goto done;
  uint32_t pinnedTarget = UINT32_MAX;
  for (;;) {
    int transition = watchPeer(peer, 120000, false);
    if (!transition) {
      if (send(peer, "C", 1, 0) == 1) result = 0;
      break;
    }
    if (transition != 'C') break;
    struct Request request;
    if (readRequest(peer, pinnedTarget, &request)) break;
    pinnedTarget = request.remote.s_addr;
    int session = tunnelSession(peer, &request, &policy);
    if (session < 0 || send(peer, "C", 1, 0) != 1) break;
    if (!session) { result = 0; break; }
  }
done:
  if (dirFd >= 0) close(dirFd);
  if (peer >= 0) { if (result) (void)send(peer, "E", 1, 0); close(peer); }
  if (result) fputs("tunnel helper failed, canceled or expired; owned resources closed\n", stderr);
  return result;
}
