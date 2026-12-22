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
static void stop(int sig) { (void)sig; interrupted = 1; }

static bool validAddress(uint32_t ip) {
  return ip >> 24 && ip >> 24 != 127 && ip >> 24 < 224;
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
    char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    execve(argv[0], argv, env);
    _exit(127);
  }
  int status;
  struct timespec start, now;
  bool clockFailed = clock_gettime(CLOCK_MONOTONIC, &start) != 0;
  bool killed = false;
  if (clockFailed) { kill(pid, SIGKILL); killed = true; }
  for (;;) {
    pid_t finished = waitpid(pid, &status, WNOHANG);
    if (finished == pid)
      return !killed && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
    if (finished < 0 && errno != EINTR) return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
      if (!killed) kill(pid, SIGKILL);
      (void)waitpid(pid, &status, WNOHANG);
      return -1;
    }
    if (clockFailed) {
      usleep(10000);
      (void)waitpid(pid, &status, WNOHANG);
      return -1;
    }
    int64_t elapsed = (now.tv_sec - start.tv_sec) * 1000 +
      (now.tv_nsec - start.tv_nsec) / 1000000;
    if (!killed && (elapsed >= timeoutMs || (cancelable && interrupted))) {
      kill(pid, SIGKILL);
      killed = true; start = now;
    } else if (killed && elapsed >= 1000) {
      (void)waitpid(pid, &status, WNOHANG);
      return -1;
    }
    usleep(10000);
  }
}

static bool validSocketPath(const char *path, uid_t *owner) {
  struct sockaddr_un address;
  size_t length = path ? strlen(path) : 0;
  if (!length || length >= sizeof(address.sun_path)) return false;
  const char *slash = strrchr(path, '/');
  if (!slash || slash == path) return false;
  char parent[sizeof(address.sun_path)];
  size_t parentLength = (size_t)(slash - path);
  memcpy(parent, path, parentLength);
  parent[parentLength] = 0;
  struct stat dirInfo, info;
  if (lstat(parent, &dirInfo) || !S_ISDIR(dirInfo.st_mode) ||
      !dirInfo.st_uid || (dirInfo.st_mode & 077) ||
      lstat(path, &info) || !S_ISSOCK(info.st_mode) ||
      info.st_uid != dirInfo.st_uid || (info.st_mode & 077)) return false;
  *owner = info.st_uid;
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

static int readRequest(int peer, uint32_t pinnedTarget, struct Request *request) {
  if (recv(peer, request, sizeof(*request), MSG_WAITALL) != sizeof(*request)) return -1;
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

static int readRequest6(int peer, struct Request6 *req) {
  if (recv(peer, req, sizeof(*req), MSG_WAITALL) != sizeof(*req)) return -1;
  if (!(req->flags & 1) || !IN6_IS_ADDR_LINKLOCAL(&req->ll6)) return -1;
  if ((req->flags & 2) && !validIpv6(&req->global6, false)) return -1;
  if ((req->flags & 4) && !validIpv6(&req->dns6[0], true)) return -1;
  if ((req->flags & 8) && !validIpv6(&req->dns6[1], true)) return -1;
  return 0;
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
  if (!dns->ifKey) {
    snprintf(keyBuf, sizeof(keyBuf), "State:/Network/Service/t2u-%s/Interface", ifName);
    dns->ifKey = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
  }
  if (!dns->ipv4Key) {
    snprintf(keyBuf, sizeof(keyBuf), "State:/Network/Service/t2u-%s/IPv4", ifName);
    dns->ipv4Key = CFStringCreateWithCString(kCFAllocatorDefault, keyBuf, kCFStringEncodingUTF8);
  }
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
    snprintf(keyBuf, sizeof(keyBuf), "State:/Network/Service/t2u-%s/IPv6", ifName);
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
    snprintf(keyBuf, sizeof(keyBuf), "State:/Network/Service/t2u-%s/DNS", ifName);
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
                            kSCPropNetDNSSupplementalMatchOrders, CFSTR("InterfaceName")};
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

static int parseDnsList(const char *arg, char servers[4][INET6_ADDRSTRLEN], unsigned *count) {
  *count = 0;
  if (!arg || !*arg) return -1;
  if (!strcmp(arg, "auto")) return 0;
  const char *p = arg;
  while (*p && *count < 4) {
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (!len || len >= INET6_ADDRSTRLEN) return -1;
    char buf[INET6_ADDRSTRLEN];
    memcpy(buf, p, len); buf[len] = 0;
    struct in_addr v4; struct in6_addr v6;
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
  if (command(ok, 2000, false) || !command(fail, 2000, false) ||
      !command(stall, 50, false)) return 1;
  interrupted = 1;
  if (!command(stall, 2000, true) || command(ok, 2000, false)) return 1;
  interrupted = 0;
  int childStatus;
  if (waitpid(-1, &childStatus, WNOHANG) != -1 || errno != ECHILD) return 1;
  puts("PASS: helper child success, failure, timeout, cancellation and reaping");
  if (!validAddress(0xc0000202) || validAddress(0) || validAddress(0x7f000001) ||
      validAddress(0xe0000001) || !validAddress(0x01010101) || validAddress(UINT32_MAX)) return 1;
  char parsed[4][INET6_ADDRSTRLEN]; unsigned parsedCount = 0;
  if (parseDnsList("1.1.1.1,2606:4700:4700::1111", parsed, &parsedCount) || parsedCount != 2 ||
      strcmp(parsed[0], "1.1.1.1") || strcmp(parsed[1], "2606:4700:4700::1111") ||
      parseDnsList("auto", parsed, &parsedCount) || parsedCount != 0 ||
      !parseDnsList("127.0.0.1", parsed, &parsedCount) ||
      !parseDnsList("bad-ip", parsed, &parsedCount) ||
      !parseDnsList("1.1.1.1,", parsed, &parsedCount)) return 1;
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
  char sockPath[128] = {0}, linkPath[128] = {0};
  int ls = -1;
  if (!mkdtemp(dirTemplate)) goto done;
  snprintf(sockPath, sizeof(sockPath), "%s/control", dirTemplate);
  snprintf(linkPath, sizeof(linkPath), "%s/link", dirTemplate);
  struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_len=sizeof(addr)};
  strcpy(addr.sun_path, sockPath);
  ls = socket(AF_UNIX, SOCK_STREAM, 0);
  uid_t owner = 0;
  if (ls < 0 || bind(ls, (struct sockaddr *)&addr, sizeof(addr)) ||
      chmod(sockPath, 0600) || symlink(sockPath, linkPath) ||
      !validSocketPath(sockPath, &owner) || owner != geteuid() ||
      validSocketPath(linkPath, &owner) || validSocketPath("relative", &owner) ||
      chmod(dirTemplate, 0755) || validSocketPath(sockPath, &owner) ||
      chmod(dirTemplate, 0700)) goto sockdone;
  result = 0;
sockdone:
  if (ls >= 0) close(ls);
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
      !memchr(name, 0, sizeof(name)) || strncmp(name, "utun", 4)) goto done;
  if (hasV4) {
    char *config[] = {"/sbin/ifconfig", name, "inet", address, address,
      "netmask", "255.255.255.255", "mtu", "1500", "up", NULL};
    if (command(config, 2000, true)) goto done;
  } else {
    char *config[] = {"/sbin/ifconfig", name, "mtu", "1500", "up", NULL};
    if (command(config, 2000, true)) goto done;
  }
  configured = true;
  if (hasV4) {
    char *add[10];
    routeArguments(add, "add", target, name, !request->remote.s_addr);
    if (command(add, 2000, true)) goto done;
    routeAdded = true;
    if (policy->defaultRoute && !request->remote.s_addr) {
      char *low[8], *high[8];
      splitDefaultArgs(low, "add", false, false, name);
      splitDefaultArgs(high, "add", false, true, name);
      if (command(low, 2000, true)) goto done;
      split4Low = true;
      if (command(high, 2000, true)) goto done;
      split4High = true;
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
        if (command(rArgs, 2000, true) == 0) {
          strcpy(dnsRoutes[dnsRouteCount], policy->staticDns[i]);
          dnsRouteV6[dnsRouteCount] = isV6;
          dnsRouteCount++;
        }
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
        if (command(cfg6, 2000, true)) { (void)send(peer, "E", 1, 0); break; }
        ll6Added = true;
      }
      if ((r6.flags & 2) && !global6Added) {
        if (!inet_ntop(AF_INET6, &r6.global6, global6Text, sizeof(global6Text))) break;
        char *cfgG[] = {"/sbin/ifconfig", name, "inet6", global6Text, "prefixlen", "64", "alias", NULL};
        if (command(cfgG, 2000, true)) { (void)send(peer, "E", 1, 0); break; }
        global6Added = true;
      }
      if (!route6Added) {
        char *r6add[] = {"/sbin/route", "-n", "add", "-inet6", "default",
          "-interface", name, "-ifscope", name, NULL};
        if (command(r6add, 2000, true)) { (void)send(peer, "E", 1, 0); break; }
        route6Added = true;
        if (policy->defaultRoute && global6Added) {
          char *low6[8], *high6[8];
          splitDefaultArgs(low6, "add", true, false, name);
          splitDefaultArgs(high6, "add", true, true, name);
          if (!command(low6, 2000, true)) split6Low = true;
          if (split6Low && !command(high6, 2000, true)) split6High = true;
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
  if (argc == 2 && !strcmp(argv[1], "selftest")) return selftest();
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
        policy.dnsAuto = true;
      } else if (parseDnsList(val, policy.staticDns, &policy.staticDnsCount) == 0) {
        policy.dnsStatic = true;
      } else {
        fputs("invalid --dns argument\n", stderr);
        return 1;
      }
    } else {
      return 1;
    }
  }
  signal(SIGINT, stop); signal(SIGTERM, stop); signal(SIGPIPE, SIG_IGN);
  int peer = -1, result = 1;
  uid_t owner = 0;
  struct sockaddr_un socketAddress = {.sun_family=AF_UNIX};
  if (!validSocketPath(socketPath, &owner)) goto done;
  strcpy(socketAddress.sun_path, socketPath); socketAddress.sun_len = sizeof(socketAddress);
  peer = socket(AF_UNIX, SOCK_STREAM, 0);
  if (peer < 0 || fcntl(peer, F_SETFD, FD_CLOEXEC) ||
      connect(peer, (struct sockaddr *)&socketAddress, sizeof(socketAddress))) goto done;
  uid_t uid; gid_t gid;
  if (getpeereid(peer, &uid, &gid) || uid != owner) goto done;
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
  if (peer >= 0) { if (result) (void)send(peer, "E", 1, 0); close(peer); }
  if (result) fputs("tunnel helper failed, canceled or expired; owned resources closed\n", stderr);
  return result;
}
