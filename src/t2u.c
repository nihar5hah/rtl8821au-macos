// SPDX-License-Identifier: BSD-3-Clause
// Register protocol and efuse layout from Realtek's rtw88. See NOTICE.
#include <libusb.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <readpassphrase.h>
#include <sys/resource.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <openssl/evp.h>
#include <pcap/pcap.h>
#include <zlib.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "utils/includes.h"
#include "utils/common.h"
#include "common/wpa_common.h"
#include "common/ieee802_11_common.h"
#include "rsn_supp/wpa.h"
#include "eap_common/eap_defs.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap.h"
#include "eapol_supp/eapol_supp_sm.h"
#include "ap/wpa_auth.h"
#include "crypto/aes_wrap.h"
#include "utils/eloop.h"
#include "rtl8821a-tables.h"
#include "t2u_kvr.h"
#include "t2u_csa.h"
#include "t2u_ps_defrag.h"
#include "t2u_phy_tune.h"
#include "t2u_ft.h"
#include "t2u_wps_dpp.h"
#include "t2u_lab.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
static volatile sig_atomic_t interrupted;
static bool monitorOnly;
static bool apTestMode;
static bool apLocalMode;
static bool apShareMode;
static struct { int control, fd; bool requested; unsigned outbound, inbound; }
  apShare = {.control=-1, .fd=-1};
static bool txReportTest;
static bool qosTest;
static bool htTest;
static bool htSgiTest;
static bool ht40Test;
static bool vhtTest, vht80Test; // vht40-* and vht80-* commands: fw40-* plus these.
static bool autoTest; // connect and auto-bench: radioTest picks the access point and its mode.
static bool dfsClientOptIn; // --dfs-client: STA join on DFS 5 GHz after hearing beacons (no-IR join).
static bool forceDfsTx; // --force-dfs-tx: lab opt-in DFS TX without CAC/radar detection.
static bool injectAnyAddr; // --inject-any-addr: lab opt-in to skip injection address/BSSID filters.
static bool injectTestMode; // true only for inject-test, so lab address overrides do not leak into scan/connect.
static bool roamRssiEnabled; // --roam-rssi DBM: active 11k/11v roaming below threshold.
static int roamRssiThreshold;
static bool ftOptIn; // --ft: require IEEE 802.11r FT AKM + MDIE.
static struct { bool valid; uint8_t bssid[6]; unsigned channel; } roamHint;
static struct FtCache activeFtCache;
static uint8_t lastAssocRespIes[FT_MAX_IES_LEN];
static size_t lastAssocRespIesLen;
static uint64_t sessionReadyAt; // When this session's tunnel opened; 0 before that.
static bool pairwiseRekeyTest;
static bool qosReportTest;
static unsigned htMcs = 7;
static bool htAutoTest;
static bool fwRateTest;
static bool bssidSelected;
static uint8_t selectedBssid[6];
static unsigned txReportSerial;
static struct {
  uint8_t frame[4056];
  size_t length;
  unsigned rate, count, width, intervalMs;
  int secondaryDir;
  bool direct, ack;
} injection;
static struct LabFrameOverrides injectionOverrides;
enum PmfMode { PMF_OPTIONAL = 0, PMF_REQUIRED = 1, PMF_OFF = 2 };
enum EapMode { EAP_MODE_NONE = 0, EAP_MODE_PEAP = 1, EAP_MODE_TTLS = 2, EAP_MODE_TLS = 3, EAP_MODE_PWD = 4, EAP_MODE_FAST = 5, EAP_MODE_TEAP = 6 };
static struct SecurityConfig {
  bool openMode, wpa3Mode, oweMode, wpa1Mode, wepMode, hasPassphrase, eapNoCaVerify, pmfExplicit;
  enum PmfMode pmfMode;
  enum EapMode eapMode;
  uint8_t wepKey[13], wepKeyIndex;
  size_t wepKeyLen;
  char passphrase[256];
  char eapIdentity[128], eapAnonIdentity[128], eapPassword[128], eapPhase2[64];
  char eapCaCert[256], eapClientCert[256], eapPrivateKey[256], eapPacFile[256];
  char eapDomainSuffix[256];
} secCfg;
static uint8_t pendingSaePmkid[16];
static bool hasPendingSaePmkid;
static bool jsonOutput;
static int passphraseFd = -1;
static void jsonPrintEscaped(const uint8_t *s, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++) {
    uint8_t c = s[i];
    if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c == '\n') fputs("\\n", stdout);
    else if (c == '\r') fputs("\\r", stdout);
    else if (c == '\t') fputs("\\t", stdout);
    else if (c < 0x20 || c >= 0x7f) printf("\\u%04x", c);
    else putchar(c);
  }
  putchar('"');
}
static int readPassphraseFromFd(int fd, char *out, size_t cap) {
  if (fd < 3 || !out || cap < 2) return -1;
  struct stat st;
  if (fstat(fd, &st)) return -1;
  if (!S_ISFIFO(st.st_mode) && !S_ISSOCK(st.st_mode)) {
    fputs("--passphrase-fd must be a pipe or socketpair, not a regular file\n", stderr);
    return -1;
  }
  size_t pos = 0;
  bool tooLong = false;
  for (;;) {
    if (interrupted) { forced_memzero(out, cap); return -1; }
    char c = 0;
    ssize_t n = read(fd, &c, 1);
    if (n < 0) {
      if (errno == EINTR) continue;
      forced_memzero(out, cap);
      return -1;
    }
    if (n == 0 || c == '\n' || c == '\r') break;
    if (c == '\0') { forced_memzero(out, cap); return -1; }
    if (pos + 1 < cap) out[pos++] = c;
    else tooLong = true;
  }
  if (tooLong || !pos) {
    forced_memzero(out, cap);
    return -1;
  }
  out[pos] = 0;
  return 0;
}
static bool parseU32Range(const char *s, unsigned long lo, unsigned long hi, unsigned *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long val = strtoul(s, &end, 10);
  if (errno != 0 || !end || *end != 0 || val < lo || val > hi || val > UINT_MAX) return false;
  if (out) *out = (unsigned)val;
  return true;
}
static bool parseI32Range(const char *s, long lo, long hi, int *out) {
  if (!s) return false;
  size_t idx = (s[0] == '-' || s[0] == '+') ? 1 : 0;
  if (s[idx] < '0' || s[idx] > '9') return false;
  errno = 0;
  char *end = NULL;
  long val = strtol(s, &end, 10);
  if (errno != 0 || !end || *end != 0 || val < lo || val > hi || val < INT_MIN || val > INT_MAX) return false;
  if (out) *out = (int)val;
  return true;
}
static int transmitFrame(libusb_device_handle *usb, uint8_t endpoint, uint8_t *buffer, size_t length);
static void interruptTest(int signalNumber) { (void)signalNumber; interrupted = 1; }

static uint64_t monotonicMs(void) {
  struct timespec now;
  // Darwin CLOCK_MONOTONIC includes sleep; callers fail closed on clock errors.
  if (clock_gettime(CLOCK_MONOTONIC, &now)) return UINT64_MAX;
  return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

enum { SESSION_LINK_LOST = -1000, SESSION_CLEANUP_FAILED = -1001, SESSION_LEASE_LOST = -1002,
       SESSION_SETUP_FAILED = -1003, SESSION_ROAM_REQUESTED = -1004 };
static int afterCleanup(int result, int cleanup) {
  if (cleanup >= 0) return result;
  // A teardown timeout/IO error must not become a retryable session failure.
  if (cleanup != LIBUSB_ERROR_NO_DEVICE) return SESSION_CLEANUP_FAILED;
  return result == 0 ? cleanup : result;
}

static int afterCancellation(int result, bool canceled) {
  return canceled && result == 0 ? LIBUSB_ERROR_INTERRUPTED : result;
}
static bool reconnectAgain(int result, bool poweredDown, unsigned attempts,
                            unsigned successes, bool canceled, bool hotplug, bool maintained) {
  return !canceled && (maintained || (attempts < 4 && successes < 2)) &&
    ((poweredDown && (result == 0 || result == SESSION_LINK_LOST ||
       result == LIBUSB_ERROR_TIMEOUT || result == LIBUSB_ERROR_NOT_FOUND ||
       (maintained && result == SESSION_LEASE_LOST))) ||
     (hotplug && result == LIBUSB_ERROR_NO_DEVICE));
}

// Bounded exponential retry delay: 1s, 2s, 4s, 8s, 16s cap, plus up to 25% jitter.
static unsigned reconnectBackoffMs(unsigned attempts, uint64_t randomJitterMs) {
  unsigned step = attempts > 1 ? attempts - 1 : 0;
  if (step > 4) step = 4;
  unsigned base = 1000u << step;
  return base + (unsigned)(randomJitterMs % (base / 4u + 1u));
}

struct Tunnel {
  int control, fd;
  pid_t launcher;
  uint32_t remote;
  unsigned seconds;
  bool reuse, requested, bench, gateway, defaultRoute;
  char directory[64], path[104], name[IFNAMSIZ], dnsSpec[160];
};
static struct Tunnel tunnel = {.control=-1, .fd=-1, .launcher=-1, .remote=0x01010101, .seconds=30};
static struct { uint64_t frames, totalNs, maxNs; } usbOut; // Time inside bulk OUT calls.
static int benchOpen(uint32_t own);
static void benchClose(void);

static bool ipWindowExpired(unsigned phase, uint64_t elapsed, unsigned dataMode, unsigned seconds) {
  uint64_t limit = phase != 2 ? 6000 : dataMode == 3 ? (uint64_t)seconds * 1000 :
    dataMode == 4 ? 20000 : 6000;
  return limit && elapsed >= limit;
}

static int pollReadable(int fd, int timeoutMs) {
  uint64_t start = monotonicMs();
  if (start == UINT64_MAX) return -1;
  for (;;) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start || now - start >= (uint64_t)timeoutMs) return 0;
    int remaining = timeoutMs - (int)(now - start);
    struct pollfd p = {.fd=fd, .events=POLLIN};
    int ready = poll(&p, 1, remaining);
    if (ready < 0 && errno == EINTR) continue;
    return ready;
  }
}

static int tunnelRelease(bool keepHelper) {
  if (tunnel.bench) { benchClose(); return 0; }
  int result = 0;
  if (tunnel.fd >= 0) { close(tunnel.fd); tunnel.fd = -1; }
  if (tunnel.control >= 0) {
    if (keepHelper && !tunnel.requested) return 0;
    if (keepHelper) {
      if (send(tunnel.control, "D", 1, 0) != 1) result = -1;
    } else if (shutdown(tunnel.control, SHUT_WR)) result = -1;
    char reply;
    if (result || pollReadable(tunnel.control, 8000) <= 0 ||
        recv(tunnel.control, &reply, 1, 0) != 1 || reply != 'C') {
      fputs("tunnel cleanup acknowledgment missing or failed; inspect the reported interface\n", stderr);
      result = -1;
    }
    if (!keepHelper) { close(tunnel.control); tunnel.control = -1; }
  } else if (keepHelper) result = -1;
  if (!result) { tunnel.requested = false; tunnel.name[0] = 0; }
  return result;
}

static int tunnelClose(void) {
  int result = tunnelRelease(false);
  if (tunnel.path[0]) { if (unlink(tunnel.path) && errno != ENOENT) result = -1; tunnel.path[0] = 0; }
  if (tunnel.directory[0]) { if (rmdir(tunnel.directory)) result = -1; tunnel.directory[0] = 0; }
  if (tunnel.launcher > 0) {
    int status;
    for (unsigned i = 0; i < 30; i++) {
      pid_t finished = waitpid(tunnel.launcher, &status, WNOHANG);
      if (finished == tunnel.launcher || (finished < 0 && errno == ECHILD)) {
        tunnel.launcher = -1; break;
      }
      usleep(100000);
    }
    if (tunnel.launcher > 0) {
      kill(tunnel.launcher, SIGTERM); // Our launcher only; never a global process match.
      for (unsigned i = 0; i < 20; i++) {
        if (i == 10) kill(tunnel.launcher, SIGKILL);
        pid_t finished = waitpid(tunnel.launcher, &status, WNOHANG);
        if (finished == tunnel.launcher || (finished < 0 && errno == ECHILD)) {
          tunnel.launcher = -1; break;
        }
        usleep(100000);
      }
      if (tunnel.launcher > 0) {
        fputs("tunnel launcher did not exit within cleanup deadline\n", stderr);
        result = -1;
      }
      tunnel.launcher = -1;
    }
  }
  return result;
}

// One-shot accept plus the helper's root-identity and ready-byte handshake.
// Returns 0 only when the connected peer is verified root and said '3'.
static int acceptHelper(int listener) {
  struct pollfd p = {.fd=listener, .events=POLLIN};
  if (poll(&p, 1, 0) <= 0) return -1;
  tunnel.control = accept(listener, NULL, NULL);
  if (tunnel.control < 0) return -1;
  uid_t uid; gid_t gid;
  struct timeval timeout = {.tv_sec=5};
  if (getpeereid(tunnel.control, &uid, &gid) || uid != 0 ||
      fcntl(tunnel.control, F_SETFD, FD_CLOEXEC) ||
      setsockopt(tunnel.control, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(tunnel.control, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) goto fail;
  char reply;
  if (recv(tunnel.control, &reply, 1, 0) == 1 && reply == '4') return 0;
fail:
  close(tunnel.control); tunnel.control = -1;
  return -1;
}

static int tunnelStart(void) {
  if (geteuid() == 0) { fputs("Run the USB driver unprivileged; only its helper needs root.\n", stderr); return -1; }
  signal(SIGPIPE, SIG_IGN);
  if (tunnel.bench) return 0; // No helper: tunnelConfigure opens a socketpair.
  char executable[PATH_MAX], helper[PATH_MAX]; uint32_t size = sizeof(executable);
  // Prefer the root-owned system helper (passwordless sudoers install) when safely owned by root:wheel.
  static const char installedDir[] = "/Library/Application Support/T2UWiFi";
  static const char installedHelper[] = "/Library/Application Support/T2UWiFi/t2u-tunnel";
  struct stat dirSt, fileSt;
  bool useInstalled = !stat(installedDir, &dirSt) && S_ISDIR(dirSt.st_mode) &&
                      dirSt.st_uid == 0 && !(dirSt.st_mode & 0022) &&
                      !lstat(installedHelper, &fileSt) && S_ISREG(fileSt.st_mode) &&
                      fileSt.st_uid == 0 && !(fileSt.st_mode & 0022) &&
                      !access(installedHelper, X_OK);
  if (useInstalled) {
    snprintf(helper, sizeof(helper), "%s", installedHelper);
  } else {
    if (_NSGetExecutablePath(executable, &size)) return -1;
    char *slash = strrchr(executable, '/');
    if (!slash || sizeof(executable) - (size_t)(slash + 1 - executable) < sizeof("t2u-tunnel")) return -1;
    strcpy(slash + 1, "t2u-tunnel");
    if (!realpath(executable, helper) || access(helper, X_OK)) { perror("tunnel helper"); return -1; }
  }
  strcpy(tunnel.directory, "/tmp/t2u-tunnel.XXXXXX");
  if (!mkdtemp(tunnel.directory)) { tunnel.directory[0] = 0; return -1; }
  snprintf(tunnel.path, sizeof(tunnel.path), "%s/control", tunnel.directory);
  struct sockaddr_un address = {.sun_len=sizeof(address), .sun_family=AF_UNIX};
  strcpy(address.sun_path, tunnel.path);
  int listener = socket(AF_UNIX, SOCK_STREAM, 0), result = -1;
  if (listener < 0) {
    rmdir(tunnel.directory); tunnel.directory[0] = 0; tunnel.path[0] = 0;
    return -1;
  }
  mode_t previous = umask(077);
  int bound = bind(listener, (struct sockaddr *)&address, sizeof(address));
  umask(previous);
  if (bound || listen(listener, 1) || fcntl(listener, F_SETFD, FD_CLOEXEC)) {
    if (!bound) unlink(tunnel.path);
    rmdir(tunnel.directory); tunnel.directory[0] = 0; tunnel.path[0] = 0;
    goto done;
  }
  extern char **environ;
  // Prefer an already-authorised sudo ticket. It needs no GUI session, so the
  // helper also starts from a non-interactive shell or a script; sudo -n fails
  // immediately when no ticket exists and the GUI prompt below still applies.
  // Two non-interactive lanes, both requiring prior set-up by the operator:
  // an existing sudo ticket fails without a TTY on this host, so also honour
  // SUDO_ASKPASS when the caller configured one. Neither needs a GUI session.
  const char *askpass = getenv("SUDO_ASKPASS");
  unsigned lanes = askpass && *askpass ? 2 : 1;
  for (unsigned lane = 0; lane < lanes && result != 0 && !interrupted; lane++) {
    char *quiet[9]; unsigned qi = 0;
    quiet[qi++] = "/usr/bin/sudo";
    quiet[qi++] = lane ? "-A" : "-n";
    quiet[qi++] = helper;
    quiet[qi++] = tunnel.path;
    if (tunnel.defaultRoute) quiet[qi++] = "--default-route";
    if (tunnel.dnsSpec[0]) { quiet[qi++] = "--dns"; quiet[qi++] = tunnel.dnsSpec; }
    quiet[qi] = NULL;
    pid_t ticket = 0;
    if (posix_spawn(&ticket, quiet[0], NULL, NULL, quiet, environ)) continue;
    for (unsigned i = 0; i < 200 && !interrupted; i++) {
      if (acceptHelper(listener) == 0) {
        result = 0;
        tunnel.launcher = ticket; // Reap cleanly in tunnelClose() after shutdown.
        ticket = -1;
        break;
      }
      int status;
      if (waitpid(ticket, &status, WNOHANG) == ticket) { ticket = -1; break; }
      usleep(50000);
    }
    if (ticket > 0) {
      int status;
      kill(ticket, SIGTERM);
      for (unsigned i = 0; i < 20; i++) {
        if (i == 10) kill(ticket, SIGKILL);
        pid_t finished = waitpid(ticket, &status, WNOHANG);
        if (finished == ticket || (finished < 0 && errno == ECHILD)) { ticket = -1; break; }
        usleep(50000);
      }
      if (ticket > 0) fputs("sudo tunnel launcher did not exit cleanly\n", stderr);
    }
  }
  if (result == 0) goto done;
  const char *script = "on run argv\n"
    "set cmd to quoted form of (item 1 of argv)\n"
    "repeat with i from 2 to count of argv\n"
    "set cmd to cmd & \" \" & quoted form of (item i of argv)\n"
    "end repeat\n"
    "do shell script cmd with administrator privileges\n"
    "end run";
  char *args[9]; unsigned ai = 0;
  args[ai++] = "/usr/bin/osascript";
  args[ai++] = "-e";
  args[ai++] = (char *)script;
  args[ai++] = helper;
  args[ai++] = tunnel.path;
  if (tunnel.defaultRoute) args[ai++] = "--default-route";
  if (tunnel.dnsSpec[0]) { args[ai++] = "--dns"; args[ai++] = tunnel.dnsSpec; }
  args[ai] = NULL;
  int launched = posix_spawn(&tunnel.launcher, args[0], NULL, NULL, args, environ);
  if (launched) { tunnel.launcher = -1; errno = launched; perror("launch helper"); goto done; }
  puts("Waiting for local macOS administrator authentication for the temporary tunnel helper...");
  for (unsigned i = 0; i < 1200 && !interrupted; i++) {
    if (acceptHelper(listener) == 0) { result = 0; break; }
    int status;
    if (waitpid(tunnel.launcher, &status, WNOHANG) == tunnel.launcher) {
      tunnel.launcher = -1; goto done;
    }
    usleep(100000);
  }
done:
  close(listener);
  return result;
}

static int tunnelConfigure(uint32_t address) {
  if (tunnel.bench) return benchOpen(address);
  if (tunnel.control < 0 || tunnel.requested || tunnel.fd >= 0) return -1;
  uint8_t wire[9] = {'C'}; WPA_PUT_BE32(wire + 1, address); WPA_PUT_BE32(wire + 5, tunnel.remote);
  tunnel.requested = true;
  if (send(tunnel.control, wire, sizeof(wire), 0) != sizeof(wire)) return -1;
  memset(tunnel.name, 0, sizeof(tunnel.name));
  union { struct cmsghdr align; char bytes[CMSG_SPACE(4 * sizeof(int))]; } control = {0};
  struct iovec iov = {.iov_base=tunnel.name, .iov_len=sizeof(tunnel.name)};
  struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
    .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
  ssize_t received = recvmsg(tunnel.control, &message, MSG_WAITALL);
  unsigned descriptors = 0;
  for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
    if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
        header->cmsg_len < CMSG_LEN(0)) continue;
    size_t bytes = header->cmsg_len - CMSG_LEN(0);
    for (size_t i = 0; i + sizeof(int) <= bytes; i += sizeof(int)) {
      int fd; memcpy(&fd, (uint8_t *)CMSG_DATA(header) + i, sizeof(fd));
      if (!descriptors++) tunnel.fd = fd; else close(fd);
    }
  }
  if (received != IFNAMSIZ || descriptors != 1 || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
      tunnel.fd < 0 || !memchr(tunnel.name, 0, sizeof(tunnel.name))) return -1;
  char actual[IFNAMSIZ] = {0}; socklen_t length = sizeof(actual);
  if (getsockopt(tunnel.fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, actual, &length) ||
      !memchr(actual, 0, sizeof(actual)) || strcmp(actual, tunnel.name) ||
      fcntl(tunnel.fd, F_SETFD, FD_CLOEXEC) || fcntl(tunnel.fd, F_SETFL, O_NONBLOCK)) return -1;
  struct in_addr remote = {.s_addr=htonl(tunnel.remote)};
  char target[INET_ADDRSTRLEN];
  if (!inet_ntop(AF_INET, &remote, target, sizeof(target))) return -1;
  printf("tunnel ready: interface=%s destination=%s duration=%us; default_route=%s dns=%s\n",
         tunnel.name, tunnel.remote ? target : "all-IPv4 (interface-bound)", tunnel.seconds,
         tunnel.defaultRoute ? "enabled" : "unchanged",
         tunnel.dnsSpec[0] ? tunnel.dnsSpec : "unchanged");
  if (jsonOutput) {
    char ipStr[INET_ADDRSTRLEN] = "";
    struct in_addr loc = {.s_addr=htonl(address)};
    (void)inet_ntop(AF_INET, &loc, ipStr, sizeof(ipStr));
    printf("{\"type\":\"tunnel\",\"iface\":\"%s\",\"ipv4\":\"%s\",\"remote\":\"%s\",\"default_route\":%s,\"dns\":",
           tunnel.name, ipStr, tunnel.remote ? target : "all",
           tunnel.defaultRoute ? "true" : "false");
    jsonPrintEscaped((const uint8_t *)tunnel.dnsSpec, strlen(tunnel.dnsSpec));
    fputs("}\n", stdout);
  }
  if (!tunnel.seconds) puts("foreground connection: no test deadline; Ctrl-C disconnects and removes the owned route");
  return 0;
}

// The reviewed launcher authenticates root and consumes the '4' greeting first.
static int apShareConfigure(const uint8_t peer[6]) {
  if (apShare.fd >= 0) return 0;
  if (apShare.control < 0 || apShare.requested) return -1;
  apShare.requested = true;
  // Do not trust inherited socket options: the launcher owns this descriptor
  // too and may have cleared the receive timeout on the shared description.
  struct timeval wait = {.tv_sec=8};
  if (setsockopt(apShare.control, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait)) ||
      setsockopt(apShare.control, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait))) return -1;
  if (send(apShare.control, peer, 6, 0) != 6) return -1;
  char ready;
  union { struct cmsghdr align; char bytes[CMSG_SPACE(4 * sizeof(int))]; } control = {0};
  struct iovec iov = {.iov_base=&ready, .iov_len=1};
  struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
    .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
  ssize_t received = recvmsg(apShare.control, &message, 0);
  unsigned descriptors = 0;
  for (struct cmsghdr *h = CMSG_FIRSTHDR(&message); h; h = CMSG_NXTHDR(&message, h)) {
    if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS || h->cmsg_len < CMSG_LEN(0)) continue;
    size_t bytes = h->cmsg_len - CMSG_LEN(0);
    for (size_t i = 0; i + sizeof(int) <= bytes; i += sizeof(int)) {
      int fd; memcpy(&fd, (uint8_t *)CMSG_DATA(h) + i, sizeof(fd));
      if (!descriptors++) apShare.fd = fd; else close(fd);
    }
  }
  int type; socklen_t length = sizeof(type);
  if (received != 1 || ready != 'R' || descriptors != 1 ||
      (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
      getsockopt(apShare.fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_DGRAM ||
      fcntl(apShare.fd, F_SETFD, FD_CLOEXEC) || fcntl(apShare.fd, F_SETFL, O_NONBLOCK)) return -1;
  puts("AP sharing packet socket ready; native DHCP replaces local responder");
  return 0;
}

static int apShareClose(void) {
  int result = 0;
  if (apShare.control >= 0) {
    if (shutdown(apShare.control, SHUT_WR)) result = -1;
    if (apShare.requested) {
      char reply;
      if (result || pollReadable(apShare.control, 8000) <= 0 ||
          recv(apShare.control, &reply, 1, 0) != 1 || reply != 'C')
        result = -1;
    }
    close(apShare.control); apShare.control = -1;
  }
  // Keep the datagram peer alive until native stop is acknowledged: in-flight
  // native replies must not turn an ordinary shutdown into ECONNRESET.
  if (apShare.fd >= 0) { close(apShare.fd); apShare.fd = -1; }
  apShare.requested = false;
  printf("AP sharing frames: to-native=%u to-radio=%u; peer receipt/internet not proven\n",
         apShare.outbound, apShare.inbound);
  if (result) fputs("AP sharing native cleanup unconfirmed; launcher must verify host settings\n", stderr);
  return result;
}

// External 5 GHz amplifiers in rtw88's table-condition bits: 4=LNA, 8=PA. The wrong RF/AGC
// tables overdrive the PA, and then no frame above MCS3 is received.
static unsigned amplifiers;
static unsigned externalAmplifiers(const uint8_t efuse[512]) {
  return (efuse[0xbf] != 0xff && efuse[0xbf] & 8 ? 4 : 0) |
         (efuse[0xbc] != 0xff && efuse[0xbc] & 1 ? 8 : 0);
}

// USB interface=2.
static bool positiveCondition(uint32_t condition, unsigned cut) {
  unsigned c = (condition >> 24) & 15, pkg = (condition >> 12) & 15;
  unsigned interface = (condition >> 8) & 15;
  return (!c || c == cut) && (!pkg || pkg == 15) &&
         (!interface || interface == 2) && !(condition & 15 & ~amplifiers);
}

struct TableState { uint32_t condition; bool matched, skipped; };
static bool tableEntry(struct TableState *s, uint32_t address, unsigned cut) {
  if (address & 0x80000000u) {
    unsigned branch = (address >> 28) & 3;
    if (branch == 3) { s->matched = true; s->skipped = false; }
    else if (branch == 2) s->matched = !s->skipped;
    else s->condition = address;
  } else if (address & 0x40000000u) {
    s->matched = !s->skipped && positiveCondition(s->condition, cut);
    if (s->matched) s->skipped = true;
  } else return s->matched;
  return false;
}

struct RxRecord {
  const uint8_t *frame;
  size_t length, consumed;
  bool bad, c2h, crcError, hwDecrypted, icvError;
  bool hasSignal;
  int8_t signalDbm;
  uint8_t rate, bandwidth, codingFlags, encType;
  uint8_t subchannel; // Part of a 40/80 MHz channel the frame used, in capturePlan's codes; 0 unknown.
  uint32_t tsf; // Low half of the chip's microsecond clock when the frame started.
};
static int decodeRx(const uint8_t *data, size_t size, struct RxRecord *rx) {
  if (size < 24) return -1;
  uint32_t w0 = WPA_GET_LE32(data);
  size_t length = w0 & 0x3fff;
  size_t offset = 24 + ((w0 >> 16) & 15) * 8 + ((w0 >> 24) & 3);
  if (length == 0 || offset > size || length > size - offset) return -1;
  *rx = (struct RxRecord){.frame=data + offset, .length=length,
    .consumed=(offset + length + 7) & ~(size_t)7, .bad=(w0 & 0xc000) != 0,
    .c2h=(WPA_GET_LE32(data + 8) & 0x10000000) != 0, .crcError=(w0 & 0x4000) != 0,
    .icvError=(w0 & (1u << 15)) != 0, .encType=(uint8_t)((w0 >> 20) & 7u),
    .hwDecrypted=!(w0 & (1u << 27)) && (((w0 >> 20) & 7u) != 0),
    .rate=WPA_GET_LE32(data + 12) & 127, .bandwidth=(WPA_GET_LE32(data + 16) >> 4) & 3,
    .codingFlags=data[16] & 7, // Vendor RX descriptor: SGI, LDPC, STBC.
    .tsf=WPA_GET_LE32(data + 20)};
  if (rx->consumed > size) rx->consumed = size; // Last record need not include pad.
  if (rx->rate < 4) rx->bandwidth = 0; // CCK is always 20 MHz (rtw88xxa_query_phy_status).
  // Jaguar PHY report is 28 bytes; driver-info storage is in eight-byte units.
  if (!rx->c2h && (w0 & (1u << 26)) && // Bad FCS too, as rtw88: the PHY measured the signal.
      ((w0 >> 16) & 15) >= 4 && rx->rate < 84) {
    const uint8_t *phy = data + 24 + ((w0 >> 24) & 3);
    rx->subchannel = (phy[3] >> 2) & 15; // RTW_JGRPHY_W0_SUB_CHNL.
    if (rx->rate >= 4) {
      // RTL8821AU has one RF path: pinned rtw88xxa_query_phy_status gain A.
      rx->signalDbm = (phy[0] & 127) - 110;
      rx->hasSignal = true;
    } else {
      static const int8_t lnaGain[] = {15, -1, -17, 0, -30, -38};
      unsigned lna = phy[5] >> 5, vga = phy[5] & 31;
      if (lna < COUNT(lnaGain) && lna != 3) {
        rx->signalDbm = lnaGain[lna] - 2 * (int)vga;
        rx->hasSignal = true;
      }
    }
  }
  return 0;
}

// CCX v0: C2H id/sequence followed by payload; not an over-the-air frame/FCS.
static int decodeTxReport(const struct RxRecord *rx, uint8_t token) {
  if (!rx->c2h || !rx->length || rx->frame[0] != 3) return 0;
  if (rx->length < 9 || !token || (token & 3)) return -2;
  if ((rx->frame[8] & 0xfc) != token) return 0;
  return (rx->frame[2] & 0xc0) ? -1 : 1;
}

static unsigned managementWait(uint64_t start, uint64_t now) {
  if (now == UINT64_MAX || now < start || now - start >= 2000) return 0;
  uint64_t remaining = 2000 - (now - start);
  return remaining < 100 ? (unsigned)remaining : 100;
}

static const uint8_t channels[] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,
  36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165};

static bool captureChannel(unsigned channel) {
  for (unsigned i = 0; i < COUNT(channels); i++) if (channel == channels[i]) return true;
  return false;
}

static bool band24(unsigned channel) { return channel >= 1 && channel <= 13; }

// Channels this driver may *transmit* on: rtw88's limit table covers them all.
// DFS blocks (52-144) need radar detection, so they stay receive-only.
static bool managedChannel(unsigned channel) {
  return band24(channel) || (channel >= 36 && channel <= 48 && channel % 4 == 0) ||
    (channel >= 149 && channel <= 165 && channel % 4 == 1) ||
    (forceDfsTx && channel >= 52 && channel <= 144 && channel % 4 == 0 && captureChannel(channel));
}

static bool apChannel(unsigned channel) { return managedChannel(channel); }

// Station transmit channels: normal managed channels plus DFS 52..144 only with --dfs-client
// or lab --force-dfs-tx. Without --force-dfs-tx, --dfs-client stays client no-IR only.
static bool stationTxChannel(unsigned ch) {
  return managedChannel(ch) ||
    (dfsClientOptIn && ch >= 52 && ch <= 144 && ch % 4 == 0 && captureChannel(ch));
}

static unsigned channelFrequency(unsigned channel) {
  if (channel == 14) return 2484;
  return band24(channel) ? 2407 + channel * 5 : 5000 + channel * 5;
}

static bool statusLedMatches(uint32_t gpio, uint8_t configuration, bool on) {
  return (gpio & 0x01010100u) == (on ? 0x00010000u : 0x00010100u) &&
    (!on || !(configuration & 0x3f));
}

static bool capturePlanEx(unsigned channel, unsigned width, int secondaryDir,
                          unsigned *center, unsigned *subchannel) {
  if (!captureChannel(channel)) return false;
  if (width == 20) { *center = channel; *subchannel = 0; return true; }
  if (width == 40 && band24(channel)) {
    bool up = secondaryDir > 0 || (secondaryDir == 0 && channel <= 9);
    if (up) {
      if (channel > 9) return false;
      *center = channel + 2; *subchannel = 2; // RTW_SC_20_LOWER (HT40+)
    } else {
      if (channel < 5) return false;
      *center = channel - 2; *subchannel = 1; // RTW_SC_20_UPPER (HT40-)
    }
    return true;
  }
  if ((width != 40 && width != 80) || channel < 36 || channel > 161) return false;
  unsigned first = channel >= 149 ? 149 : channel >= 100 ? 100 : 36; // Then 80 MHz blocks in a row.
  unsigned base = first + (channel - first) / 16 * 16, index = (channel - base) / 4;
  if (width == 40) {
    unsigned side = index % 2 ? 1 : 2;
    if ((secondaryDir > 0 && side != 2) || (secondaryDir < 0 && side != 1)) return false;
    *center = base + 2 + (index / 2) * 8;
    *subchannel = side;
  } else {
    static const unsigned positions[] = {0xa4, 0xa2, 0x91, 0x93};
    *center = base + 6; *subchannel = positions[index];
  }
  return true;
}

static bool capturePlan(unsigned channel, unsigned width, unsigned *center, unsigned *subchannel) {
  return capturePlanEx(channel, width, 0, center, subchannel);
}

#include "t2u_mon_stats.h"
static int rssiOffsetDbm; // User calibration offset vs reference receiver (0 = raw chip estimate).

struct Monitor {
  unsigned channel, seconds, width, center, subchannel, l1Threshold;
  int secondaryDir;
  uint8_t hopChannels[COUNT(channels)];
  unsigned hopCount, hopMs;
  bool streaming, tsfTime, survey;
  pcap_t *pcap;
  pcap_dumper_t *dumper;
  struct bpf_program filter;
  uint64_t saved, types[4], badFcs, dataWidths[3], dataRates[3], tsft;
  struct MonTsfClock tsfClock;
  struct timeval tsfEpoch; // Wall clock at the first frame's TSF for --tsf pcap timestamps.
  uint64_t filtered, unencodable, tsfAnchorUs, tsfLastHeaderUs;
  uint64_t usbBytes, usbReads, usbTimeouts, usbErrors, usbOverflows, rxDmaOverflows;
  uint64_t malformedBytes;
  uint32_t rxDmaStatus, rxPktNum, rxDmaRxNum, rxFovwCount; // Last-read hardware status values.
};

static int captureHealth(struct Monitor *m) {
  if (!m->streaming) return 0;
  // Darwin does not report closed pipe readers when events is zero.
  struct pollfd output = {.fd=fileno(pcap_dump_file(m->dumper)), .events=POLLOUT};
  int ready = poll(&output, 1, 0);
  if (ready < 0) return errno == EINTR ? 0 : -1;
  return (output.revents & POLLOUT) && !(output.revents & (POLLERR | POLLHUP | POLLNVAL)) ? 0 : -1;
}

static int captureClose(struct Monitor *m) {
  int result = 0;
  if (m->dumper) {
    if (pcap_dump_flush(m->dumper) < 0) { perror("capture flush"); result = -1; }
    pcap_dump_close(m->dumper);
  }
  pcap_freecode(&m->filter);
  if (m->pcap) pcap_close(m->pcap);
  m->pcap = NULL; m->dumper = NULL;
  return result;
}

static int captureOpen(struct Monitor *m, const char *path, const char *filter) {
  m->pcap = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
  if (!m->pcap) return -1;
  if (!filter || pcap_compile(m->pcap, &m->filter, filter, 1, PCAP_NETMASK_UNKNOWN) < 0) {
    fprintf(stderr, "capture filter rejected: %s\n", pcap_geterr(m->pcap));
    return -1;
  }
  m->streaming = !strcmp(path, "-");
  int fd, savedStdout = -1;
  if (m->streaming) {
    struct stat output, diagnostics;
    if (fstat(STDOUT_FILENO, &output) || fstat(STDERR_FILENO, &diagnostics) ||
        !S_ISFIFO(output.st_mode) ||
        (output.st_dev == diagnostics.st_dev && output.st_ino == diagnostics.st_ino)) {
      fputs("stream capture needs stdout piped to a reader and separate stderr\n", stderr);
      return -1;
    }
    fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fflush(stdout)) {
      close(fd); return -1;
    }
    savedStdout = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (savedStdout < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
      if (savedStdout >= 0) close(savedStdout);
      close(fd); return -1;
    }
    signal(SIGPIPE, SIG_IGN); // Reader closure must unwind radio cleanup, not kill us.
  } else {
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  }
  if (fd < 0) {
    if (savedStdout >= 0) { dup2(savedStdout, STDOUT_FILENO); close(savedStdout); }
    perror("create capture"); return -1;
  }
  // macOS /dev/fd duplicates the file/pipe descriptor without reopening the
  // user path. libpcap owns its stream; we own only this fd.
  char descriptorPath[32];
  snprintf(descriptorPath, sizeof(descriptorPath), "/dev/fd/%d", fd);
  m->dumper = pcap_dump_open(m->pcap, descriptorPath);
  close(fd);
  if (!m->dumper) {
    if (savedStdout >= 0) { dup2(savedStdout, STDOUT_FILENO); close(savedStdout); }
    fprintf(stderr, "capture open: %s\n", pcap_geterr(m->pcap)); return -1;
  }
  if (m->streaming) {
    int stream = fileno(pcap_dump_file(m->dumper)), flags = fcntl(stream, F_GETFL);
    if (flags < 0 || fcntl(stream, F_SETFL, flags | O_NONBLOCK) || pcap_dump_flush(m->dumper)) {
      if (savedStdout >= 0) { dup2(savedStdout, STDOUT_FILENO); close(savedStdout); }
      return -1;
    }
  }
  if (savedStdout >= 0) close(savedStdout);
  return 0;
}

static size_t radiotapPacket(const struct RxRecord *rx, unsigned channel, uint8_t packet[16419]) {
  if (!captureChannel(channel) || rx->c2h || rx->length < 14 || rx->length > 16383) return 0;
  const uint8_t rates[] = {2,4,11,22,12,18,24,36,48,72,96,108};
  bool legacy = rx->rate < COUNT(rates);
  bool ht = rx->rate >= 12 && rx->rate < 44;
  bool vht = rx->rate >= 44 && rx->rate < 84;
  size_t mcsOffset = 22 + rx->hasSignal;
  size_t vhtOffset = (mcsOffset + 1) & ~(size_t)1;
  size_t headerLength = vht ? vhtOffset + 12 : mcsOffset + (ht ? 3 : 0);
  memset(packet, 0, headerLength);
  WPA_PUT_LE16(packet + 2, headerLength);
  WPA_PUT_LE32(packet + 4, 0x0b | (legacy ? 4 : 0) | (ht ? 1u << 19 : 0) |
               (rx->hasSignal ? 1u << 5 : 0) | (vht ? 1u << 21 : 0));
  WPA_PUT_LE64(packet + 8, rx->tsf); // Extended 64-bit hardware TSF; captureRecord overwrites with monotonic extension.
  packet[16] = 0x10; // Raw frame includes the FCS; never strip or decrypt it.
  if (rx->frame[1] & 0x40) packet[16] |= 4;
  uint32_t actual = (uint32_t)crc32(0, rx->frame, (uInt)rx->length - 4);
  if (rx->crcError || actual != WPA_GET_LE32(rx->frame + rx->length - 4)) packet[16] |= 0x40;
  if (legacy) packet[17] = rates[rx->rate];
  WPA_PUT_LE16(packet + 18, channelFrequency(channel));
  unsigned flags = channel > 14 ? 0x100 : 0x80;
  if (legacy) flags |= rx->rate < 4 ? 0x20 : 0x40;
  if (ht || vht) flags |= channel > 14 ? 0x40 : 0x400; // OFDM, or 2.4 GHz mixed, as Linux.
  WPA_PUT_LE16(packet + 20, flags);
  if (rx->hasSignal) {
    int dbm = rx->signalDbm + rssiOffsetDbm; // User reference calibration offset (default 0 = raw chip estimate).
    packet[22] = (uint8_t)(int8_t)(dbm < -110 ? -110 : dbm > 17 ? 17 : dbm);
  }
  if (ht) {
    // Index, GI and FEC known; the descriptor STBC boolean is not a stream count.
    packet[mcsOffset] = 0x16 | (rx->bandwidth < 2 ? 1 : 0);
    packet[mcsOffset + 1] = (rx->bandwidth < 2 ? rx->bandwidth : 0) |
      ((rx->codingFlags & 1) << 2) | ((rx->codingFlags & 2) << 3);
    packet[mcsOffset + 2] = rx->rate - 12;
  }
  if (vht) {
    uint8_t *v = packet + vhtOffset;
    WPA_PUT_LE16(v, 5 | (rx->bandwidth < 3 ? 0x40 : 0)); // STBC/GI and optional BW known.
    v[2] = ((rx->codingFlags & 1) << 2) | ((rx->codingFlags >> 2) & 1);
    v[3] = rx->bandwidth < 3 ? (const uint8_t[]){0,1,4}[rx->bandwidth] : 0;
    v[4] = ((rx->rate - 44) % 10 << 4) | ((rx->rate - 44) / 10 + 1);
    v[8] = (rx->codingFlags >> 1) & 1;
  }
  memcpy(packet + headerLength, rx->frame, rx->length);
  return headerLength + rx->length;
}

#include "t2u_sidecar.h"

// At 40/80 MHz the chip also receives 20 MHz frames sent on the other parts of the channel.
// Everything else, and later parts of an aggregate, which have no PHY report, get the primary.
static unsigned receivedChannel(const struct Monitor *m, const struct RxRecord *rx) {
  static const int8_t offsets[] = {0, 2, -2, 6, -6};
  if (m->width == 20 || rx->bandwidth || !rx->subchannel || rx->subchannel > (m->width == 80 ? 4 : 2)) return m->channel;
  return (unsigned)((int)m->center + offsets[rx->subchannel]);
}

// Pure --tsf pcap header time mapping: anchor the first frame's extended TSF to
// session wall clock (gettimeofday), then add TSF delta in microseconds. Keeps
// pcap timestamps on a wall-clock timeline with hardware inter-frame spacing and
// strictly non-decreasing per-frame times (clamped to >= last mapped time).
static struct timeval monTsfHeaderTime(struct Monitor *m, uint64_t tsft) {
  int64_t us = (int64_t)(tsft - m->tsfAnchorUs);
  if (us < 0) us = 0;
  uint64_t baseSec = m->tsfEpoch.tv_sec > 0 ? (uint64_t)m->tsfEpoch.tv_sec : 0;
  uint64_t baseUsec = m->tsfEpoch.tv_usec > 0 ? (uint64_t)m->tsfEpoch.tv_usec : 0;
  uint64_t totalUs = baseSec * 1000000ull + baseUsec + (uint64_t)us;
  if (m->tsfLastHeaderUs && totalUs < m->tsfLastHeaderUs) totalUs = m->tsfLastHeaderUs;
  m->tsfLastHeaderUs = totalUs;
  return (struct timeval){.tv_sec=(time_t)(totalUs / 1000000ull), .tv_usec=(suseconds_t)(totalUs % 1000000ull)};
}

static int captureRecord(struct Monitor *m, const struct RxRecord *rx) {
  uint8_t packet[16419];
  size_t length = radiotapPacket(rx, receivedChannel(m, rx), packet);
  if (!length) { m->unencodable++; return 0; }
  uint64_t extended = monTsfExtend(&m->tsfClock, rx->tsf);
  if (m->tsfTime && !m->tsfLastHeaderUs) {
    if (gettimeofday(&m->tsfEpoch, NULL)) return -1;
    m->tsfAnchorUs = extended;
  }
  m->tsft = extended; // Always carries the extended 64-bit hardware TSF.
  WPA_PUT_LE64(packet + 8, extended);
  struct pcap_pkthdr header = {.caplen=(bpf_u_int32)length, .len=(bpf_u_int32)length};
  if (m->tsfTime) header.ts = monTsfHeaderTime(m, extended);
  else if (gettimeofday(&header.ts, NULL)) return -1; // Host receive time; radio clock is in TSFT.
  if (!pcap_offline_filter(&m->filter, &header, packet)) { m->filtered++; return 0; }
  pcap_dump((u_char *)m->dumper, &header, packet);
  if (ferror(pcap_dump_file(m->dumper))) return -1;
  // ponytail: backpressure ends the stream; add a bounded queue for burst buffering if needed.
  if (m->streaming && pcap_dump_flush(m->dumper) < 0) return -1;
  m->saved++;
  m->types[(rx->frame[0] >> 2) & 3]++;
  if (packet[16] & 0x40) m->badFcs++;
  else if (((rx->frame[0] >> 2) & 3) == 2 && !(rx->frame[0] & 0x40)) {
    size_t headerLength = 24 + ((rx->frame[1] & 3) == 3 ? 6 : 0);
    if (rx->frame[0] & 0x80) headerLength += 2 + (rx->frame[1] & 0x80 ? 4 : 0);
    if (rx->length > headerLength + 4) {
      if (rx->bandwidth < 3) m->dataWidths[rx->bandwidth]++;
      if (rx->rate < 12) m->dataRates[0]++;
      else if (rx->rate < 44) m->dataRates[1]++;
      else if (rx->rate < 84) m->dataRates[2]++;
    }
  }
  return 0;
}

// Account one raw RX bulk buffer into frame/byte counters and optionally capture
// each decoded non-C2H record in a single pass. Returns -1 only on capture I/O failure.
static int monitorAccountBuffer(struct Monitor *m, const uint8_t *buf, int received,
                                bool capture, uint64_t *frames, uint64_t *malformed,
                                uint64_t *events) {
  if (received <= 0) return 0;
  m->usbBytes += (uint64_t)received;
  m->usbReads++;
  if (received >= 32768 /* RX_BYTES bulk buffer */) m->usbOverflows++; // Full-size USB URB may have truncated the burst.
  size_t offset = 0;
  while (offset + 24 <= (size_t)received) {
    struct RxRecord rx;
    if (decodeRx(buf + offset, (size_t)received - offset, &rx)) {
      (*malformed)++;
      m->malformedBytes += (uint64_t)((size_t)received - offset);
      return 0;
    }
    offset += rx.consumed;
    if (rx.c2h) { (*events)++; continue; }
    (*frames)++;
    if (capture && captureRecord(m, &rx)) return -1;
  }
  if (offset < (size_t)received) { // Trailing fragment shorter than a 24-byte RX descriptor.
    (*malformed)++;
    m->malformedBytes += (uint64_t)((size_t)received - offset);
  }
  return 0;
}

static int monitorStreamSelftest(void) {
  uint8_t frame[48] = {0x80};
  WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44));
  for (unsigned scenario = 0; scenario < 6; scenario++) {
    int ends[2];
    if (pipe(ends)) return 1;
    if (scenario == 1) { close(ends[0]); ends[0] = -1; }
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) { if (ends[0] >= 0) close(ends[0]); close(ends[1]); return 1; }
    if (!child) {
      alarm(3); // Fail the fixture if a full pipe causes a blocking write.
      if (ends[0] >= 0) close(ends[0]);
      if (dup2(ends[1], STDOUT_FILENO) < 0) _exit(1);
      close(ends[1]);
      if (scenario == 3 && dup2(STDOUT_FILENO, STDERR_FILENO) < 0) _exit(1);
      if (scenario == 2) {
        int flags = fcntl(STDOUT_FILENO, F_GETFL);
        if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK)) _exit(1);
        uint8_t fill[4096] = {0};
        while (write(STDOUT_FILENO, fill, sizeof(fill)) > 0) {}
        if (errno != EAGAIN) _exit(1);
      }
      struct Monitor m = {.channel=36};
      int result = captureOpen(&m, "-", "wlan subtype beacon");
      if (scenario == 5 && result == 0) {
        int fd = fileno(pcap_dump_file(m.dumper));
        uint8_t fill[4096] = {0};
        while (write(fd, fill, sizeof(fill)) > 0) {}
        bool stopped = errno == EAGAIN && captureHealth(&m) < 0;
        captureClose(&m);
        _exit(stopped ? 0 : 1);
      }
      if (scenario == 4 && result == 0) {
        for (unsigned i = 0; i < 1000; i++) {
          if (captureHealth(&m)) { captureClose(&m); _exit(0); }
          usleep(1000);
        }
        captureClose(&m); _exit(1);
      }
      if (!scenario && result == 0) {
        puts("capture-stream diagnostic fixture"); // Must not appear in PCAP.
        struct RxRecord rx = {.frame=frame, .length=sizeof(frame), .rate=4};
        result = captureRecord(&m, &rx);
        if (captureClose(&m)) result = -1;
        _exit(result == 0 ? 0 : 1);
      }
      captureClose(&m);
      _exit(scenario && result < 0 ? 0 : 1);
    }
    close(ends[1]);
    bool valid = true;
    if (!scenario) {
      uint8_t wire[256]; size_t length = 0;
      while (length < sizeof(wire)) {
        ssize_t n = read(ends[0], wire + length, sizeof(wire) - length);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { valid = false; break; }
        if (!n) break;
        length += (size_t)n;
      }
      valid = valid && length == 110 && WPA_GET_LE32(wire) == 0xa1b2c3d4 &&
        WPA_GET_LE32(wire + 20) == 127 && WPA_GET_LE32(wire + 32) == 70 &&
        WPA_GET_LE16(wire + 42) == 22 && !memcmp(wire + 62, frame, sizeof(frame));
    }
    if (scenario == 4) {
      uint8_t header[24];
      valid = read(ends[0], header, sizeof(header)) == sizeof(header) &&
        WPA_GET_LE32(header) == 0xa1b2c3d4;
      close(ends[0]); ends[0] = -1;
    }
    int status; pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (ends[0] >= 0) close(ends[0]);
    if (!valid || waited != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
  }
  puts("PASS: PCAP pipe bytes, diagnostic separation, closed/full/established-stalled reader and merged-stderr rejection");
  return 0;
}

static int monitorSelftest(void) {
  if (monitorStreamSelftest()) return 1;
  for (unsigned config = 0; config < 256; config++) {
    for (unsigned bits = 0; bits < 8; bits++) {
      uint32_t gpio = ((bits & 1) << 8) | ((bits & 2) << 15) | ((bits & 4) << 22);
      bool expectedOn = bits == 2 && !(config & 0x3f), expectedOff = bits == 3;
      if (statusLedMatches(gpio, config, true) != expectedOn ||
          statusLedMatches(gpio, config, false) != expectedOff ||
          statusLedMatches(gpio | ~0x01010100u, config, true) != expectedOn ||
          statusLedMatches(gpio | ~0x01010100u, config, false) != expectedOff) return 1;
    }
  }
  static const unsigned plans[][4] = {{36,40,38,2}, {40,40,38,1}, {44,40,46,2}, {48,40,46,1},
    {36,80,42,0xa4}, {40,80,42,0xa2}, {44,80,42,0x91}, {48,80,42,0x93},
    {149,40,151,2}, {153,40,151,1}, {157,40,159,2}, {161,40,159,1},
    {149,80,155,0xa4}, {153,80,155,0xa2}, {157,80,155,0x91}, {161,80,155,0x93},
    {52,40,54,2}, {64,40,62,1}, {52,80,58,0xa4}, {64,80,58,0x93}, {100,40,102,2}, {112,80,106,0x93},
    {116,40,118,2}, {128,80,122,0x93}, {132,80,138,0xa4}, {140,40,142,2}, {144,40,142,1}, {144,80,138,0x93}};
  for (unsigned i = 0; i < COUNT(plans); i++) {
    unsigned center, subchannel;
    if (!capturePlan(plans[i][0], plans[i][1], &center, &subchannel) ||
        center != plans[i][2] || subchannel != plans[i][3]) return 1;
  }
  for (unsigned channel = 0; channel <= 255; channel++) {
    for (unsigned width = 0; width <= 160; width++) {
      unsigned center = 0, subchannel = 0;
      bool expected = captureChannel(channel) && (width == 20 ||
        (width == 40 && (band24(channel) || (channel >= 36 && channel != 165))) ||
        (width == 80 && channel >= 36 && channel != 165)); // DFS blocks: receive only.
      if (capturePlan(channel, width, &center, &subchannel) != expected ||
          (expected && width == 20 && (center != channel || subchannel))) return 1;
    }
  }
  // 2.4 GHz 40 MHz secondary-channel directions (HT40+ on 1..9, HT40- on 5..13).
  for (unsigned ch = 1; ch <= 13; ch++) {
    unsigned c, s;
    if (capturePlanEx(ch, 40, 1, &c, &s) != (ch <= 9) || (ch <= 9 && (c != ch + 2 || s != 2))) return 1;
    if (capturePlanEx(ch, 40, -1, &c, &s) != (ch >= 5) || (ch >= 5 && (c != ch - 2 || s != 1))) return 1;
  }
  const struct { unsigned channel, width, bandwidth, code, expected; } parts[] = { // Codes seen on the air.
    {44,80,0,4,36}, {44,80,0,2,40}, {36,80,0,1,44}, {36,80,0,3,48}, {44,40,0,2,44}, {44,40,0,1,48}, {161,80,0,4,149},
    {44,80,0,0,44}, {44,80,0,9,44}, {44,80,1,1,44}, {44,40,0,3,44}, {44,20,0,1,44}, {1,20,0,2,1}};
  for (unsigned i = 0; i < COUNT(parts); i++) {
    struct Monitor plan = {.channel=parts[i].channel, .width=parts[i].width};
    uint8_t record[24 + 32 + 48] = {48}, phy = (uint8_t)(0x80 | parts[i].code << 2);
    record[2] = 4; record[3] = 4; record[12] = 4; record[16] = (uint8_t)(parts[i].bandwidth << 4); record[27] = phy;
    struct RxRecord part;
    if (!capturePlan(plan.channel, plan.width, &plan.center, &plan.subchannel) ||
        decodeRx(record, sizeof(record), &part) || receivedChannel(&plan, &part) != parts[i].expected) return 1;
  }
  monitorOnly = true;
  int blocked = transmitFrame(NULL, 0x08, NULL, 64);
  monitorOnly = false;
  if (blocked != LIBUSB_ERROR_ACCESS) return 1;
  struct Monitor m = {.channel=36, .width=20};
  m.pcap = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
  if (!m.pcap) return 1;
  int result = 1;
  FILE *file = NULL;
  pcap_t *reader = NULL;
  if (pcap_compile(m.pcap, &m.filter, "wlan type mgt or wlan type ctl or wlan type data",
                   1, PCAP_NETMASK_UNKNOWN)) goto done;
  file = tmpfile(); // Automatically removed; synthetic frames only.
  if (!file) goto done;
  char descriptorPath[32];
  snprintf(descriptorPath, sizeof(descriptorPath), "/dev/fd/%d", fileno(file));
  m.dumper = pcap_dump_open(m.pcap, descriptorPath);
  if (!m.dumper) goto done;
  uint8_t frame[48] = {0x80}, packet[16419];
  frame[4] = 2; frame[10] = 4;
  uint8_t descriptor[72] = {48};
  struct RxRecord rx = {.frame=frame, .length=sizeof(frame), .rate=4};
  WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44));
  rx.tsf = 0x89abcdef;
  if (radiotapPacket(&rx, 36, packet) != 70 || WPA_GET_LE16(packet + 2) != 22 ||
      WPA_GET_LE32(packet + 4) != 15 || WPA_GET_LE64(packet + 8) != 0x89abcdef ||
      packet[16] != 0x10 || packet[17] != 12 ||
      WPA_GET_LE16(packet + 18) != 5180 || WPA_GET_LE16(packet + 20) != 0x140 ||
      memcmp(packet + 22, frame, sizeof(frame)) || radiotapPacket(&rx, 999, packet)) goto done;
  if (captureRecord(&m, &rx)) goto done;
  frame[0] = 0xd4; rx.length = 14;
  WPA_PUT_LE32(frame + 10, (uint32_t)crc32(0, frame, 10));
  if (captureRecord(&m, &rx)) goto done;
  frame[0] = 8; frame[1] = 0x41; rx.length = 48;
  WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44));
  if (captureRecord(&m, &rx) || m.saved != 3 || m.types[0] != 1 || m.types[1] != 1 ||
      m.types[2] != 1 || m.badFcs || m.dataWidths[0] != 1 || m.dataRates[0] != 1) goto done;
  frame[47] ^= 1;
  rx.tsf = 5; // The 32-bit clock wrapped since the last frame.
  if (captureRecord(&m, &rx) || m.tsft != 0x100000005 || m.tsfClock.wraps != 1 ||
      m.badFcs != 1 || m.dataWidths[0] != 1) goto done;
  WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44)); frame[1] = 0;
  rx.rate = 84; // Unknown rate is omitted, never relabeled as a legacy rate.
  if (radiotapPacket(&rx, 1, packet) != 70 || WPA_GET_LE32(packet + 4) != 0x0b ||
      WPA_GET_LE16(packet + 18) != 2412 || WPA_GET_LE16(packet + 20) != 0x80) goto done;
  rx.rate = 12;
  if (radiotapPacket(&rx, 1, packet) != 73 || WPA_GET_LE16(packet + 20) != 0x480 ||
      WPA_GET_LE32(packet + 4) != 0x8000b) goto done;
  rx.rate = 84;
  rx.c2h = true;
  if (radiotapPacket(&rx, 1, packet)) goto done;
  rx.c2h = false; rx.length = 13;
  if (radiotapPacket(&rx, 1, packet)) goto done;
  pcap_freecode(&m.filter);
  if (pcap_compile(m.pcap, &m.filter, "wlan type mgt", 1, PCAP_NETMASK_UNKNOWN)) goto done;
  rx.length = 48;
  if (captureRecord(&m, &rx) || m.saved != 4 || m.filtered != 1 || pcap_dump_flush(m.dumper)) goto done;
  if (fseek(file, 0, SEEK_SET)) goto done;
  char error[PCAP_ERRBUF_SIZE];
  reader = pcap_open_offline(descriptorPath, error);
  if (!reader) goto done;
  if (pcap_datalink(reader) != DLT_IEEE802_11_RADIO) goto done;
  for (unsigned i = 0; i < 4; i++) {
    struct pcap_pkthdr *header;
    const u_char *data;
    if (pcap_next_ex(reader, &header, &data) != 1 ||
        header->caplen != (i == 1 ? 36 : 70) || WPA_GET_LE16(data + 18) != 5180 ||
        WPA_GET_LE64(data + 8) != (i == 3 ? 0x100000005 : 0x89abcdef)) goto done;
  }
  struct pcap_pkthdr *header; const u_char *data;
  if (pcap_next_ex(reader, &header, &data) != -2) goto done;
  pcap_freecode(&m.filter);
  if (pcap_compile(m.pcap, &m.filter, "wlan type data", 1, PCAP_NETMASK_UNKNOWN)) goto done;

  // Strict present-bit-only walker: walks ONLY it_present per radiotap spec
  // align/size and verifies no unexplained bytes exist between fields or before MPDU.
  const struct { uint8_t align, size; } specs[22] = {
    [0]={8,8}, [1]={1,1}, [2]={1,1}, [3]={2,4}, [5]={1,1}, [19]={1,3}, [21]={2,12}
  };
  for (unsigned rate = 0; rate < 128; rate++) {
    for (unsigned bw = 0; bw < 4; bw++) {
      frame[0] = 8; frame[1] = 0; WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44));
      memcpy(descriptor + 24, frame, sizeof(frame));
      WPA_PUT_LE32(descriptor, (1u << 26) | 48); WPA_PUT_LE32(descriptor + 12, rate);
      WPA_PUT_LE32(descriptor + 16, 0xffffffcfu | (bw << 4));
      struct RxRecord decoded;
      unsigned expectedBw = rate < 4 ? 0 : bw;
      if (decodeRx(descriptor, sizeof(descriptor), &decoded) || decoded.rate != rate ||
          decoded.bandwidth != expectedBw) goto done;
      bool ht = rate >= 12 && rate < 44;
      bool vht = rate >= 44 && rate < 84;
      decoded.hasSignal = (rate & 1) && rate < 84;
      decoded.signalDbm = -55;
      for (int rssiOff = -3; rssiOff <= 3; rssiOff += 6) {
        rssiOffsetDbm = rssiOff;
        uint32_t wantPresent = 0x0b | (rate < 12 ? 4u : 0) | (ht ? 1u << 19 : 0) |
                               (vht ? 1u << 21 : 0) | (decoded.hasSignal ? 32u : 0);
        if (radiotapPacket(&decoded, 36, packet) == 0) goto done;
        uint32_t gotPresent = WPA_GET_LE32(packet + 4);
        uint16_t hlen = WPA_GET_LE16(packet + 2);
        if (gotPresent != wantPresent) goto done;
        size_t pos = 8;
        for (unsigned bit = 0; bit < 22; bit++) {
          if (!(gotPresent & (1u << bit))) continue;
          pos = (pos + specs[bit].align - 1) & ~(size_t)(specs[bit].align - 1);
          if (bit == 0 && WPA_GET_LE64(packet + pos) != decoded.tsf) goto done;
          if (bit == 1) {
            uint8_t wantFlags = 0x10 | ((frame[1] & 0x40) ? 4 : 0);
            if (decoded.crcError || (uint32_t)crc32(0, frame, (uInt)sizeof(frame) - 4) != WPA_GET_LE32(frame + sizeof(frame) - 4)) wantFlags |= 0x40;
            if (packet[pos] != wantFlags) goto done;
          }
          if (bit == 2 && rate >= 12) goto done;
          if (bit == 3 && (WPA_GET_LE16(packet + pos) != 5180 || !(WPA_GET_LE16(packet + pos + 2) & 0x100))) goto done;
          if (bit == 5) {
            int dbm = decoded.signalDbm + rssiOffsetDbm;
            if (packet[pos] != (uint8_t)(int8_t)dbm) goto done;
          }
          if (bit == 19 && (packet[pos] != (0x16 | (expectedBw < 2 ? 1 : 0)) ||
                            packet[pos + 2] != rate - 12)) goto done;
          if (bit == 21 && (WPA_GET_LE16(packet + pos) != (expectedBw < 3 ? 0x45 : 5) ||
                            packet[pos + 3] != (expectedBw < 3 ? (const uint8_t[]){0,1,4}[expectedBw] : 0) ||
                            packet[pos + 4] != (((rate - 44) % 10 << 4) | ((rate - 44) / 10 + 1)))) goto done;
          pos += specs[bit].size;
        }
        if (pos != hlen || hlen + sizeof(frame) > sizeof(packet) ||
            memcmp(packet + hlen, frame, sizeof(frame))) goto done;
      }
      rssiOffsetDbm = 0;
      memset(m.dataWidths, 0, sizeof(m.dataWidths)); memset(m.dataRates, 0, sizeof(m.dataRates));
      uint64_t saved = m.saved;
      if (captureRecord(&m, &decoded) || m.saved != saved + 1) goto done;
      for (unsigned i = 0; i < 3; i++) if (m.dataWidths[i] != (i == expectedBw)) goto done;
      if (m.dataRates[0] != (rate < 12) || m.dataRates[1] != (rate >= 12 && rate < 44) ||
          m.dataRates[2] != (rate >= 44 && rate < 84)) goto done;
    }
  }
  for (unsigned rate = 12; rate < 44; rate++) {
    for (unsigned bits = 0; bits < 32; bits++) {
      unsigned bw = bits >> 3, coding = bits & 7;
      WPA_PUT_LE32(descriptor + 12, rate);
      WPA_PUT_LE32(descriptor + 16, (bw << 4) | coding);
      struct RxRecord decoded;
      if (decodeRx(descriptor, sizeof(descriptor), &decoded)) goto done;
      for (unsigned signal = 0; signal < 2; signal++) {
        decoded.hasSignal = signal; decoded.signalDbm = -50;
        size_t off = 22 + signal; // CHANNEL(18..21), DBM(22), MCS align 1 -> 22+signal.
        if (radiotapPacket(&decoded, 36, packet) != off + 3 + sizeof(frame) ||
            packet[off] != (bw < 2 ? 0x17 : 0x16) ||
            packet[off + 1] != ((bw < 2 ? bw : 0) | (coding & 1 ? 4 : 0) |
                               (coding & 2 ? 16 : 0)) ||
            packet[off + 2] != rate - 12 ||
            memcmp(packet + off + 3, frame, sizeof(frame))) goto done;
      }
    }
  }
  for (unsigned rate = 44; rate < 84; rate++) {
    for (unsigned bits = 0; bits < 32; bits++) {
      unsigned bw = bits >> 3, coding = bits & 7;
      WPA_PUT_LE32(descriptor + 12, rate);
      WPA_PUT_LE32(descriptor + 16, 0xffffffc8u | (bw << 4) | coding);
      struct RxRecord decoded;
      if (decodeRx(descriptor, sizeof(descriptor), &decoded) ||
          decoded.codingFlags != coding || decoded.bandwidth != bw) goto done;
      for (unsigned signal = 0; signal < 2; signal++) {
        decoded.hasSignal = signal; decoded.signalDbm = -50;
        unsigned off = signal ? 24 : 22; // VHT align 2.
        if (radiotapPacket(&decoded, 36, packet) != off + 12 + sizeof(frame) ||
            WPA_GET_LE16(packet + off) != (bw < 3 ? 0x45 : 5) ||
            packet[off + 2] != (((coding & 1) << 2) | ((coding >> 2) & 1)) ||
            packet[off + 3] != (bw < 3 ? (const uint8_t[]){0,1,4}[bw] : 0) ||
            packet[off + 4] != (((rate - 44) % 10 << 4) | ((rate - 44) / 10 + 1)) ||
            packet[off + 8] != ((coding >> 1) & 1) ||
            packet[off + 5] || packet[off + 6] || packet[off + 7] ||
            packet[off + 9] || packet[off + 10] || packet[off + 11] ||
            (signal && (packet[22] != (uint8_t)-50 || packet[23])) ||
            memcmp(packet + off + 12, frame, sizeof(frame))) goto done;
        if (captureRecord(&m, &decoded)) goto done;
      }
    }
  }
  for (unsigned shift = 0; shift < 4; shift++) {
    uint8_t phyRecord[24 + 3 + 32 + sizeof(frame)] = {0};
    for (unsigned rate = 0; rate < 128; rate++) {
      for (unsigned value = 0; value < 256; value++) {
        WPA_PUT_LE32(phyRecord, 48 | (4u << 16) | (shift << 24) | (1u << 26));
        WPA_PUT_LE32(phyRecord + 12, rate);
        phyRecord[24 + shift] = value;
        phyRecord[29 + shift] = value;
        memcpy(phyRecord + 56 + shift, frame, sizeof(frame));
        struct RxRecord decoded;
        if (decodeRx(phyRecord, 56 + shift + sizeof(frame), &decoded)) goto done;
        unsigned lna = value >> 5;
        bool valid = rate < 84 && (rate >= 4 || (lna < 6 && lna != 3));
        const int gains[] = {15, -1, -17, 0, -30, -38, 0, 0};
        int expected = rate >= 4 ? (int)(value & 127) - 110 : gains[lna] - 2 * (int)(value & 31);
        if (decoded.hasSignal != valid || (valid && decoded.signalDbm != expected)) goto done;
        size_t hlen = rate >= 44 && rate < 84 ? (valid ? 36 : 34) :
                      22 + valid + (rate >= 12 && rate < 44 ? 3 : 0);
        if (radiotapPacket(&decoded, 36, packet) != hlen + sizeof(frame) ||
            WPA_GET_LE16(packet + 2) != hlen ||
            !!(WPA_GET_LE32(packet + 4) & 32) != valid ||
            (valid && packet[22] != (uint8_t)expected) ||
            memcmp(packet + hlen, frame, sizeof(frame))) goto done;
      }
    }
    // Absent/truncated PHY storage and C2H must never invent a signal; a bad CRC or ICV keeps it.
    for (unsigned kind = 0; kind < 5; kind++) {
      WPA_PUT_LE32(phyRecord, 48 | ((kind == 1 ? 3u : 4u) << 16) |
                   (shift << 24) | (kind == 0 ? 0 : 1u << 26) |
                   (kind == 2 ? 0x4000u : kind == 3 ? 0x8000u : 0));
      WPA_PUT_LE32(phyRecord + 8, kind == 4 ? 1u << 28 : 0);
      WPA_PUT_LE32(phyRecord + 12, 4);
      struct RxRecord decoded;
      if (decodeRx(phyRecord, sizeof(phyRecord), &decoded) ||
          decoded.hasSignal != (kind == 2 || kind == 3) || decoded.bad != decoded.hasSignal) goto done;
    }
  }
  memset(m.dataWidths, 0, sizeof(m.dataWidths)); memset(m.dataRates, 0, sizeof(m.dataRates));
  rx = (struct RxRecord){.frame=frame, .length=48, .rate=44, .bandwidth=2};
  frame[0] = 0x48; // Null data must not qualify a bandwidth as payload reception.
  WPA_PUT_LE32(frame + 44, (uint32_t)crc32(0, frame, 44));
  if (captureRecord(&m, &rx) || m.dataWidths[2] || m.dataRates[2]) goto done;
  frame[0] = 8; rx.length = 28; // A header plus FCS, without payload.
  WPA_PUT_LE32(frame + 24, (uint32_t)crc32(0, frame, 24));
  if (captureRecord(&m, &rx) || m.dataWidths[2] || m.dataRates[2]) goto done;
  uint8_t maximumFrame[16383] = {8};
  WPA_PUT_LE32(maximumFrame + sizeof(maximumFrame) - 4,
               (uint32_t)crc32(0, maximumFrame, sizeof(maximumFrame) - 4));
  rx = (struct RxRecord){.frame=maximumFrame, .length=sizeof(maximumFrame), .rate=12};
  if (radiotapPacket(&rx, 36, packet) != 16408 ||
      memcmp(packet + 25, maximumFrame, sizeof(maximumFrame))) goto done;
  rx.hasSignal = true; rx.signalDbm = -45;
  if (radiotapPacket(&rx, 36, packet) != 16409 ||
      packet[22] != (uint8_t)-45 ||
      memcmp(packet + 26, maximumFrame, sizeof(maximumFrame))) goto done;
  rx.rate = 44;
  if (radiotapPacket(&rx, 36, packet) != sizeof(packet) ||
      memcmp(packet + 36, maximumFrame, sizeof(maximumFrame))) goto done;
  rx.length++;
  if (radiotapPacket(&rx, 36, packet)) goto done;
  // --tsf pcap timestamp mapping uses hardware inter-frame deltas and stays monotonic.
  m.tsfTime = true; m.tsfClock = (struct MonTsfClock){0};
  m.tsfEpoch = (struct timeval){0}; m.tsfLastHeaderUs = 0; m.tsfAnchorUs = 0;
  rx = (struct RxRecord){.frame=frame, .length=48, .rate=12, .tsf=1000};
  frame[0] = 8;
  if (captureRecord(&m, &rx) || !m.tsfLastHeaderUs) goto done;
  uint64_t firstHdr = m.tsfLastHeaderUs;
  rx.tsf = 3500;
  if (captureRecord(&m, &rx) || m.tsfLastHeaderUs - firstHdr != 2500) goto done;
  m.tsfTime = false;
  if (monStatsSelftest()) goto done;
  // Pure buffer loss accounting: malformed descriptor tail, truncated <24B tail, and exact identity.
  uint8_t rawBuf[512] = {0};
  WPA_PUT_LE32(rawBuf, 48); WPA_PUT_LE32(rawBuf + 12, 4); WPA_PUT_LE32(rawBuf + 20, 1000);
  memcpy(rawBuf + 24, frame, 48);
  size_t rec1 = 72; // (24+48+7)&~7 = 72
  WPA_PUT_LE32(rawBuf + rec1, 400); WPA_PUT_LE32(rawBuf + rec1 + 12, 4); // Malformed second record.
  struct Monitor bm = {.channel=36, .width=20};
  uint64_t bframes = 0, bmal = 0, bev = 0;
  if (monitorAccountBuffer(&bm, rawBuf, (int)(rec1 + 40), false, &bframes, &bmal, &bev) ||
      bframes != 1 || bmal != 1 || bm.usbBytes != rec1 + 40 || bm.malformedBytes != 40) goto done;
  if (monitorAccountBuffer(&bm, rawBuf, (int)(rec1 + 10), false, &bframes, &bmal, &bev) ||
      bframes != 2 || bmal != 2 || bm.malformedBytes != 50) goto done;
  struct SurveySample ss0 = {.ofdmFa=100, .ofdmCca=500, .igi=40}, ss1 = {.ofdmFa=130, .ofdmCca=800, .igi=42};
  unsigned bPct; uint32_t faD, ccD; int rD, nD; bool hasR; double fRate;
  surveyCompute(&ss0, &ss1, 500, 0, 0, 0, &bPct, &faD, &ccD, &rD, &hasR, &nD, &fRate);
  if (faD != 30 || ccD != 300 || bPct != 3 || hasR || !(fRate > 59.0 && fRate < 61.0) || nD != -68) goto done;
  // Extended TSF in PCAP + monotonic --tsf pcap header timestamps across 32-bit wrap and small backward step.
  FILE *tsfFile = tmpfile();
  pcap_t *tsfDead = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
  bool tsfOk = false;
  struct Monitor tm = {.channel=36, .width=20, .tsfTime=true, .pcap=tsfDead};
  if (tsfFile && tsfDead && !pcap_compile(tsfDead, &tm.filter, "", 1, PCAP_NETMASK_UNKNOWN)) {
    char tsfFdPath[32];
    snprintf(tsfFdPath, sizeof(tsfFdPath), "/dev/fd/%d", fileno(tsfFile));
    tm.dumper = pcap_dump_open(tsfDead, tsfFdPath);
    if (tm.dumper) {
      rx = (struct RxRecord){.frame=frame, .length=48, .rate=12};
      uint32_t tsfVals[3] = {0xfffffff0u, 0x40u, 0x10u};
      tsfOk = true;
      for (unsigned i = 0; i < 3; i++) {
        rx.tsf = tsfVals[i];
        if (captureRecord(&tm, &rx)) { tsfOk = false; break; }
      }
      if (tsfOk && (pcap_dump_flush(tm.dumper) < 0 || fseek(tsfFile, 0, SEEK_SET))) tsfOk = false;
      if (tsfOk) {
        pcap_t *tsfReader = pcap_open_offline(tsfFdPath, error);
        if (!tsfReader) tsfOk = false;
        else {
          uint64_t prevHeaderUs = 0, prevTsft = 0;
          for (unsigned i = 0; i < 3; i++) {
            struct pcap_pkthdr *th; const u_char *td;
            if (pcap_next_ex(tsfReader, &th, &td) != 1) { tsfOk = false; break; }
            uint64_t hu = (uint64_t)th->ts.tv_sec * 1000000ull + (uint64_t)th->ts.tv_usec;
            uint64_t rt = WPA_GET_LE64(td + 8);
            if ((i && (hu < prevHeaderUs || rt < prevTsft)) || (i == 1 && rt != 0x100000040ull)) tsfOk = false;
            prevHeaderUs = hu; prevTsft = rt;
          }
          pcap_close(tsfReader);
        }
      }
    }
  }
  if (captureClose(&tm)) tsfOk = false;
  if (tsfFile && fclose(tsfFile)) tsfOk = false;
  if (!tsfOk) goto done;
  // Optional export of synthetic radiotap headers for external tcpdump/Python verification.
  const char *exportPath = getenv("T2U_SELFTEST_EXPORT_PCAP");
  if (exportPath) {
    uint8_t ef[64] = {8, 0}; // Data frame, non-null body, valid FCS.
    WPA_PUT_LE32(ef + 24, 0x08070605u);
    for (unsigned i = 28; i < 44; i++) ef[i] = (uint8_t)(i * 3);
    WPA_PUT_LE32(ef + 44, (uint32_t)crc32(0, ef, 44));
    struct RxRecord sample = {.frame=ef, .length=48, .rate=4, .tsf=1000000};
    struct { unsigned rate, bw, coding; int dbm; int corruptCrc; uint32_t tsf; } rows[] = {
      {4,0,0,-45,0,1000000u}, {0,0,0,0,0,1001200u}, {0,0,0,-72,0,1002400u}, {4,0,0,-60,1,1003600u},
      {12,0,0,-60,0,1004800u}, {15,1,1,-58,0,1006000u}, {12,0,0,0,0,1007200u},
      {15,1,3,-52,0,1008400u}, // HT40+signal+SGI+LDPC
      {44,0,0,-70,0,1009600u}, {48,1,4,-64,0,1010800u}, // VHT20, VHT40+STBC
      {46,2,3,-68,0,0x80000000u}, {53,2,1,0,0,0xfffffff0u}, // VHT80+SGI+LDPC, VHT80+SGI before 32-bit wrap
      {4,0,0,-45,0,0x40u} // Corrupt payload after CRC computed -> bad CRC, wrapped 64-bit TSF (0x100000040).
    };
    pcap_dumper_t *ed = pcap_dump_open(m.pcap, exportPath);
    if (!ed) goto done;
    struct MonTsfClock expClock = {0};
    bool expOk = true;
    for (unsigned i = 0; i < COUNT(rows); i++) {
      uint8_t efLocal[64];
      memcpy(efLocal, ef, sizeof(efLocal));
      sample.frame = efLocal; sample.length = 48;
      sample.rate = (uint8_t)rows[i].rate; sample.bandwidth = (uint8_t)rows[i].bw;
      sample.codingFlags = (uint8_t)rows[i].coding;
      sample.hasSignal = rows[i].dbm != 0; sample.signalDbm = (int8_t)rows[i].dbm;
      sample.crcError = rows[i].corruptCrc != 0;
      if (i == COUNT(rows) - 1) efLocal[30] ^= 1; // Corrupt payload after CRC computed -> bad CRC.
      sample.tsf = rows[i].tsf;
      uint8_t pkt[16419];
      size_t len = radiotapPacket(&sample, rows[i].rate < 12 ? 1 : 36, pkt);
      if (!len) { expOk = false; break; }
      WPA_PUT_LE64(pkt + 8, monTsfExtend(&expClock, rows[i].tsf));
      struct pcap_pkthdr ph = {.ts={1700000000 + (time_t)i, (suseconds_t)(i * 1200)}, .caplen=(bpf_u_int32)len, .len=(bpf_u_int32)len};
      pcap_dump((u_char *)ed, &ph, pkt);
    }
    if (pcap_dump_flush(ed) < 0) expOk = false;
    pcap_dump_close(ed);
    if (!expOk) goto done;
  }
  // Empty filter compiles as match-all and existing regular capture files are overwritten (symlinks refused).
  char capDir[] = "/tmp/t2u-capopen.XXXXXX";
  if (!mkdtemp(capDir)) goto done;
  char capFile[128], capLink[128];
  snprintf(capFile, sizeof(capFile), "%s/out.pcap", capDir);
  snprintf(capLink, sizeof(capLink), "%s/link.pcap", capDir);
  struct Monitor openTest = {.channel=36, .width=20};
  bool openOk = !captureOpen(&openTest, capFile, "") && !captureClose(&openTest) &&
                !captureOpen(&openTest, capFile, "") && !captureClose(&openTest) &&
                !symlink(capFile, capLink) && captureOpen(&openTest, capLink, "") < 0 &&
                !captureClose(&openTest);
  unlink(capLink); unlink(capFile); rmdir(capDir);
  if (!openOk) goto done;
  result = 0;
done:
  if (reader) pcap_close(reader);
  if (captureClose(&m)) result = 1;
  if (file && fclose(file)) result = 1;
  if (!result) puts("PASS: monitor channel/width planning, true 20 MHz sub-channel, hardware time, bad-FCS signal, RX bandwidth/rate counters, Radiotap/FCS, BPF and PCAP readback");
  return result;
}

#include "t2u_tdls_anqp.h"
#include "t2u_passpoint.h"

static unsigned ppExplicitFlags;   // PP_EXP_* bits for explicit user-supplied EAP flags.
static char ppCredPath[1024];
static struct PpCredStore ppActiveStore;
static bool ppStoreLoaded;
static bool ppAllowFallback;       // --passpoint-allow-fallback (fall back to explicit flags only).
static struct SecurityConfig ppBaseSecCfg;

struct Beacon {
  uint8_t bssid[6], ssid[32], ssidLength, channel, rates[32], rateCount, rsn[257], wpaIe[257], rsnxe[18];
  uint16_t capability, rsnLength, wpaIeLen, htCapabilities, vhtRxMap, vhtTxMap;
  uint8_t rsnxeLength;
  uint32_t vhtCapabilities;
  uint8_t htAmpdu, htMcs[16], htOperation[22], vhtOperation[5], wmmAc[4][4], wmmQosInfo;
  bool privacy, open, wep, saeH2e, hasCachedPmkid, hasHt, hasHtOperation, hasVht, hasVhtOperation, hasWmm, qosEnabled, htEnabled;
  bool hasMdie;
  uint8_t mdid[MOBILITY_DOMAIN_ID_LEN], ftCapab;
  uint8_t cachedPmkid[16];
  struct AnqpBeaconInfo anqp;
  int selectedKeyMgmt;
  unsigned selectedMfp;
  bool txReports;
  uint8_t htTxMcs;
  bool htAdaptive;
  bool htFirmware;
  bool htShortGi;
  bool ht40; // Managed 40 MHz or wider. Fixed-MCS transmit stays long GI.
  bool vht, vht80; // VHT rates (needs ht40), at 80 MHz (needs vht). Firmware rate control only.
  bool hasSignal;
  int8_t signalDbm;
  uint16_t aid;
  bool hasCountryMaxPower, hasPowerConstraint;
  int8_t countryMaxPowerDbm;
  uint8_t powerConstraintDb;
};

static bool matchesTarget(const struct Beacon *ap, const char *ssid, unsigned channel,
                          const uint8_t *bssid) {
  bool skipAddrFilter = injectAnyAddr && injectTestMode;
  return (skipAddrFilter || !ssid || (ap->ssidLength == strlen(ssid) && !memcmp(ap->ssid, ssid, ap->ssidLength))) &&
         (!channel || ap->channel == channel) && (skipAddrFilter || !bssid || !memcmp(ap->bssid, bssid, 6));
}

static unsigned apWidth(const struct Beacon *ap) { return ap->vht80 ? 80 : ap->ht40 ? 40 : 20; }

static int decodeHt(unsigned id, const uint8_t *p, size_t n, struct Beacon *ap) {
  if (id == 45) {
    if (ap->hasHt || n != 26) return -1;
    ap->htCapabilities = WPA_GET_LE16(p);
    ap->htAmpdu = p[2]; // Bits 1:0 longest A-MPDU it receives, bits 4:2 MPDU start spacing.
    memcpy(ap->htMcs, p + 3, sizeof(ap->htMcs));
    ap->hasHt = true;
  } else if (id == 61) {
    if (ap->hasHtOperation || n != 22 || !p[0] ||
        (ap->channel && ap->channel != p[0])) return -1;
    ap->channel = p[0];
    memcpy(ap->htOperation, p, sizeof(ap->htOperation));
    ap->hasHtOperation = true;
  } else if (id == 191) {
    if (ap->hasVht || n != 12) return -1;
    ap->vhtCapabilities = WPA_GET_LE32(p);
    ap->vhtRxMap = WPA_GET_LE16(p + 4);
    ap->vhtTxMap = WPA_GET_LE16(p + 8);
    ap->hasVht = true;
  } else if (id == 192) {
    if (ap->hasVhtOperation || n != 5) return -1;
    memcpy(ap->vhtOperation, p, sizeof(ap->vhtOperation));
    ap->hasVhtOperation = true;
  }
  return 0;
}

// VHT rates the AP receives on one stream: MCS0..7, 8 or 9 (0 = none).
static unsigned vhtRates(const struct Beacon *ap) {
  return !ap->hasVht || (ap->vhtRxMap & 3) == 3 ? 0 : 8 + (ap->vhtRxMap & 3);
}

static bool vhtTarget(const struct Beacon *ap) {
  unsigned center, side;
  // Only the 1SS basic VHT-MCS field matters to this station: value 3 means no basic 1SS rate.
  // Real APs send 0x0000/0x0002 or 0xfffc/0xfffe; requiring all upper NSS fields to be 3 drops VHT80.
  if (!ap->ht40 || !ap->hasVhtOperation || !vhtRates(ap) || !capturePlan(ap->channel, 80, &center, &side) ||
      (ap->vhtOperation[3] & 3) == 3) return false;
  // Width 1 with a second center is 160 MHz; the first center is still our 80 MHz block.
  return !ap->vht80 || (ap->vhtOperation[0] == 1 && ap->vhtOperation[1] == center);
}

static int htSecondaryDir(const struct Beacon *ap) {
  if (!ap->ht40) return 0;
  unsigned sec = ap->htOperation[1] & 3;
  return sec == 1 ? 1 : sec == 3 ? -1 : 0;
}

// Short GI support at the negotiated width, as rtw88: VHT SGI80, HT SGI40 or HT SGI20.
static bool sgiSupported(const struct Beacon *ap) {
  return ap->vht80 ? (ap->vhtCapabilities & 0x20) != 0 :
         ap->ht40 ? (ap->htCapabilities & 0x40) != 0 : (ap->htCapabilities & 0x20) != 0;
}

static bool htTarget(const struct Beacon *ap, bool shortGi) {
  unsigned center, side;
  int secDir = htSecondaryDir(ap);
  if (ap->ht40 && (!stationTxChannel(ap->channel) || !(ap->htCapabilities & 2) ||
      (band24(ap->channel) && ((ap->htCapabilities & 0x4000u) || phyTuneCfg.obssIntolerant)) ||
      !secDir || !capturePlanEx(ap->channel, 40, secDir, &center, &side) ||
      (ap->htOperation[1] & 7) != (side == 2 ? 5 : 7))) return false;
  if (ap->vht ? !vhtTarget(ap) : ap->vht80) return false;
  if ((shortGi && !sgiSupported(ap)) ||
      !ap->hasHt || !ap->hasHtOperation || !ap->hasWmm || ap->htMcs[0] != 255 ||
      ap->htOperation[0] != ap->channel || (ap->htOperation[1] & 3) == 2 ||
      // STBC beacon (0x0100) and L-SIG TXOP protection (0x0200) need nothing from us;
      // dual beacon/CTS (0x00c0) and PCO (0x0c00) still refuse wide operation.
      (WPA_GET_LE16(ap->htOperation + 4) & ~0x0300u)) return false;
  // Any protection mode is accepted, at join and live: ccmpEncrypt then sends RTS first.
  // Basic HT-MCS bits 0..76 (bytes 6..15) may name basic rates above 1SS; only reserved bytes must be zero.
  for (unsigned i = 16; i < sizeof(ap->htOperation); i++)
    if (ap->htOperation[i]) return false;
  return true;
}

// vht40-* and vht80-* commands: the widest mode this AP offers, 80 -> 40 -> 20 MHz.
static void fallbackWidth(struct Beacon *ap) {
  while (ap->ht40 && !htTarget(ap, false)) {
    if (ap->vht80) ap->vht80 = false;
    else if (ap->vht) ap->vht = false;
    else ap->ht40 = false;
  }
}

static int decodeWmm(const uint8_t *p, size_t n, struct Beacon *ap) {
  if (n < 5 || memcmp(p, "\x00\x50\xf2\x02\x01", 5)) return 0;
  if (ap->hasWmm || n != 24 || p[5] != 1) return -1;
  unsigned seen = 0;
  for (unsigned i = 0; i < 4; i++) {
    const uint8_t *ac = p + 8 + i * 4;
    unsigned index = (ac[0] >> 5) & 3;
    if ((seen & (1u << index)) || (ac[0] & 15) < 2 || !(ac[1] & 15) ||
        (ac[1] & 15) > (ac[1] >> 4)) return -1;
    seen |= 1u << index;
    memcpy(ap->wmmAc[index], ac, 4);
  }
  ap->wmmQosInfo = p[6]; ap->hasWmm = true;
  return 0;
}

static bool edcaValues(const struct Beacon *ap, uint32_t values[4]) {
  if (!ap->hasWmm) return false;
  if (ap->wmmAc[0][0] & 0x10) return false; // No ADDTS support; all data uses best effort.
  unsigned slot = ap->channel > 14 || (ap->capability & 0x400) ? 9 : 20;
  unsigned sifs = ap->channel > 14 ? 16 : 10;
  for (unsigned i = 0; i < 4; i++) {
    unsigned aifs = (ap->wmmAc[i][0] & 15) * slot + sifs;
    unsigned txop = WPA_GET_LE16(ap->wmmAc[i] + 2);
    if (aifs > 255 || txop > 0x7ff) return false;
    values[i] = txop << 16 | (uint32_t)ap->wmmAc[i][1] << 8 | aifs;
  }
  return true;
}

// Called only after managementResponse validates addressed association success.
static bool associationWmm(const uint8_t *frame, size_t size, struct Beacon *ap) {
  if (size < 34) return false;
  if (ap->channel <= 14 && ((WPA_GET_LE16(frame + 24) ^ ap->capability) & 0x400))
    return false; // Require a fresh scan if slot timing changed during association.
  struct Beacon parsed = *ap;
  parsed.hasWmm = false;
  if (htTest) parsed.hasHt = parsed.hasHtOperation = parsed.hasVht = parsed.hasVhtOperation = false;
  size -= 4;
  for (size_t p = 30; p < size;) {
    if (size - p < 2 || frame[p + 1] > size - p - 2) return false;
    if (frame[p] == 221 && decodeWmm(frame + p + 2, frame[p + 1], &parsed)) return false;
    if (htTest && decodeHt(frame[p], frame + p + 2, frame[p + 1], &parsed)) return false;
    p += frame[p + 1] + 2;
  }
  uint32_t values[4];
  if (!edcaValues(&parsed, values)) return false;
  // The AP answered without VHT: send HT40, also inside an already tuned 80 MHz channel.
  if (!parsed.hasVht || !parsed.hasVhtOperation) parsed.vht = parsed.vht80 = false;
  if (htTest && !htTarget(&parsed, htSgiTest)) return false;
  *ap = parsed;
  return true;
}

struct IqPair { int x, y; };
static bool iqComplete(uint32_t status, bool receive) {
  return (status & 0x400) && !(status & (receive ? 0x800 : 0x1000));
}
static int signed11(unsigned value) {
  value &= 0x7ff;
  return value & 0x400 ? (int)value - 0x800 : (int)value;
}
static bool averageIq(const struct IqPair samples[3], unsigned threshold,
                       struct IqPair *result) {
  for (unsigned i = 0; i < 3; i++)
    for (unsigned j = i + 1; j < 3; j++)
      if (samples[i].x && samples[j].x && (unsigned)abs(samples[i].x - samples[j].x) < threshold &&
          (unsigned)abs(samples[i].y - samples[j].y) < threshold) {
        *result = (struct IqPair){(samples[i].x + samples[j].x) / 2,
                                 (samples[i].y + samples[j].y) / 2};
        return true;
      }
  return false;
}
// rtw8821a_iqk_tx_vdf_true: the phase step between the two y results, scaled as there.
static uint32_t vdfPhase(int first, int second) {
  int dt = 2 * (second - first);
  dt = 16 * dt * 10000 / 15708;
  return (uint32_t)((dt >> 1) + (dt & 1)) & 0x3fff;
}
static int decodeBeacon(const uint8_t *frame, size_t size, struct Beacon *beacon) {
  // RCR APP_FCS is enabled; remove four trailing CRC bytes before walking IEs.
  if (size < 40 || frame[0] != 0x80 || (frame[1] & 3) || (frame[22] & 15)) return -1;
  *beacon = (struct Beacon){.privacy = (frame[34] & 0x10) != 0};
  beacon->capability = WPA_GET_LE16(frame + 34);
  memcpy(beacon->bssid, frame + 16, 6);
  bool hasSsid = false;
  const uint8_t *countryBody = NULL;
  size_t countryLen = 0;
  size_t p = 36;
  size -= 4;
  for (; p < size;) {
    if (size - p < 2 || frame[p + 1] > size - p - 2) return -1;
    unsigned id = frame[p], n = frame[p + 1];
    if (id == 0) {
      if (hasSsid || n > 32) return -1;
      hasSsid = true;
      beacon->ssidLength = n;
      memcpy(beacon->ssid, frame + p + 2, n);
    } else if (id == 3 || id == 61) {
      if ((id == 3 && n != 1) || (id == 61 && n != 22) || !frame[p + 2] ||
          (beacon->channel && beacon->channel != frame[p + 2])) return -1;
      beacon->channel = frame[p + 2];
      if (id == 61) {
        if (decodeHt(id, frame + p + 2, n, beacon)) return -1;
      }
    } else if (id == 1 || id == 50) {
      if (n > sizeof(beacon->rates) - beacon->rateCount) return -1;
      memcpy(beacon->rates + beacon->rateCount, frame + p + 2, n);
      beacon->rateCount += n;
    } else if (id == 7) {
      if (!countryBody) { countryBody = frame + p + 2; countryLen = n; }
    } else if (id == 32) {
      uint8_t db = 0;
      if (!beacon->hasPowerConstraint && phyTuneParsePowerConstraint(frame + p + 2, n, &db)) {
        beacon->hasPowerConstraint = true;
        beacon->powerConstraintDb = db;
      }
    } else if (id == 48) {
      if (beacon->rsnLength) return -1;
      memcpy(beacon->rsn, frame + p, n + 2);
      beacon->rsnLength = n + 2;
    } else if (id == 244) {
      if (beacon->rsnxeLength) return -1;
      if (n + 2 <= sizeof(beacon->rsnxe)) {
        memcpy(beacon->rsnxe, frame + p, n + 2);
        beacon->rsnxeLength = (uint8_t)(n + 2);
      }
    } else if (id == WLAN_EID_MOBILITY_DOMAIN) {
      if (beacon->hasMdie || n != FT_MDIE_BODY_LEN) return -1;
      beacon->hasMdie = true;
      memcpy(beacon->mdid, frame + p + 2, MOBILITY_DOMAIN_ID_LEN);
      beacon->ftCapab = frame[p + 4];
    } else if (id == 45 || id == 191 || id == 192) {
      if (decodeHt(id, frame + p + 2, n, beacon)) return -1;
    } else if (id == 221) {
      if (n >= 4 && !memcmp(frame + p + 2, "\x00\x50\xf2\x01", 4)) {
        if (beacon->wpaIeLen || n + 2 > sizeof(beacon->wpaIe)) return -1;
        memcpy(beacon->wpaIe, frame + p, n + 2);
        beacon->wpaIeLen = (uint16_t)(n + 2);
      } else if (decodeWmm(frame + p + 2, n, beacon)) return -1;
    }
    p += n + 2;
  }
  if (countryBody && beacon->channel) {
    int8_t maxDbm = 0;
    if (phyTuneParseCountryMaxPower(countryBody, countryLen, beacon->channel, &maxDbm)) {
      beacon->hasCountryMaxPower = true;
      beacon->countryMaxPowerDbm = maxDbm;
    }
  }
  if (hasSsid) anqpParseBeaconIes(frame + 36, size - 36, &beacon->anqp);
  return hasSsid ? 0 : -1;
}

enum PowerRate { POWER_CCK, POWER_OFDM, POWER_HT20, POWER_HT40, POWER_VHT80 };
static int dfsTxPowerSafe(const uint8_t efuse[512], unsigned channel, enum PowerRate rate);
static int txPower(const uint8_t efuse[512], unsigned channel, enum PowerRate rate) {
  if (!efuse || (unsigned)rate > POWER_VHT80) return -1;
  bool cck = rate == POWER_CCK;
  if ((rate == POWER_VHT80 && (band24(channel) || channel == 165)) ||
      (rate == POWER_HT40 && channel == 165)) return -1;
  if (channel >= 52 && channel <= 144 && channel % 4 == 0)
    return (dfsClientOptIn || forceDfsTx) ? dfsTxPowerSafe(efuse, channel, rate) : -1;
  if (!managedChannel(channel) || (cck && !band24(channel))) return -1;
  // Per-channel EFUSE power group from rtw_get_channel_group() (rtw88/phy.c):
  // 2.4 GHz: 1-2->0, 3-5->1, 6-8->2, 9-11->3, 12-13->4; 5 GHz: 36/40->0, 44/48->1,
  // 149/153->10, 157/161->11, 165->12.
  // Factory units and BCD PG bases from rtw88. Target 20 half-dBm units (10 dBm),
  // below every FCC limit in rtw8821a_table.c for these bands (min 22); not an RF measurement.
  // HT20 takes the high signed nibble and MCS7 PG base; OFDM takes the low nibble.
  bool g24 = band24(channel);
  unsigned group = g24 ? (channel <= 2 ? 0 : (channel <= 5 ? 1 : (channel <= 8 ? 2 :
                         (channel <= 11 ? 3 : 4)))) : channel <= 40 ? 0 : channel <= 48 ? 1 :
                         channel <= 153 ? 10 : channel <= 161 ? 11 : 12;
  const uint8_t *block = efuse + 0x22 + (group & ~1u); // The two 40 MHz halves of the 80 MHz channel.
  unsigned address = (cck ? 0x10u : g24 ? 0x16u : 0x22u) + group;
  unsigned diffAddress = g24 ? 0x1b : 0x30;
  if (efuse[address] > 63 || (rate == POWER_VHT80 && (block[0] > 63 || block[1] > 63))) return -1;
  // rtw88's 80 MHz base is the average of the two 40 MHz bases, plus the VHT 1S bw80 nibble.
  int base = rate == POWER_VHT80 ? (block[0] + block[1]) / 2 : efuse[address];
  int nibble = rate == POWER_VHT80 ? efuse[0x36] >> 4 :
    rate == POWER_HT20 ? efuse[diffAddress] >> 4 : efuse[diffAddress] & 15;
  // Single-stream HT40 uses bw40_base directly, no bw20/OFDM nibble.
  int diff = cck || rate == POWER_HT40 ? 0 : nibble >= 8 ? nibble - 16 : nibble;
  int pgBase = cck ? 32 : rate >= POWER_HT20 ? (g24 ? 26 : 24) :
                                                            (g24 ? 28 : 26);
  int index = base + diff + 20 - pgBase;
  return index >= 0 && index <= 63 ? index : -1;
}

// Conservative DFS 5 GHz power index from factory 5G per-group PG base (0x22+group).
// rtw_get_channel_group() in rtw88 phy.c: 52..58->2, 60..64->3, 100..106->4, 108..114->5,
// 116..122->6, 124..130->7, 132..138->8, 140..144->9. Uses the same 5G PG bases (24/26)
// and 80 MHz block average as txPower(), then hard-caps base index at 20 units (10 dBm)
// so ratePower()'s DFS caps never exceed rtw8821a_txpwr_lmt minimums across FCC/ETSI/MKK.
static int dfsTxPowerSafe(const uint8_t efuse[512], unsigned channel, enum PowerRate rate) {
  if (!efuse || (unsigned)rate > POWER_VHT80 || rate == POWER_CCK || channel < 52 || channel > 144 ||
      channel % 4 != 0 || !captureChannel(channel)) return -1;
  unsigned group = channel <= 58 ? 2 : channel <= 64 ? 3 : channel <= 106 ? 4 : channel <= 114 ? 5 :
    channel <= 122 ? 6 : channel <= 130 ? 7 : channel <= 138 ? 8 : 9;
  const uint8_t *block = efuse + 0x22 + (group & ~1u);
  if (efuse[0x22 + group] > 63 || (rate == POWER_VHT80 && (block[0] > 63 || block[1] > 63)))
    return -1;
  int base = rate == POWER_VHT80 ? (block[0] + block[1]) / 2 : efuse[0x22 + group];
  int nibble = rate == POWER_OFDM ? efuse[0x30] & 15 : rate == POWER_VHT80 ? efuse[0x36] >> 4 :
    rate == POWER_HT20 ? efuse[0x30] >> 4 : 0;
  int diff = (rate == POWER_HT40) ? 0 : nibble >= 8 ? nibble - 16 : nibble;
  int pgBase = rate >= POWER_HT20 ? 24 : 26;
  int index = base + diff + 20 - pgBase;
  if (index < 0) index = 0;
  if (index > 20) index = 20; // Hard cap base index at 20 units (10 dBm) before per-rate extra.
  return index;
}

static unsigned dfsRateCap(unsigned channel, bool ht40, bool vht80, unsigned rate) {
  // Minimum regional limits across FCC/ETSI/MKK in rtw8821a_txpwr_lmt above 10 dBm (20 half-dBm).
  // Channels 144/142/138 are absent from the table, so use the tightest adjacent limit.
  if (rate >= 44 && vht80) return 0; // bw=2 centers 58/106/122 min=20 (10 dBm).
  if (ht40 && rate >= 12) {
    if (channel == 60 || channel == 64 || channel == 100 || channel == 104 || channel >= 140)
      return 4; // bw=1 centers 62/102 min=24 (12 dBm); 142 absent.
    return 10; // bw=1 centers 54/110/118/126/134 min=30 (15 dBm).
  }
  if (channel == 64 || channel >= 140) return 6; // bw=0 ch 64/140 min=26 (13 dBm); 144 absent.
  if (channel == 100 || channel == 104 || channel == 132 || channel == 136)
    return 8; // bw=0 min=28 (14 dBm).
  return 10; // bw=0 min=30 (15 dBm).
}

static int staTxPower(const uint8_t efuse[512], unsigned ch, enum PowerRate rate) {
  return txPower(efuse, ch, rate);
}

// rtw88 per-rate targets above txPower's 10 dBm base: rtw8821a_bb_pg capped by the
// lowest regional limit in rtw8821a_txpwr_lmt (FCC/ETSI/MKK) for both bands.
// 2.4 GHz: CCK up to 14 dBm (13 on ch 13), OFDM/HT20 up to 16 dBm (12-15 at band edges),
// HT40 capped by min(limit_20M[primary], limit_40M[center]) per phy.c:2320-2333.
// 5 GHz: up to 15 dBm, except 13 dBm for HT40 on 36+40 (center 38) and 11 or 14 dBm for VHT80.
// Rates are descriptor codes 0..3 (CCK), 4..11 (OFDM), 12..19 (HT MCS0..7), 44..53 (VHT MCS0..9).
static int txPowerBaseOffset(unsigned channel, int baseIndex) {
  // On DFS channels, dfsTxPowerSafe() caps the raw TXAGC index at 20.
  if (channel >= 52 && channel <= 144 && baseIndex >= 20) return 0;
  return baseIndex - 20;
}

static int ratePowerOffset(const struct Beacon *ap, unsigned rate, int index, int offset) {
  if (phyTuneCfg.hasTxPowerOverride)
    return phyTuneOverridePowerIndex(phyTuneCfg.txPowerOverrideDbm);
  static const uint8_t extra2[] = {18,16,14,12, 18,18,16,16,14,12,10,8, 18,18,16,14,12,10,8,6};
  static const uint8_t extra5[] = {10,10,10,10,10,10,8,6, 10,10,10,10,10,8,6,4,2,0};
  int addHalfDbm = 0;
  if (band24(ap->channel)) {
    if (rate < COUNT(extra2)) {
      unsigned add = extra2[rate];
      unsigned cap = rate < 4 ? (ap->channel == 13 ? 6 : 8) :
        rate < 12 ? (ap->channel <= 2 || (ap->channel >= 9 && ap->channel <= 11) ? 10 :
                     ap->channel <= 8 ? 12 : ap->channel == 12 ? 6 : 4) :
                    (ap->channel >= 3 && ap->channel <= 8 ? 12 : ap->channel == 13 ? 4 : 6);
      if (ap->ht40 && rate >= 12) {
        unsigned center, side;
        if (capturePlanEx(ap->channel, 40, htSecondaryDir(ap), &center, &side) &&
            center >= 3 && center <= 11) {
          static const uint8_t cap40[] = {6,6,6, 12,12,12, 6,4,2}; // limit_40M[center] - 20.
          if (cap40[center - 3] < cap) cap = cap40[center - 3];
        }
      }
      addHalfDbm = (int)(add > cap ? cap : add);
    }
  } else if ((rate >= 4 && rate <= 19) || (rate >= 44 && rate <= 53)) {
    unsigned add = extra5[rate - (rate >= 44 ? 36 : 4)];
    unsigned cap = (ap->channel >= 52 && ap->channel <= 144) ?
      dfsRateCap(ap->channel, ap->ht40, ap->vht80, rate) :
      rate >= 44 && ap->vht80 ? (ap->channel <= 48 ? 2 : 8) : ap->ht40 && ap->channel < 44 && rate >= 12 ? 6 : 10;
    addHalfDbm = (int)(add > cap ? cap : add);
  }
  int halfDbm = index - offset + addHalfDbm;
  int clamped = phyTuneClampPowerIndex(halfDbm, ap->hasCountryMaxPower, ap->countryMaxPowerDbm,
                                       ap->hasPowerConstraint, ap->powerConstraintDb,
                                       phyTuneCfg.hasTxPowerCap, phyTuneCfg.txPowerCapDbm);
  int hwIdx = clamped + offset;
  return hwIdx < 0 ? 0 : (hwIdx > 63 ? 63 : hwIdx);
}

static int ratePower(const struct Beacon *ap, unsigned rate, int baseIndex) {
  return ratePowerOffset(ap, rate, baseIndex, txPowerBaseOffset(ap->channel, baseIndex));
}

static bool selectApSecurity(const struct Beacon *ap, int *outAkm, unsigned *outMfp, bool *outH2e);
static bool tkipSelectWpa1(const struct Beacon *ap, int *outPairwise, int *outGroup);
static size_t buildAssocWpa1Ie(int pairwise, int group, uint8_t out[64]);
static bool wepSelectAp(const struct Beacon *ap);
static int wepParseKey(const char *input, uint8_t outKey[13], size_t *outLen);
static uint8_t tdLookup(const uint8_t *ssid, uint8_t ssidLen);
static size_t buildAssocRsnIe(const struct Beacon *ap, uint8_t out[64],
                              uint8_t rsnxeOut[8], size_t *rsnxeLen);
static size_t oweAppendAssocReqIe(uint8_t *out, size_t cap);

// Select AP security including IEEE 802.11r FT AKMs when MDIE is present (or required by --ft).
static bool selectTargetSecurity(const struct Beacon *ap, int *outAkm, unsigned *outMfp, bool *outH2e) {
  if (outAkm) *outAkm = 0;
  if (outMfp) *outMfp = 0;
  if (outH2e) *outH2e = false;
  if (!ap) return false;
  if (ap->hasMdie && !secCfg.openMode && !secCfg.oweMode && !secCfg.wpa1Mode && !secCfg.wepMode && ap->privacy &&
      ap->rsnLength && ap->rsnLength <= sizeof(ap->rsn) &&
      (ap->capability & 1) && !(ap->bssid[0] & 1) &&
      memcmp(ap->bssid, "\0\0\0\0\0\0", 6) && ap->rateCount &&
      ap->rateCount <= sizeof(ap->rates) && ap->ssidLength <= sizeof(ap->ssid)) {
    struct wpa_ie_data sec;
    if (!wpa_parse_wpa_ie_rsn(ap->rsn, ap->rsnLength, &sec) &&
        (sec.group_cipher & WPA_CIPHER_CCMP) &&
        (sec.pairwise_cipher & WPA_CIPHER_CCMP)) {
      bool apMfpr = (sec.capabilities & WPA_CAPABILITY_MFPR) != 0;
      bool apMfpc = (sec.capabilities & WPA_CAPABILITY_MFPC) != 0;
      bool pmfCompat = !(apMfpr && secCfg.pmfMode == PMF_OFF) &&
                       !(secCfg.pmfMode == PMF_REQUIRED && !apMfpc && !apMfpr);
      uint8_t td = tdLookup(ap->ssid, ap->ssidLength);
      int ftAkm = pmfCompat ? ftSelectAkm(sec.key_mgmt, secCfg.hasPassphrase,
                                          secCfg.eapMode != EAP_MODE_NONE,
                                          secCfg.wpa3Mode, secCfg.openMode,
                                          secCfg.oweMode, ap->hasMdie,
                                          apMfpc, apMfpr, td) : 0;
      if (ftAkm) {
        unsigned mfp = 0;
        if (ftAkm == WPA_KEY_MGMT_FT_SAE) {
          if (secCfg.pmfMode == PMF_OFF || (!apMfpc && !apMfpr)) ftAkm = 0;
          else mfp = 2;
        } else if (ftAkm == WPA_KEY_MGMT_FT_IEEE8021X &&
                   (td & TRANSITION_DISABLE_WPA3_ENTERPRISE)) {
          if (secCfg.pmfMode == PMF_OFF || (!apMfpc && !apMfpr)) ftAkm = 0;
          else mfp = 2;
        } else if (secCfg.pmfMode == PMF_REQUIRED || apMfpr) {
          mfp = 2;
        } else if (secCfg.pmfMode == PMF_OPTIONAL && apMfpc) {
          mfp = 1;
        }
        if (ftAkm && mfp && sec.mgmt_group_cipher &&
            !(sec.mgmt_group_cipher & WPA_CIPHER_AES_128_CMAC))
          ftAkm = 0;
        if (ftAkm) {
          bool h2e = (ftAkm == WPA_KEY_MGMT_FT_SAE) && (ap->rsnxeLength >= 3) &&
                     ((ap->rsnxe[2] & 0x20) != 0);
          if (outAkm) *outAkm = ftAkm;
          if (outMfp) *outMfp = mfp;
          if (outH2e) *outH2e = h2e;
          return true;
        }
      }
    }
  }
  if (ftOptIn) return false;
  return selectApSecurity(ap, outAkm, outMfp, outH2e);
}

static size_t buildTargetRsnIe(const struct Beacon *ap, uint8_t out[64],
                               uint8_t rsnxeOut[8], size_t *rsnxeLen) {
  int akm = ap->selectedKeyMgmt;
  unsigned mfp = ap->selectedMfp;
  bool h2e = ap->saeH2e;
  if (!akm && !selectTargetSecurity(ap, &akm, &mfp, &h2e)) return 0;
  if (ftAkmSupported(akm))
    return ftBuildRsnIe(akm, mfp, ap->hasCachedPmkid ? ap->cachedPmkid : NULL,
                        h2e, out, rsnxeOut, rsnxeLen);
  return buildAssocRsnIe(ap, out, rsnxeOut, rsnxeLen);
}

static bool supportedTarget(const struct Beacon *ap) {
  if (!selectTargetSecurity(ap, NULL, NULL, NULL)) return false;
  const uint8_t legacy[] = {2,4,11,22,12,18,24,36,48,72,96,108};
  bool lowest = false;
  for (unsigned i = 0; i < ap->rateCount; i++) {
    unsigned rate = ap->rates[i] & 127;
    bool supported = false;
    for (unsigned j = ap->channel > 14 ? 4 : 0; j < COUNT(legacy); j++)
      if (rate == legacy[j]) supported = true;
    if (!supported) return false; // This bounded test advertises legacy rates only.
    if (rate == (ap->channel > 14 ? 12 : 2)) lowest = true;
  }
  return lowest;
}

// Failures per access point since the last good session, for connect and auto-bench.
static struct AutoFailure { uint8_t bssid[6]; unsigned count; } autoFailed[16];
static uint8_t autoChosen[6];
static unsigned autoRetries;
static unsigned autoFailureCount(const uint8_t bssid[6]) {
  for (unsigned i = 0; i < COUNT(autoFailed) && autoFailed[i].count; i++)
    if (!memcmp(autoFailed[i].bssid, bssid, 6)) return autoFailed[i].count;
  return 0;
}
static unsigned *autoFailures(const uint8_t bssid[6]) {
  unsigned i = 0;
  while (i < COUNT(autoFailed) - 1 && autoFailed[i].count && memcmp(autoFailed[i].bssid, bssid, 6)) i++;
  if (memcmp(autoFailed[i].bssid, bssid, 6)) { memcpy(autoFailed[i].bssid, bssid, 6); autoFailed[i].count = 0; }
  return &autoFailed[i].count;
}

// Sets the widest mode worth trying and ranks this AP; INT_MIN is unusable. Each failure drops
// one step: widest -> 40 MHz -> HT20 firmware -> legacy -> skip. htFirmware=false means legacy.
// Weights are from fw-bench on six APs (2026-12-22): VHT80 at -73 dBm, HT20 at -67 on 5 GHz and
// HT20 at -52 on 2.4 GHz were about equal; legacy had a third of HT20's speed. At -78 VHT80 was
// no faster than HT20, at -86 it failed.
// ponytail: one site and one antenna position; refit if connect picks a slower AP elsewhere.
static int autoScore(struct Beacon *ap, unsigned failures) {
  uint32_t edca[4];
  int signal = ap->hasSignal ? ap->signalDbm : -100;
  if (failures > 3 || !stationTxChannel(ap->channel) || !supportedTarget(ap)) return INT_MIN;
  // Each failed setup drops one step: widest -> 40 MHz -> HT20 firmware -> legacy. VHT80 needs
  // -78 dBm, 40 MHz -82 dBm; without that margin the narrower mode connects reliably.
  ap->ht40 = failures <= 1 && signal >= -82;
  ap->vht = ap->ht40 && !band24(ap->channel) && signal >= -78;
  ap->vht80 = ap->vht && !failures;
  fallbackWidth(ap);
  ap->htFirmware = failures < 3 && htTarget(ap, false) && edcaValues(ap, edca);
  if (!ap->htFirmware) ap->ht40 = ap->vht = ap->vht80 = false;
  unsigned width = apWidth(ap);
  return signal - 10 * (int)failures - (ap->htFirmware ? 0 : 10) +
    (band24(ap->channel) ? (width == 40 ? 3 : 0) : width == 80 ? 21 : width == 40 ? 18 : 15);
}

// After every connect or auto-bench session. True: retry now, with less from that AP or another one.
static bool autoFallback(int result, bool poweredDown, uint64_t now) {
  bool chosen = memcmp(autoChosen, (const uint8_t[6]){0}, 6) != 0;
  if (result == 0 || (sessionReadyAt && now - sessionReadyAt >= 60000)) {
    memset(autoFailed, 0, sizeof(autoFailed)); autoRetries = 0; return false;
  }
  if (!chosen || !poweredDown || (result != LIBUSB_ERROR_TIMEOUT && result != LIBUSB_ERROR_ACCESS &&
      result != LIBUSB_ERROR_NOT_SUPPORTED && result != SESSION_LINK_LOST && result != SESSION_LEASE_LOST)) return false;
  ++*autoFailures(autoChosen);
  return !sessionReadyAt && autoRetries++ < 3;
}

static size_t apAppendHtWmmIes(uint8_t *frame, size_t offset, size_t capacity, const struct Beacon *ap);
static size_t apBeaconTim(uint8_t frame[512], const struct Beacon *ap,
                          uint8_t dtimCtrl, const uint8_t pvb[3], size_t *timOffsetOut);
static size_t apBeacon(uint8_t frame[512], const struct Beacon *ap);

static void txChecksum(uint8_t descriptor[40]) {
  WPA_PUT_LE16(descriptor + 28, 0);
  uint16_t checksum = 0;
  for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(descriptor + i);
  WPA_PUT_LE16(descriptor + 28, checksum);
}

// rtw88's response rates per band. On 2.4 GHz a CCK-only basic rate set requires CCK responses.
static uint32_t responseRates(const struct Beacon *ap) {
  static const uint8_t basicOfdm[] = {0x8c,0x92,0x98,0xa4,0xb0,0xc8,0xe0,0xec};
  if (!band24(ap->channel)) return 0x150;
  for (unsigned i = 0; i < ap->rateCount; i++)
    if (memchr(basicOfdm, ap->rates[i], sizeof(basicOfdm))) return 0x15f;
  return 0xf;
}

// vht: number of VHT rates in the mask, 0 for an HT session.
static bool firmwareRaCommandDfs(unsigned channel, unsigned width, unsigned vht, bool shortGi,
                                 bool allowDfs, uint8_t command[8]) {
  unsigned center, side;
  memset(command, 0, 8);
  bool channelOk = managedChannel(channel) || ((allowDfs || forceDfsTx) && stationTxChannel(channel));
  if (!channelOk || !capturePlan(channel, width, &center, &side) || vht > 10 ||
      (vht ? (band24(channel) || vht < 8 || width < 40) : width == 80)) return false;
  command[0] = 0x40; // Pinned rtw88 RA_INFO, MACID0.
  // Association-only: rtw_sta_add initializes RA level1 (bits22:21), then clears it.
  command[2] = (shortGi ? 0x80 : 0) | 0x20 | (vht ? 10 : band24(channel) ? (width == 40 ? 1 : 3) : 5);
  command[3] = 0x40 | (vht ? 0x10 : 0) | width / 40; // Disable power training; VHT enable; no LDPC.
  WPA_PUT_LE32(command + 4, vht ? ((1u << vht) - 1) << 12 | 0x10u :
    0x000ff000u | (band24(channel) ? 0x15u : 0x30u)); // One stream + rtw88 legacy fallback.
  return true;
}

static bool firmwareRaCommand(unsigned channel, unsigned width, unsigned vht, bool shortGi, uint8_t command[8]) {
  return firmwareRaCommandDfs(channel, width, vht, shortGi, false, command);
}

static void txDescriptor(uint8_t descriptor[40], size_t length, unsigned channel, unsigned queue) {
  memset(descriptor, 0, 40);
  WPA_PUT_LE32(descriptor, (uint32_t)length | 40u << 16 | 1u << 26 | 1u << 31);
  WPA_PUT_LE32(descriptor + 4, queue << 8 | (channel > 14 ? 7u : 8u) << 16);
  WPA_PUT_LE32(descriptor + 12, 1u << 8 | 1u << 10);
  WPA_PUT_LE32(descriptor + 16, 0x1f00 | (channel > 14 ? 4 : 0));
  WPA_PUT_LE32(descriptor + 32, 1u << 15);
  txChecksum(descriptor);
}

static bool requestTxReport(uint8_t *buffer, size_t length, uint8_t token) {
  if (!token || (token & 3) || length < 40 || buffer[2] != 40 ||
      WPA_GET_LE16(buffer) != length - 40) return false;
  WPA_PUT_LE32(buffer + 8, WPA_GET_LE32(buffer + 8) | (1u << 19));
  WPA_PUT_LE32(buffer + 24, (WPA_GET_LE32(buffer + 24) & ~0xfffu) | token);
  txChecksum(buffer);
  return true;
}

static bool unicastMac(const uint8_t mac[6]);

static bool validInjectionRate(unsigned channel, unsigned width, unsigned rate) {
  unsigned center, side;
  if (!managedChannel(channel) || (rate <= 3 && !band24(channel))) return false;
  if (width != 20 && ((width == 80 && band24(channel)) || channel == 165 ||
      !capturePlan(channel, width, &center, &side)))
    return false;
  if (rate <= 3) return band24(channel);
  if (rate <= 19) return true;
  return rate >= 44 && rate <= 53 && !band24(channel);
}

// Raw 802.11 MPDU preparation (no FCS): accepts management, control, data and extension
// frames (10..4056 bytes), any addresses, legacy/HT/VHT rates, and optional TX report token.
static size_t injectionFrame(uint8_t buffer[4096], const uint8_t *frame, size_t length,
                              unsigned channel, unsigned width, unsigned rate, uint8_t token) {
  if (!frame || length < 10 || length > 4056 || !validInjectionRate(channel, width, rate) ||
      (token && (token & 3))) return 0;
  memmove(buffer + 40, frame, length);
  txDescriptor(buffer, length, channel, 18);
  uint32_t w0 = WPA_GET_LE32(buffer) & ~(1u << 31); // Explicit sequence; no QSEL auto-seq.
  if (frame[4] & 1) w0 |= 1u << 24; // TX_DESC_W0_BMC for multicast/broadcast RA.
  WPA_PUT_LE32(buffer, w0);
  unsigned rateId = rate < 4 ? 8u : rate < 12 ? 7u :
    rate < 44 ? (band24(channel) ? (width == 40 ? 1u : 3u) : 5u) : 10u;
  WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(0x1fu << 16)) | (rateId << 16));
  WPA_PUT_LE32(buffer + 16, rate); // Explicit rate; fallback remains disabled via DISDATAFB.
  unsigned bw = rate < 12 ? 0 : rate < 44 ? (width >= 40 ? 1u : 0u) :
    (width == 80 ? 2u : width == 40 ? 1u : 0u);
  WPA_PUT_LE32(buffer + 20, bw << 5);
  WPA_PUT_LE32(buffer + 32, 0);
  WPA_PUT_LE32(buffer + 36, length >= 24 ? ((uint32_t)(WPA_GET_LE16(buffer + 62) >> 4) << 12) : 0);
  if (token) {
    if (!requestTxReport(buffer, length + 40, token)) return 0;
  } else {
    txChecksum(buffer);
  }
  return length + 40;
}

static size_t managementFrame(uint8_t buffer[512], const struct Beacon *ap,
                               const uint8_t own[6], uint8_t subtype) {
  memset(buffer, 0, 512);
  uint8_t *frame = buffer + 40;
  frame[0] = subtype;
  memcpy(frame + 4, ap->bssid, 6);
  memcpy(frame + 10, own, 6);
  memcpy(frame + 16, ap->bssid, 6);
  size_t length;
  if (subtype == 0xb0) { // Open System authentication precedes WPA2 key negotiation.
    WPA_PUT_LE16(frame + 26, 1);
    length = 30;
  } else if (subtype == 0xc0) { // Disconnect only this station from its selected AP.
    WPA_PUT_LE16(frame + 24, 3);
    length = 26;
  } else if (subtype == 0 && supportedTarget(ap) && ap->ssidLength <= 32) {
    WPA_PUT_LE16(frame + 24, ap->capability & 0x431);
    WPA_PUT_LE16(frame + 26, 10); // Listen interval in beacon periods; no power save.
    frame[28] = 0; frame[29] = ap->ssidLength;
    memcpy(frame + 30, ap->ssid, ap->ssidLength);
    length = 30 + ap->ssidLength;
    unsigned first = ap->rateCount > 8 ? 8 : ap->rateCount;
    frame[length++] = 1; frame[length++] = first;
    memcpy(frame + length, ap->rates, first); length += first;
    if (ap->rateCount > first) {
      frame[length++] = 50; frame[length++] = ap->rateCount - first;
      memcpy(frame + length, ap->rates + first, ap->rateCount - first);
      length += ap->rateCount - first;
    }
    if (!ap->open && !secCfg.openMode && !ap->wep && !secCfg.wepMode) {
      if (secCfg.wpa1Mode) {
        int pw = 0, gr = 0;
        uint8_t wpaIe[64];
        size_t wpaIeLen = tkipSelectWpa1(ap, &pw, &gr) ? buildAssocWpa1Ie(pw, gr, wpaIe) : 0;
        if (!wpaIeLen || length + wpaIeLen > 460) return 0;
        memcpy(frame + length, wpaIe, wpaIeLen);
        length += wpaIeLen;
      } else {
        uint8_t rsn[64], rsnxe[8];
        size_t rsnxeLen = 0;
        size_t rsnLen = buildTargetRsnIe(ap, rsn, rsnxe, &rsnxeLen);
        if (!rsnLen || length + rsnLen + rsnxeLen > 460) return 0;
        memcpy(frame + length, rsn, rsnLen); length += rsnLen;
        if (rsnxeLen) { memcpy(frame + length, rsnxe, rsnxeLen); length += rsnxeLen; }
        int targetAkm = ap->selectedKeyMgmt;
        if (!targetAkm) (void)selectTargetSecurity(ap, &targetAkm, NULL, NULL);
        if (ap->hasMdie && ftAkmSupported(targetAkm)) {
          size_t mdLen = ftAppendMdie(frame + length, 460 - length, ap->mdid, ap->ftCapab);
          if (!mdLen) return 0;
          length += mdLen;
        }
        if (targetAkm == WPA_KEY_MGMT_OWE) {
          size_t oweLen = oweAppendAssocReqIe(frame + length, 460 - length);
          if (!oweLen) return 0;
          length += oweLen;
        }
      }
    }
    if (qosTest) {
      if (!ap->hasWmm) return 0;
      uint8_t wmmInfo[] = {221,7,0,0x50,0xf2,2,0,1, psDefragCfg.uapsd ? 0x0f : 0x00};
      memcpy(frame + length, wmmInfo, sizeof(wmmInfo)); length += sizeof(wmmInfo);
    }
    if (htTest) {
      if (!htTarget(ap, htSgiTest)) return 0;
      // SMPS disabled; 16us MPDU spacing, 64 KB receive A-MPDU. Lower the last two bits
      // of 0x1f if rx_ba_missing shows the 16 KB receive FIFO overflowing.
      // Short GI receive at each negotiated width and 1SS RX STBC, as rtw88 advertises.
      uint8_t ht[28] = {45,26,0x2c,0x01,0x1f,255};
      ht[15] = 72; ht[17] = 1; // Highest RX rate; TX MCS set defined, equal to RX.
      if (ap->ht40) {
        ht[2] |= 0x42; ht[15] = 150;
        if (band24(ap->channel) && (ap->htCapabilities & 0x1000)) ht[3] |= 0x10; // DSSSCCK40.
      }
      if (phyTuneCfg.obssIntolerant && band24(ap->channel)) ht[3] |= 0x40; // 40 MHz Intolerant.
      memcpy(frame + length, ht, sizeof(ht)); length += sizeof(ht);
      if (ap->vht) { // 3895-byte MPDU, 64 KB A-MPDU, 1SS RX STBC, one stream MCS0..9 (390 Mbit/s long GI).
        uint8_t vht[14] = {191,12,0,0x01,0x80,1,0xfe,0xff,0x86,1,0xfe,0xff,0x86,1};
        if (ap->vht80) vht[2] = 0x20; // Short GI receive at 80 MHz.
        memcpy(frame + length, vht, sizeof(vht)); length += sizeof(vht);
        if (!ap->vht80) { // VHT capabilities imply 80 MHz: ask for 40 with Operating Mode Notification.
          static const uint8_t mode[] = {127,8,0,0,0,0,0,0,0,0x40,199,1,1};
          memcpy(frame + length, mode, sizeof(mode)); length += sizeof(mode);
        }
      }
    }
  } else return 0;
  // 8821A 40-byte descriptor; MGMT -> EXTRA -> endpoint 09 with four OUT pipes.
  txDescriptor(buffer, length, ap->channel, 18);
  return 40 + length;
}

// Raw MPDU without FCS. 0=unrelated, 1=open auth, 2=association, 3=reassociation, -1=invalid.
// The caller must require authenticated state before accepting association,
// validate the returned RSN with wpa_validate_wpa_ie, then perform M1-M4.
static int apManagementRequest(const struct Beacon *ap, const uint8_t *frame,
                                size_t size, struct ieee802_11_elems *elems) {
  memset(elems, 0, sizeof(*elems));
  if (size < 24 || (frame[0] != 0xb0 && frame[0] != 0 && frame[0] != 0x20) ||
      memcmp(frame + 4, ap->bssid, 6) || memcmp(frame + 16, ap->bssid, 6)) return 0;
  if ((frame[1] & 0xc7) || (frame[22] & 15) || (frame[10] & 1) ||
      !memcmp(frame + 10, "\0\0\0\0\0\0", 6) || !memcmp(frame + 10, ap->bssid, 6)) return -1;
  if (frame[0] == 0xb0) {
    if (size >= 30 && WPA_GET_LE16(frame + 24) == 3) {
      uint16_t seq = WPA_GET_LE16(frame + 26);
      return (seq == 1 || seq == 2) ? 4 : -1; // WPA3-SAE Commit/Confirm
    }
    return size >= 30 && !WPA_GET_LE16(frame + 24) &&
      WPA_GET_LE16(frame + 26) == 1 && !WPA_GET_LE16(frame + 28) &&
      ieee802_11_parse_elems(frame + 30, size - 30, elems, 0) != ParseFailed ? 1 : -1;
  }
  bool reassoc = frame[0] == 0x20;
  size_t ieOffset = reassoc ? 34 : 28; // ReassocReq includes 6-byte Current AP Address.
  if (size < ieOffset || (WPA_GET_LE16(frame + 24) & 3) != 1 ||
      ieee802_11_parse_elems(frame + ieOffset, size - ieOffset, elems, 0) == ParseFailed ||
      !elems->ssid || elems->ssid_len != ap->ssidLength ||
      memcmp(elems->ssid, ap->ssid, ap->ssidLength) || !elems->supp_rates ||
      !elems->supp_rates_len || elems->supp_rates_len > 8 ||
      elems->ext_supp_rates_len > 32 || (!ap->open && !elems->rsn_ie)) return -1;
  for (unsigned i = 0; i < ap->rateCount; i++) {
    if (i && !(ap->rates[i] & 0x80)) continue;
    bool found = false;
    for (unsigned j = 0; j < elems->supp_rates_len; j++)
      if ((elems->supp_rates[j] & 127) == (ap->rates[i] & 127)) found = true;
    for (unsigned j = 0; j < elems->ext_supp_rates_len; j++)
      if ((elems->ext_supp_rates[j] & 127) == (ap->rates[i] & 127)) found = true;
    if (!found) return -1;
  }
  return reassoc ? 3 : 2;
}

static size_t apManagementReply(uint8_t buffer[512], const struct Beacon *ap,
                                const uint8_t peer[6], bool association,
                                uint16_t status, uint16_t aid) {
  if (!ap || (!ap->open && (!ap->privacy || !ap->rsnLength)) ||
      (peer[0] & 1) || !memcmp(peer, "\0\0\0\0\0\0", 6) ||
      !memcmp(peer, ap->bssid, 6) || (association && !status && (!aid || aid > 2007))) return 0;
  memset(buffer, 0, 512);
  uint8_t *frame = buffer + 40;
  frame[0] = association ? 0x10 : 0xb0;
  memcpy(frame + 4, peer, 6);
  memcpy(frame + 10, ap->bssid, 6); memcpy(frame + 16, ap->bssid, 6);
  WPA_PUT_LE16(frame + 24, association ? (ap->open ? 0x01 : 0x11) : 0);
  WPA_PUT_LE16(frame + 26, association ? status : 2);
  WPA_PUT_LE16(frame + 28, association ? (status ? 0 : aid | 0xc000) : status);
  size_t length = 30;
  if (association) {
    unsigned first = ap->rateCount > 8 ? 8 : ap->rateCount;
    frame[length++] = 1; frame[length++] = first;
    memcpy(frame + length, ap->rates, first); length += first;
    if (ap->rateCount > first) {
      frame[length++] = 50; frame[length++] = ap->rateCount - first;
      memcpy(frame + length, ap->rates + first, ap->rateCount - first);
      length += ap->rateCount - first;
    }
    // Include the AP RSN IE in a successful Association Response (802.11 9.3.3.6), as
    // hostapd does: iOS/macOS check the negotiated RSN capabilities and PMF cipher here.
    if (!status && !ap->open && ap->rsnLength && length + ap->rsnLength <= 512 - 40) {
      memcpy(frame + length, ap->rsn, ap->rsnLength);
      length += ap->rsnLength;
    }
    if (!status) length = apAppendHtWmmIes(frame, length, 512 - 40, ap);
  }
  txDescriptor(buffer, length, ap->channel, 18);
  return length + 40;
}

// The client's fastest OFDM rate, which rtw88 also starts from. ponytail: no rate memory;
// the radio steps down within each frame's retries. Use RA_INFO if weak clients are slow.
static uint8_t apDataRate(const struct ieee802_11_elems *elems) {
  static const uint8_t ofdm[] = {12,18,24,36,48,72,96,108}; // Descriptor rates 4..11.
  uint8_t best = 0;
  for (unsigned i = 0; i < (unsigned)elems->supp_rates_len + elems->ext_supp_rates_len; i++) {
    uint8_t rate = 127 & (i < elems->supp_rates_len ? elems->supp_rates[i] :
                          elems->ext_supp_rates[i - elems->supp_rates_len]);
    for (unsigned j = 0; j < COUNT(ofdm); j++) if (rate == ofdm[j] && best < j + 4) best = j + 4;
  }
  return best;
}

// 0=unrelated, 1=successful matching response, -1=rejected or malformed response.
static int managementResponse(const uint8_t *frame, size_t size, const uint8_t own[6],
                               const uint8_t peer[6], bool association, uint16_t *value) {
  if (size < 28 || memcmp(frame + 4, own, 6) || memcmp(frame + 10, peer, 6) ||
      memcmp(frame + 16, peer, 6)) return 0;
  if (frame[0] != (association ? 0x10 : 0xb0)) return 0;
  if (size < 34 || (frame[1] & 0x47) || (frame[22] & 15)) return -1;
  if (!association && (WPA_GET_LE16(frame + 24) != 0 || WPA_GET_LE16(frame + 26) != 2))
    return -1;
  uint16_t status = WPA_GET_LE16(frame + (association ? 26 : 28));
  *value = status;
  if (status) return -1;
  if (association) {
    *value = WPA_GET_LE16(frame + 28) & 0x3fff;
    if (*value < 1 || *value > 2007) return -1;
  }
  return 1;
}

static size_t dataHeaderLength(const uint8_t *frame, size_t length) {
  if (length < 24 || (frame[0] != 8 && frame[0] != 0x88) ||
      (frame[1] & 4) || (frame[1] & 3) == 3 || (frame[22] & 15)) return 0;
  if (frame[0] == 8) return (frame[1] & 0x80) ? 0 : 24;
  size_t header = (frame[1] & 0x80) ? 30 : 26;
  if (length < header) return 0;
  return header;
}

static size_t directionalEapol(const uint8_t *frame, size_t length, const uint8_t own[6],
                                const uint8_t peer[6], bool toAp, const uint8_t **payload) {
  if (length < 36 || (frame[0] != 0x08 && frame[0] != 0x88) ||
      (frame[1] & 0x47) != (toAp ? 1 : 2) || (frame[22] & 15) ||
      memcmp(frame + 4, own, 6) || memcmp(frame + 10, peer, 6) ||
      memcmp(frame + 16, toAp ? own : peer, 6)) return 0;
  size_t header = dataHeaderLength(frame, length);
  if (!header || length < header + 8 + 4) return 0;
  if (frame[0] == 0x88 && (frame[24] & 0x80)) return 0; // No plaintext aggregates.
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  if (memcmp(frame + header, snap, sizeof(snap))) return 0;
  *payload = frame + header + 8;
  return length - header - 8 - 4; // RCR still appends FCS.
}

static size_t eapolPayload(const uint8_t *frame, size_t length, const uint8_t own[6],
                           const uint8_t peer[6], const uint8_t **payload) {
  return directionalEapol(frame, length, own, peer, false, payload);
}

// Receive BlockAck. The radio itself acknowledges A-MPDUs; software only answers the
// ADDBA exchange and restores sequence order before CCMP, whose packet-number check
// otherwise discards every MPDU retransmitted after a later one.
enum { BA_SLOTS = 64, BA_HOLD_MS = 50, BA_FRAME = 73, BA_ASK_MS = 1000 };
struct RxHeld { struct RxRecord rx; uint64_t at; uint8_t data[]; };
struct RxBa {
  bool active, started;
  uint8_t size, held;
  uint16_t head, floor; // Next sequence to deliver; everything before floor is given up.
  struct RxHeld *slot[BA_SLOTS]; // Encrypted MPDUs with head < sequence < head + size.
};

// Volatile keys and per-key replay state; never logged or saved.
struct eapol_sm;
struct WpaSession {
  struct wpa_sm *sm;
  struct eapol_sm *eapol;
  struct eap_peer_config eapPeerCfg;
  struct eap_method_type eapMethods[4];
  enum wpa_states state;
  const struct Beacon *ap;
  bool open, wpa1, wep, pmfActive, igtkSet[2], hwCryptoActive, rxHwDecrypted;
  bool hwCryptoRetired, hwRxOffPending; // Rekey happened: software CCMP until the session ends.
  bool tkipMicFailValid, tkipCountermeasuresActive;
  uint8_t tkipMicFailQueuedMask; // bit 0: group report, bit 1: pairwise report
  int pairwiseCipher, groupCipher, keyCipher[5];
  uint8_t camDirtyMask, wepKey[13], wepKeyIndex;
  size_t wepKeyLen;
  uint32_t wepIv;
  uint64_t tkipMicFailMs, tkipCountermeasuresUntilMs;
  uint8_t own[6], pending[4096], keys[5][16], tkipTxMic[5][8], tkipRxMic[5][8], igtk[2][16];
  size_t pendingLength;
  bool keySet[5];
  int failure; // Preserve a retryable cause without reclassifying generic access failures.
  uint64_t txPn, rxPn[5][17], igtkIpn[2], mgmtTxPn, mgmtRxPn; // QoS TIDs 0..15, non-QoS slot 16.
  uint8_t saQueryReply[128];
  size_t saQueryReplyLen;
  uint8_t tpcReply[64];
  size_t tpcReplyLen;
  int8_t tpcTxPowerDbm;
  struct PhyFrameStats phyStats;
  struct {
    uint8_t key[16], tkipRxMic[8];
    int cipher;
    uint64_t rxPn[17], installedAt;
    bool valid;
  } previousPairwise;
  uint16_t txSeq[8]; // EDCA priorities; software sequence numbers wrap at 4096.
  uint64_t lastLinkMs;
  unsigned linkBeacons;
  unsigned sends, received, keyInstalls, pairwiseInstalls, qosSends;
  uint64_t txReportPending;
  unsigned txReportCount, txAcked, txNoAck, txReportMalformed, txReportSeq[64];
  unsigned rateMcs, rateFallback, rateAcks, rateWatermark;
  unsigned firmwareRateReports;
  uint8_t firmwareRate, firmwareSgi;
  int firmwareBandwidth; // -1 when the last report omitted bandwidth.
  unsigned *firmwareBox;
  unsigned rssiAverage, rssiReports;
  uint64_t rssiSampledAt, rssiReportedAt;
  bool rssiValid, hasLastSignal;
  int8_t lastSignalDbm;
  struct RoamCandidate roamCands[16];
  unsigned roamCandCount;
  uint8_t roamDialogToken, roamTargetBssid[6], btmRespRaw[40];
  unsigned roamTargetChannel;
  uint64_t roamLastReqMs;
  size_t btmRespRawLen;
  bool roamRequested;
  uint8_t ftPendingIes[FT_MAX_IES_LEN], ftPendingMd[MOBILITY_DOMAIN_ID_LEN];
  size_t ftPendingIesLen;
  uint16_t activeCapability;
  uint8_t activeWmmAc[4][4];
  uint8_t activeProtection; // HT protection mode from the latest beacon.
  bool edcaDirty;
  uint64_t rxDataRates[128], rxDataWidths[4];
  struct StaCsa csa; // Pending Channel Switch Announcement from AP beacons or CSA Action frames.
  bool csaPaused; // True while HW TX queues (0x522=0xff) are held paused for mode=1 quiet, DFS beacon wait, or failed retune.
  bool dfsBeaconWait, dfsBeaconReady; // Listen-before-talk gate after CSA to a DFS channel.
  uint32_t csaOldPaused;
  struct StaPsState ps;
  struct BgScanState bgScan;
  struct RxFragCache rxFrag;
  struct RxBa rxBa[8]; // One per EDCA TID.
  struct RxHeld *rxLoan; // Backs the last record from nextRx until the next call.
  uint8_t baReply[BA_FRAME];
  bool baReplyPending;
  struct { // Transmit agreement for TID 0, the only TID that carries data here.
    uint64_t at; // Earliest next request; 0 until a data frame needs one.
    uint8_t token, tries, pairs; // pairs: descriptor aggregate limit in units of two MPDUs, 0 = off.
    bool asked;
  } txBa;
  struct {
    unsigned requests, accepted, ended, bars; // ADDBA requests, DELBA and BlockAckReq from the AP.
    unsigned mpdus, held, timeouts, missing, late, discarded;
    unsigned txRequests, txAccepted, txEnded, txMpdus;
  } baStats;
  struct TdlsPeer tdls;
};
static void observePeerSignal(struct WpaSession *w, const struct RxRecord *rx,
                              bool accepted, uint64_t now) {
  if (!accepted || rx->bad || rx->c2h || !rx->hasSignal ||
      rx->signalDbm < -110 || rx->signalDbm >= 20 || now == UINT64_MAX) return;
  w->lastSignalDbm = rx->signalDbm;
  w->hasLastSignal = true;
  if (!w->ap->htFirmware || (w->rssiValid && now < w->rssiSampledAt)) return;
  // Single-path normalized estimate, not calibrated dBm or a multi-path power sum.
  int value = 100 + rx->signalDbm;
  unsigned sample = (unsigned)(value < 1 ? 1 : value > 96 ? 96 : value) << 10;
  w->rssiAverage = !w->rssiValid || now - w->rssiSampledAt > 2000 ? sample :
    (w->rssiAverage * 15 + sample) / 16;
  w->rssiValid = true;
  w->rssiSampledAt = now;
}
static bool firmwareRssiCommand(const struct WpaSession *w, uint64_t now, uint8_t command[8]) {
  if (!w->ap->htFirmware || w->state != WPA_COMPLETED || !w->rssiValid ||
      now == UINT64_MAX || now < w->rssiSampledAt || now - w->rssiSampledAt > 2000 ||
      ((w->rssiReports || w->rssiReportedAt) && (now < w->rssiReportedAt || now - w->rssiReportedAt < 2000)))
    return false;
  memset(command, 0, 8);
  command[0] = 0x42; // RSSI_MONITOR, MACID0; no STBC in our negotiated profile.
  command[3] = w->rssiAverage >> 10;
  return true;
}
static void observeFirmwareRate(struct WpaSession *w, const struct RxRecord *rx) {
  // Pinned rtw8821a: C2H header2 + minimum RA payload4; bandwidth is optional.
  if (!w->ap->htFirmware || rx->bad || !rx->c2h || rx->length < 6 ||
      rx->frame[0] != 0x0c || rx->frame[3] != 0) return; // RA uses MACID0.
  w->firmwareRateReports++;
  w->firmwareRate = rx->frame[2] & 127;
  w->firmwareSgi = rx->frame[2] >> 7;
  w->firmwareBandwidth = rx->length >= 9 ? rx->frame[8] : -1;
}
static bool previousPairwiseAlive(struct WpaSession *w, uint64_t now) {
  if (!w->previousPairwise.valid) return false;
  // ponytail: one prior RX key for at most 10s; no multi-generation overlap.
  if (now != UINT64_MAX && now >= w->previousPairwise.installedAt &&
      now - w->previousPairwise.installedAt < 10000) return true;
  forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
  return false;
}
#include "t2u_tkip.h"
static void observeTxReport(struct WpaSession *w, const struct RxRecord *rx) {
  if (!w->ap->txReports || !rx->c2h || !rx->length || rx->frame[0] != 3) return;
  if (rx->length < 9) { w->txReportMalformed++; return; }
  uint8_t token = rx->frame[8] & 0xfc;
  if (!token) return;
  uint64_t bit = UINT64_C(1) << (token >> 2);
  if (!(w->txReportPending & bit)) return; // Ignore unknown and duplicate reports.
  int status = decodeTxReport(rx, token);
  if (status != 1 && status != -1) return;
  w->txReportPending &= ~bit;
  if (status == 1) w->txAcked++;
  else w->txNoAck++;
  phyStatsObserveTxReport(&w->phyStats, status == 1, rx->frame[4] & 0x3fu);
  unsigned slot = token >> 2;
  unsigned serial = w->txReportSeq[slot] ? w->txReportSeq[slot] : slot;
  if (!w->ap->htAdaptive || !w->ap->htEnabled || w->state != WPA_COMPLETED ||
      serial <= w->rateWatermark) return;
  unsigned prior = w->rateMcs;
  // ponytail: four-ACK probing, not an airtime optimizer; upgrade after sustained-rate qualification.
  if (status < 0) {
    w->rateMcs = w->rateFallback;
    w->rateFallback = 0; // Repeated loss at the fallback must still reach the baseline.
    w->rateAcks = 0;
    w->rateWatermark = w->txReportCount;
  } else if (++w->rateAcks >= 4) {
    w->rateAcks = 0;
    if (w->rateMcs < (w->ap->vht && !band24(w->ap->channel) && vhtRates(w->ap) ?
                      vhtRates(w->ap) - 1u : 7u)) {
      w->rateFallback = w->rateMcs++;
      w->rateWatermark = w->txReportCount;
    }
  }
  if (prior != w->rateMcs)
    printf("HT rate decision: MCS%u -> MCS%u (%s)\n", prior, w->rateMcs,
           status < 0 ? "no ACK; fall back" : "four ACKs; probe higher");
}
static void wpaHandshakeTimeout(void *ctx, void *unused);
static void wpaState(void *ctx, enum wpa_states state) {
  struct WpaSession *w = ctx;
  if (w->state == WPA_DISCONNECTED && state != WPA_DISCONNECTED) return;
  if (w->sm && (state == WPA_COMPLETED || state == WPA_DISCONNECTED))
    eloop_cancel_timeout(wpaHandshakeTimeout, w, NULL);
  else if (w->sm && (state == WPA_4WAY_HANDSHAKE || state == WPA_GROUP_HANDSHAKE) &&
           !eloop_is_timeout_registered(wpaHandshakeTimeout, w, NULL) &&
           eloop_register_timeout(w->eapol ? 30 : 10, 0, wpaHandshakeTimeout, w, NULL))
    state = WPA_DISCONNECTED;
  w->state = state;
  if (state == WPA_DISCONNECTED) {
    forced_memzero(w->pending, sizeof(w->pending)); w->pendingLength = 0;
    forced_memzero(w->keys, sizeof(w->keys));
    memset(w->keySet, 0, sizeof(w->keySet));
    forced_memzero(w->tkipTxMic, sizeof(w->tkipTxMic));
    forced_memzero(w->tkipRxMic, sizeof(w->tkipRxMic));
    forced_memzero(w->wepKey, sizeof(w->wepKey));
    w->wepKeyLen = 0; w->wepKeyIndex = 0; w->wepIv = 0;
    w->tkipMicFailValid = false; w->tkipMicFailMs = 0;
    w->tkipCountermeasuresActive = false;
    w->tkipMicFailQueuedMask = 0;
    memset(w->keyCipher, 0, sizeof(w->keyCipher));
    forced_memzero(w->igtk, sizeof(w->igtk));
    memset(w->igtkSet, 0, sizeof(w->igtkSet));
    forced_memzero(w->igtkIpn, sizeof(w->igtkIpn));
    w->mgmtTxPn = 0; w->mgmtRxPn = 0;
    forced_memzero(w->saQueryReply, sizeof(w->saQueryReply)); w->saQueryReplyLen = 0;
    forced_memzero(w->rxPn, sizeof(w->rxPn)); w->txPn = 0;
    forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
    tdlsClearPeer(&w->tdls);
    forced_memzero(w->ftPendingIes, sizeof(w->ftPendingIes)); w->ftPendingIesLen = 0;
    forced_memzero(w->tpcReply, sizeof(w->tpcReply)); w->tpcReplyLen = 0;
    forced_memzero(w->btmRespRaw, sizeof(w->btmRespRaw)); w->btmRespRawLen = 0;
    rxFragFlush(&w->rxFrag);
  }
}
static void wpaHandshakeTimeout(void *ctx, void *unused) {
  (void)unused;
  ((struct WpaSession *)ctx)->failure = LIBUSB_ERROR_TIMEOUT;
  wpaState(ctx, WPA_DISCONNECTED);
}
static bool wpaLinkAlive(struct WpaSession *w, uint64_t now) {
  if (w->state == WPA_DISCONNECTED) return false;
  bool clockValid = now != UINT64_MAX && w->lastLinkMs != UINT64_MAX && now >= w->lastLinkMs;
  // ponytail: fixed RX-only deadline; TX-ACK/association-retention checks remain separate work.
  if (clockValid && now - w->lastLinkMs < 15000) return true;
  w->failure = clockValid ? SESSION_LINK_LOST : LIBUSB_ERROR_IO;
  if (w->sm) wpa_sm_notify_disassoc(w->sm);
  wpaState(w, WPA_DISCONNECTED);
  fputs(clockValid ? "AP receive liveness expired; stopping this station\n" :
                    "monotonic clock invalid; stopping this station\n", stderr);
  return false;
}
static enum wpa_states wpaGetState(void *ctx) { return ((struct WpaSession *)ctx)->state; }
static void wpaAbort(void *ctx, uint16_t reason) {
  (void)reason;
  wpaState(ctx, WPA_DISCONNECTED);
}
static void wpaReconnect(void *ctx) {
  struct WpaSession *w = ctx;
  // Pinned upstream calls this for PTK0 rekey, not authentication failure.
  if (w->state == WPA_COMPLETED && w->keySet[4] && !w->failure)
    w->failure = SESSION_LINK_LOST;
  wpaAbort(ctx, 0);
}
static void *wpaNetwork(void *ctx) { return ctx; }
static int wpaBssid(void *ctx, uint8_t *bssid) {
  memcpy(bssid, ((struct WpaSession *)ctx)->ap->bssid, 6);
  return 0;
}
static int wpaQueue(void *ctx, const uint8_t *dest, uint16_t proto,
                    const uint8_t *data, size_t length);
static int wpaKey(void *ctx, int link, enum wpa_alg alg, const uint8_t *address,
                   int index, int tx, const uint8_t *seq, size_t seqLength,
                   const uint8_t *key, size_t keyLength, enum key_flag flags) {
  (void)tx;
  struct WpaSession *w = ctx;
  if (w->state == WPA_DISCONNECTED) return -1;
  if (flags & KEY_FLAG_NEXT) return -1; // Optional pre-install, not an active key.
  if (alg == WPA_ALG_BIP_CMAC_128) {
    static const uint8_t broadcast[6] = {255,255,255,255,255,255};
    if (link != -1 || !key || keyLength != 16 || (index != 4 && index != 5) ||
        seqLength > 6 || (seqLength && !seq) ||
        flags != KEY_FLAG_GROUP_RX || !address || memcmp(address, broadcast, 6))
      return -1;
    unsigned igtkSlot = (unsigned)(index - 4);
    if (w->igtkSet[igtkSlot] && !memcmp(w->igtk[igtkSlot], key, 16)) return 0;
    memcpy(w->igtk[igtkSlot], key, 16);
    uint64_t ipn = 0;
    for (unsigned i = 0; i < seqLength; i++) ipn |= (uint64_t)seq[i] << (8 * i);
    w->igtkIpn[igtkSlot] = ipn;
    w->igtkSet[igtkSlot] = true;
    rxFragFlush(&w->rxFrag);
    w->keyInstalls++;
    return 0;
  }
  if (alg == WPA_ALG_TKIP)
    return tkipSetKey(w, alg, address, index, seq, seqLength, key, keyLength, flags);
  bool pairwise = (flags & KEY_FLAG_PAIRWISE) != 0;
  static const uint8_t broadcast[6] = {255,255,255,255,255,255};
  if ((pairwise && flags != KEY_FLAG_PAIRWISE_RX_TX) ||
      (!pairwise && (flags != KEY_FLAG_GROUP_RX || !address || memcmp(address, broadcast, 6))))
    return -1;
  if (link != -1 || alg != WPA_ALG_CCMP || keyLength != 16 || !key ||
      index < 0 || index > 3 || seqLength > 6 || (seqLength && !seq) ||
      (pairwise && (index != 0 || !address || memcmp(address, w->ap->bssid, 6)))) return -1;
  if (w->wpa1 && (pairwise ? w->pairwiseCipher : w->groupCipher) != WPA_CIPHER_CCMP) return -1;
  unsigned slot = pairwise ? 4 : (unsigned)index;
  uint64_t now = 0;
  if (pairwise && w->keySet[slot]) {
    now = monotonicMs();
    bool invalidClock = now == UINT64_MAX || (w->previousPairwise.valid &&
                        now < w->previousPairwise.installedAt);
    // Remember a known rollback before expiry erases the evidence: accepting
    // it with a reset TX PN would reuse nonces even if its RX window expired.
    bool rollback = w->previousPairwise.valid && !memcmp(w->previousPairwise.key, key, 16);
    (void)previousPairwiseAlive(w, now);
    if (invalidClock || rollback) return -1;
  }
  if (w->keySet[slot] && !memcmp(w->keys[slot], key, 16)) return 0;
  if (pairwise && w->keySet[slot]) {
    forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
    memcpy(w->previousPairwise.key, w->keys[slot], 16);
    memcpy(w->previousPairwise.tkipRxMic, w->tkipRxMic[slot], 8);
    memcpy(w->previousPairwise.rxPn, w->rxPn[slot], sizeof(w->rxPn[slot]));
    w->previousPairwise.cipher = w->keyCipher[slot];
    w->previousPairwise.installedAt = now;
    w->previousPairwise.valid = true;
  }
  memcpy(w->keys[slot], key, 16);
  w->keyCipher[slot] = WPA_CIPHER_CCMP;
  uint64_t pn = 0;
  for (unsigned i = 0; i < seqLength; i++) pn |= (uint64_t)seq[i] << (8 * i);
  for (unsigned i = 0; i < 17; i++) w->rxPn[slot][i] = pn;
  if (pairwise) w->txPn = 0;
  w->keySet[slot] = true;
  rxFragFlush(&w->rxFrag);
  if (w->hwCryptoActive) {
    // Queued TX and RX still belong to the old CAM key, so PNs could repeat or poison the replay window.
    // ponytail: software CCMP after the first rekey; drain both FIFOs before reloading CAM if speed matters.
    w->hwCryptoActive = false;
    w->hwCryptoRetired = w->hwRxOffPending = true;
  }
  if (!w->wpa1 && !w->hwCryptoRetired) w->camDirtyMask |= (uint8_t)(1u << slot);
  w->keyInstalls++;
  if (pairwise) w->pairwiseInstalls++;
  return 0;
}
enum { PAIRWISE_REQUEST_TOKEN = 252 }; // This bounded mode issues no management/data reports.
static int requestPairwiseRekey(struct WpaSession *w) {
  if (w->state != WPA_COMPLETED || !w->keySet[4] || w->pendingLength)
    return LIBUSB_ERROR_ACCESS;
  wpa_sm_key_request(w->sm, 0, 1); // No error report and no group-key request.
  if (w->state != WPA_COMPLETED || !w->pendingLength) return LIBUSB_ERROR_OTHER;
  return requestTxReport(w->pending, w->pendingLength, PAIRWISE_REQUEST_TOKEN) ?
         0 : LIBUSB_ERROR_INVALID_PARAM;
}
static int wpaBeaconIe(void *ctx) {
  struct WpaSession *w = ctx;
  if (w->wpa1) return wpa_sm_set_ap_wpa_ie(w->sm, w->ap->wpaIe, w->ap->wpaIeLen);
  return wpa_sm_set_ap_rsn_ie(w->sm, w->ap->rsn, w->ap->rsnLength);
}
static void wpaCancelTimeout(void *ctx) {
  eloop_cancel_timeout(wpaHandshakeTimeout, ctx, NULL);
}
static uint8_t *wpaAllocEapol(void *ctx, uint8_t type, const void *data, uint16_t length,
                              size_t *total, void **payload) {
  (void)ctx;
  uint8_t *buffer = calloc(1, length + 4u);
  if (!buffer) return NULL;
  buffer[0] = 2; buffer[1] = type;
  WPA_PUT_BE16(buffer + 2, length);
  if (data) memcpy(buffer + 4, data, length);
  *total = length + 4u;
  *payload = buffer + 4;
  return buffer;
}
static int wpaProtect(void *ctx, const uint8_t *addr, int protection, int keyType) {
  (void)ctx; (void)addr; (void)protection; (void)keyType;
  return 0; // Application data requires COMPLETED; EAPOL alone may run during key negotiation.
}
static int pmksaCacheStoreCb(struct WpaSession *w, const uint8_t *bssid,
                             const uint8_t *id, const uint8_t *pmk,
                             size_t length, uint32_t lifetime, int akmp);
static void pmksaCacheRemoveCb(struct WpaSession *w, const uint8_t *bssid,
                               const uint8_t *id);
static bool pmksaCacheLookup(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                             int akm, uint8_t outPmk[32], uint8_t outPmkid[16], uint64_t nowMs);
static void pmksaCacheRemove(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssidLen,
                             int akm, const uint8_t *pmkid);
static void pmksaCacheClear(void);
static void tdClear(void);
static void wpaTransitionDisable(void *ctx, uint8_t bitmap);
static int owePrepareAssocReq(void);
static int oweProcessAssocResp(const struct Beacon *ap, const uint8_t *frame, size_t length);
static bool oweConsumePending(uint8_t outPmk[32], uint8_t outPmkid[16], bool *outReusedCache);
static void oweClearPending(void);
static int wpaAddPmkid(void *ctx, void *network, const uint8_t *bssid, const uint8_t *id,
                       const uint8_t *cache, const uint8_t *pmk, size_t length,
                       uint32_t lifetime, uint8_t threshold, int akmp) {
  (void)network; (void)cache; (void)threshold;
  return pmksaCacheStoreCb(ctx, bssid, id, pmk, length, lifetime, akmp);
}
static int wpaRemovePmkid(void *ctx, void *network, const uint8_t *bssid,
                          const uint8_t *id, const uint8_t *cache) {
  (void)network; (void)cache;
  pmksaCacheRemoveCb(ctx, bssid, id);
  return 0;
}
static int startEapolSupplicant(struct WpaSession *w);
static void stopEapolSupplicant(struct WpaSession *w);

static int wpaUpdateFtIes(void *ctx, const uint8_t *md, const uint8_t *ies, size_t len) {
  struct WpaSession *w = ctx;
  if (!w || !md || (!ies && len) || len > sizeof(w->ftPendingIes)) return -1;
  memcpy(w->ftPendingMd, md, MOBILITY_DOMAIN_ID_LEN);
  if (len) memcpy(w->ftPendingIes, ies, len);
  w->ftPendingIesLen = len;
  return 0;
}

static int wpaMarkAuthenticated(void *ctx, const uint8_t *targetAp) {
  (void)ctx; (void)targetAp;
  return 0;
}

static int startWpaEx(struct WpaSession *w, const struct Beacon *ap, const uint8_t own[6],
                      const uint8_t pmk[32], uint64_t now, bool skipEapol) {
  if (!supportedTarget(ap)) return -1;
  *w = (struct WpaSession){.state=WPA_ASSOCIATED, .ap=ap, .lastLinkMs=now,
                         .rateMcs=ap->htTxMcs, .activeCapability=ap->capability,
                         .activeProtection=ap->htOperation[2] & 3};
  memcpy(w->activeWmmAc, ap->wmmAc, sizeof(w->activeWmmAc));
  if (now == UINT64_MAX) { w->failure = LIBUSB_ERROR_IO; return -1; }
  memcpy(w->own, own, 6);
  if (ap->open || secCfg.openMode) {
    w->open = true;
    w->state = WPA_COMPLETED;
    return 0;
  }
  if (ap->wep || secCfg.wepMode) {
    if (!wepSelectAp(ap) || (secCfg.wepKeyLen != 5u && secCfg.wepKeyLen != 13u)) return -1;
    w->wep = true;
    memcpy(w->wepKey, secCfg.wepKey, secCfg.wepKeyLen);
    w->wepKeyLen = secCfg.wepKeyLen;
    w->wepKeyIndex = secCfg.wepKeyIndex;
    uint8_t ivSeed[3] = {0};
    if (os_get_random(ivSeed, sizeof(ivSeed)) == 0)
      w->wepIv = (uint32_t)ivSeed[0] | ((uint32_t)ivSeed[1] << 8) | ((uint32_t)ivSeed[2] << 16);
    forced_memzero(ivSeed, sizeof(ivSeed));
    w->state = WPA_COMPLETED;
    return 0;
  }
  if (secCfg.wpa1Mode && tkipCountermeasuresBlocked(now)) {
    w->failure = LIBUSB_ERROR_ACCESS;
    return -1;
  }
  int akm = ap->selectedKeyMgmt;
  unsigned mfp = ap->selectedMfp;
  bool h2e = ap->saeH2e;
  if (!akm && !selectTargetSecurity(ap, &akm, &mfp, &h2e)) return -1;
  int proto = WPA_PROTO_RSN, pairwise = WPA_CIPHER_CCMP, group = WPA_CIPHER_CCMP;
  if (secCfg.wpa1Mode) {
    if (!tkipSelectWpa1(ap, &pairwise, &group)) return -1;
    proto = WPA_PROTO_WPA;
    akm = WPA_KEY_MGMT_PSK;
    mfp = 0;
    h2e = false;
    w->wpa1 = true;
  }
  w->pairwiseCipher = pairwise;
  w->groupCipher = group;
  w->pmfActive = mfp > 0;
  struct wpa_sm_ctx *ctx = calloc(1, sizeof(*ctx));
  if (!ctx) return -1;
  *ctx = (struct wpa_sm_ctx){.ctx=w, .set_state=wpaState, .get_state=wpaGetState,
    .deauthenticate=wpaAbort, .reconnect=wpaReconnect, .set_key=wpaKey,
    .get_network_ctx=wpaNetwork, .get_bssid=wpaBssid, .ether_send=wpaQueue,
    .get_beacon_ie=wpaBeaconIe, .cancel_auth_timeout=wpaCancelTimeout,
    .alloc_eapol=wpaAllocEapol, .mlme_setprotection=wpaProtect,
    .add_pmkid=wpaAddPmkid, .remove_pmkid=wpaRemovePmkid,
    .transition_disable=wpaTransitionDisable,
    .update_ft_ies=wpaUpdateFtIes, .mark_authenticated=wpaMarkAuthenticated};
  w->sm = wpa_sm_init(ctx);
  if (!w->sm) { free(ctx); return -1; }
  const struct {enum wpa_sm_conf_params key; unsigned value;} params[] = {
    {WPA_PARAM_PROTO,(unsigned)proto}, {WPA_PARAM_PAIRWISE,(unsigned)pairwise},
    {WPA_PARAM_GROUP,(unsigned)group}, {WPA_PARAM_KEY_MGMT,(unsigned)akm},
    {WPA_PARAM_MGMT_GROUP,mfp ? WPA_CIPHER_AES_128_CMAC : 0u},
    {WPA_PARAM_RSN_ENABLED,w->wpa1 ? 0u : 1u}, {WPA_PARAM_MFP,mfp},
    {WPA_PARAM_SAE_PWE,h2e ? 1u : 0u}, {WPA_PARAM_DENY_PTK0_REKEY,0}
  };
  for (unsigned i = 0; i < COUNT(params); i++)
    if (wpa_sm_set_param(w->sm, params[i].key, params[i].value) < 0) goto fail;
  struct rsn_supp_config config = {.network_ctx=w, .ssid=ap->ssid, .ssid_len=ap->ssidLength,
    .allowed_pairwise_cipher=pairwise};
  wpa_sm_set_config(w->sm, &config);
  wpa_sm_set_own_addr(w->sm, own);
  if (pmk) {
    const uint8_t *pmkid = !w->wpa1 && ap->hasCachedPmkid ? ap->cachedPmkid :
      ((akm == WPA_KEY_MGMT_SAE || akm == WPA_KEY_MGMT_OWE) && hasPendingSaePmkid) ? pendingSaePmkid : NULL;
    const uint8_t *pmksaBssid = (pmkid || akm == WPA_KEY_MGMT_SAE ||
                                 akm == WPA_KEY_MGMT_IEEE8021X ||
                                 akm == WPA_KEY_MGMT_IEEE8021X_SHA256) ? ap->bssid : NULL;
    if (akm != WPA_KEY_MGMT_OWE || pmkid)
      wpa_sm_set_pmk(w->sm, pmk, 32, pmkid, pmksaBssid);
    if (!w->wpa1 && !pmksaBssid && (akm == WPA_KEY_MGMT_PSK || akm == WPA_KEY_MGMT_PSK_SHA256)) {
      uint8_t pskPmkid[PMKID_LEN];
      rsn_pmkid(pmk, 32, ap->bssid, own, pskPmkid, akm);
      (void)pmksaCacheStoreCb(w, ap->bssid, pskPmkid, pmk, 32, 43200, akm);
    }
  }
  uint8_t rsn[64], rsnxe[8]; size_t rsnxeLen = 0;
  size_t rsnLen = w->wpa1 ? buildAssocWpa1Ie(pairwise, group, rsn) :
                  buildTargetRsnIe(ap, rsn, rsnxe, &rsnxeLen);
  if (wpaBeaconIe(w) || !rsnLen || wpa_sm_set_assoc_wpa_ie(w->sm, rsn, rsnLen)) goto fail;
  if (!w->wpa1 && ap->rsnxeLength && wpa_sm_set_ap_rsnxe(w->sm, ap->rsnxe, ap->rsnxeLength)) goto fail;
  if (!w->wpa1 && rsnxeLen && wpa_sm_set_assoc_rsnxe(w->sm, rsnxe, rsnxeLen)) goto fail;
  if (!w->wpa1 && ftAkmSupported(akm) && lastAssocRespIesLen)
    (void)wpa_sm_set_ft_params(w->sm, lastAssocRespIes, lastAssocRespIesLen);
  if (!w->wpa1 && !skipEapol && (akm == WPA_KEY_MGMT_IEEE8021X || akm == WPA_KEY_MGMT_IEEE8021X_SHA256 ||
       akm == WPA_KEY_MGMT_FT_IEEE8021X) &&
      !(pmk && ap->hasCachedPmkid) && startEapolSupplicant(w)) goto fail;
  wpa_sm_notify_assoc(w->sm, ap->bssid);
  tdlsInitSession(w);
  return 0;
fail:
  stopEapolSupplicant(w);
  wpa_sm_deinit(w->sm);
  forced_memzero(w, sizeof(*w));
  return -1;
}
static int startWpa(struct WpaSession *w, const struct Beacon *ap, const uint8_t own[6],
                    const uint8_t pmk[32], uint64_t now) {
  return startWpaEx(w, ap, own, pmk, now, false);
}
static void baStop(struct WpaSession *w, struct RxBa *ba) {
  w->baStats.discarded += ba->held;
  for (unsigned i = 0; i < BA_SLOTS; i++) free(ba->slot[i]);
  *ba = (struct RxBa){0};
}
static void stopRxBa(struct WpaSession *w) {
  for (unsigned i = 0; i < COUNT(w->rxBa); i++) baStop(w, &w->rxBa[i]);
  free(w->rxLoan); w->rxLoan = NULL;
}
static void stopWpa(struct WpaSession *w) {
  if (w->sm) wpaCancelTimeout(w);
  stopRxBa(w);
  rxFragFlush(&w->rxFrag);
  stopEapolSupplicant(w);
  if (w->sm) wpa_sm_deinit(w->sm);
  forced_memzero(w, sizeof(*w));
}

static void wpaYield(void *ctx, void *unused) {
  (void)unused;
  *(bool *)ctx = true;
  eloop_terminate();
}
static int runDueTimers(void) {
  // Run already-due upstream timers, then return to USB; no second timer queue.
  bool yielded = false;
  if (eloop_register_timeout(0, 0, wpaYield, &yielded, NULL)) return -1;
  eloop_run();
  eloop_cancel_timeout(wpaYield, &yielded, NULL);
  return yielded ? 0 : -1;
}
static int wpaTick(struct WpaSession *w) {
  if (runDueTimers()) return -1;
  uint64_t now = monotonicMs();
  (void)previousPairwiseAlive(w, now);
  return wpaLinkAlive(w, now) ? 0 : -1;
}

// OpenSSL handles AES-CCM; this wrapper fixes the CCMP key/nonce/tag sizes.
static int ccm(bool encrypt, const uint8_t key[16], const uint8_t nonce[13],
                const uint8_t *aad, size_t aadLength, const uint8_t *input,
                size_t length, uint8_t *output, uint8_t tag[8]) {
  if (!length || length > 4096 || aadLength > 30) return -1;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return -1;
  int n = 0, result = -1;
  uint8_t final[16];
  if (EVP_CipherInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL, encrypt) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 13, NULL) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 8, encrypt ? NULL : tag) != 1 ||
      EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, encrypt) != 1 ||
      EVP_CipherUpdate(ctx, NULL, &n, NULL, (int)length) != 1 ||
      EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aadLength) != 1 ||
      EVP_CipherUpdate(ctx, output, &n, input, (int)length) != 1 || n != (int)length)
    goto done;
  // CCM authenticates in DecryptUpdate, not DecryptFinal.
  if (encrypt && (EVP_CipherFinal_ex(ctx, final, &n) != 1 || n != 0 ||
                  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 8, tag) != 1)) goto done;
  result = 0;
done:
  EVP_CIPHER_CTX_free(ctx);
  if (result) forced_memzero(output, length);
  return result;
}

// Three-address, unfragmented data only. AAD/nonce layout follows hostap's
// wlantest/ccmp.c (Jouni Malinen 2010-2012, BSD-3-Clause; see NOTICE).
static size_t ccmpHeader(const uint8_t *frame, size_t length, uint64_t pn,
                          uint8_t aad[24], uint8_t nonce[13]) {
  if (!dataHeaderLength(frame, length)) return 0;
  bool qos = frame[0] == 0x88;
  aad[0] = frame[0] & 0x8f;
  aad[1] = (frame[1] & (qos ? 0x47 : 0xc7)) | 0x40;
  memcpy(aad + 2, frame + 4, 18);
  aad[20] = aad[21] = 0;
  nonce[0] = qos ? frame[24] & 15 : 0;
  if (qos) { aad[22] = nonce[0]; aad[23] = 0; }
  memcpy(nonce + 1, frame + 10, 6);
  for (unsigned i = 0; i < 6; i++) nonce[12 - i] = pn >> (8 * i);
  return qos ? 24 : 22;
}

// 802.11 A-MSDU plaintext (no FCS): DA[6] SA[6] Length_BE[2] MSDU, each followed by
// 0..3 zero pad bytes to a 4-byte boundary, never after the last subframe. Only small
// unicast MSDUs to one 5 GHz next hop under an active TX BlockAck agreement qualify:
// full-size frames already fill an MPDU and ride in the A-MPDU (rtw88 refuses 2.4 GHz).
enum { AMSDU_MAX_PLAIN = 3800, AMSDU_MAX_SUBFRAME = 1024, AMSDU_MAX_SUBFRAMES = 16 };
struct TxPending {
  uint8_t dest[6], plain[AMSDU_MAX_PLAIN];
  size_t length;
  unsigned count;
};
// ponytail: 1024-byte subframe cap; raise only if small-packet airtime still dominates.
static bool amsduAppend(struct TxPending *p, const struct WpaSession *w,
                        const uint8_t dest[6], const uint8_t *payload, size_t length) {
  if (w->wpa1 || w->pairwiseCipher == WPA_CIPHER_TKIP ||
      !w->ap->htEnabled || !w->ap->qosEnabled || !w->ap->htFirmware || !w->txBa.pairs ||
      band24(w->ap->channel) || w->state != WPA_COMPLETED || length < 8 ||
      length > AMSDU_MAX_SUBFRAME || !unicastMac(dest) ||
      !memcmp(payload, "\xaa\xaa\x03\0\0\0\x88\x8e", 8)) return false;
  if (p->count && (p->count >= AMSDU_MAX_SUBFRAMES || memcmp(p->dest, dest, 6))) return false;
  size_t pad = p->count ? (4 - (p->length & 3)) & 3 : 0;
  if (p->length + pad + 14 + length > AMSDU_MAX_PLAIN) return false;
  if (!p->count) memcpy(p->dest, dest, 6);
  memset(p->plain + p->length, 0, pad);
  uint8_t *sub = p->plain + p->length + pad;
  memcpy(sub, dest, 6); memcpy(sub + 6, w->own, 6);
  WPA_PUT_BE16(sub + 12, length);
  memcpy(sub + 14, payload, length);
  p->length += pad + 14 + length;
  p->count++;
  return true;
}

static size_t ccmpEncryptFrame(struct WpaSession *w, const uint8_t dest[6],
                               const uint8_t *payload, size_t length, int tid, bool amsdu,
                               uint8_t buffer[4096]) {
  if (w->wep)
    return amsdu ? 0 : wepEncryptFrame(w, dest, payload, length, tid, buffer);
  if (!w->open && (w->keyCipher[4] == WPA_CIPHER_TKIP || w->pairwiseCipher == WPA_CIPHER_TKIP))
    return amsdu ? 0 : tkipEncrypt(w, dest, payload, length, tid, buffer);
  if (tid < -1 || tid > 7 || (amsdu && tid < 0)) return 0; // No HCCA traffic streams.
  bool vht = w->ap->vht && !band24(w->ap->channel);
  unsigned mcs = w->ap->htAdaptive ? w->rateMcs : w->ap->htTxMcs;
  // rtw88's descriptor starts firmware rate control at the highest rate the peer receives.
  if (w->ap->htFirmware) mcs = vht ? (vhtRates(w->ap) ? vhtRates(w->ap) - 1 : 7) : 7;
  if (w->ap->htEnabled && mcs > (vht && vhtRates(w->ap) ? vhtRates(w->ap) - 1u : 7u)) return 0;
  if (w->ap->ht40 && (!w->ap->htEnabled || !htTarget(w->ap, w->ap->htShortGi))) return 0;
  if (w->ap->htShortGi && (!w->ap->htEnabled || !sgiSupported(w->ap))) return 0;
  bool eapol = !amsdu && length >= 12 && !memcmp(payload, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) &&
    !memcmp(dest, w->ap->bssid, 6);
  if ((!w->open && !w->keySet[4]) || (w->state != WPA_COMPLETED &&
      !(eapol && (w->state == WPA_4WAY_HANDSHAKE || w->state == WPA_GROUP_HANDSHAKE))) ||
      !length || length > 4000 || (eapol && tid >= 0) ||
      (!w->open && w->txPn >= UINT64_C(0xffffffffffff))) return 0;
  memset(buffer, 0, 80);
  size_t header = tid < 0 ? 24 : 26;
  uint8_t *frame = buffer + 40;
  frame[0] = tid < 0 ? 8 : 0x88; frame[1] = w->open ? 0x01 : 0x41;
  uint16_t sequence = 0;
  if (tid >= 0) {
    sequence = w->txSeq[tid];
    w->txSeq[tid] = (sequence + 1) & 0xfff;
    WPA_PUT_LE16(frame + 22, sequence << 4);
    frame[24] = tid | (amsdu ? 0x80 : 0); // A-MSDU Present; masked out of CCMP AAD/nonce.
  }
  memcpy(frame + 4, w->ap->bssid, 6);
  memcpy(frame + 10, w->own, 6);
  memcpy(frame + 16, dest, 6);
  bool hwOffload = !w->open && w->hwCryptoActive && !eapol;
  size_t mpduLength = header + length;
  if (w->open) {
    memcpy(frame + header, payload, length);
  } else {
    uint64_t pn = ++w->txPn; // Never roll back on a failed USB write or encryption.
    uint8_t *iv = frame + header;
    iv[0] = pn; iv[1] = pn >> 8; iv[3] = 0x20;
    for (unsigned i = 2; i < 6; i++) iv[i + 2] = pn >> (8 * i);
    if (hwOffload) {
      // Hardware Security CAM encrypts payload and appends 8-byte MIC + 4-byte FCS.
      memcpy(iv + 8, payload, length);
      mpduLength = header + 8 + length;
    } else {
      uint8_t aad[24], nonce[13];
      size_t aadLength = ccmpHeader(frame, header, pn, aad, nonce);
      if (!aadLength || ccm(true, w->keys[4], nonce, aad, aadLength, payload, length,
                             iv + 8, iv + 8 + length)) {
        forced_memzero(buffer, 40 + header + 16 + length);
        return 0;
      }
      mpduLength = header + 16 + length;
    }
  }
  txDescriptor(buffer, mpduLength, w->ap->channel, tid < 0 ? 0 : tid);
  if (hwOffload) {
    WPA_PUT_LE32(buffer + 4, WPA_GET_LE32(buffer + 4) | (3u << 22)); // TX_DESC_W1_SEC_TYPE = AES
    txChecksum(buffer);
  }
  if (tid >= 0) {
    // rtw88 QoS data uses SW_SEQ, not the shared hardware sequence counter.
    WPA_PUT_LE32(buffer, WPA_GET_LE32(buffer) & ~(1u << 31));
    WPA_PUT_LE32(buffer + 32, 0);
    WPA_PUT_LE32(buffer + 36, (uint32_t)sequence << 12);
    if (w->ap->htEnabled) {
      WPA_PUT_LE32(buffer + 4, (WPA_GET_LE32(buffer + 4) & ~(31u << 16)) |
                              (vht ? 10u : w->ap->channel > 14 ? 5u : w->ap->ht40 ? 1u : 3u) << 16);
      WPA_PUT_LE32(buffer + 16, 0x1f00 | ((vht ? 44 : 12) + mcs)); // No rate fallback.
      // rtw88 leaves short GI to firmware rate control; fixed/adaptive rates use DATA_SHORT.
      if (w->ap->htShortGi && !w->ap->htFirmware)
        WPA_PUT_LE32(buffer + 20, WPA_GET_LE32(buffer + 20) | (1u << 4));
      if (w->ap->ht40)
        WPA_PUT_LE32(buffer + 20, WPA_GET_LE32(buffer + 20) | (vht && w->ap->vht80 ? 2u : 1u) << 5); // rtw88 DATA_BW.
      if (w->ap->htFirmware)
        WPA_PUT_LE32(buffer + 12, WPA_GET_LE32(buffer + 12) & ~((1u << 8) | (1u << 10)));
      bool aggregate = w->ap->htFirmware && tid == 0 && w->txBa.pairs;
      if (aggregate) { // rtw88 AGG_EN, AMPDU_DEN, MAX_AGG_NUM.
        WPA_PUT_LE32(buffer + 8, 1u << 12 | (uint32_t)(w->ap->htAmpdu >> 2 & 7) << 20);
        WPA_PUT_LE32(buffer + 12, WPA_GET_LE32(buffer + 12) | (uint32_t)w->txBa.pairs << 17);
        w->baStats.txMpdus++;
      }
      phyTuneApplyDescLdpc(
        phyTuneTxLdpcActive(phyTuneCfg.txLdpc, w->ap->htEnabled, vht,
                            w->ap->hasHt, w->ap->htCapabilities, w->ap->vhtCapabilities),
        buffer);
      bool needProt = aggregate || w->activeProtection ||
        phyTuneNeedsRts(phyTuneCfg.rtsThreshold, mpduLength, !(dest[0] & 1));
      if (needProt) {
        // USE_RTS (or optional CTS-to-self) at 6M: on a weak HT20 link, aggregates without
        // protection carried about 30% fewer frames. Applies to VHT too.
        phyTuneApplyProtection(buffer, true, phyTuneCfg.ctsToSelf);
      }
    } else {
      phyTuneApplyCckShortPreamble(buffer, phyTuneCfg.shortPreamble, w->ap->channel,
                                   w->ap->capability);
      if (phyTuneNeedsRts(phyTuneCfg.rtsThreshold, mpduLength, !(dest[0] & 1)))
        phyTuneApplyProtection(buffer, true, phyTuneCfg.ctsToSelf);
    }
    txChecksum(buffer);
  }
  return 40 + mpduLength;
}

static size_t ccmpEncrypt(struct WpaSession *w, const uint8_t dest[6],
                            const uint8_t *payload, size_t length, int tid, uint8_t buffer[4096]) {
  return ccmpEncryptFrame(w, dest, payload, length, tid, false, buffer);
}

// Encrypt and frame the pending A-MSDU as one QoS MPDU (one sequence number, one PN).
static size_t ccmpEncryptAmsdu(struct WpaSession *w, const struct TxPending *p, uint8_t buffer[4096]) {
  return p->count > 1 ? ccmpEncryptFrame(w, p->dest, p->plain, p->length, 0, true, buffer) : 0;
}

#include "t2u_hwaccel.h"
#define T2U_TDLS_ANQP_DATA
#include "t2u_tdls_anqp.h"
#undef T2U_TDLS_ANQP_DATA

#define T2U_PASSPOINT_STORE
#include "t2u_passpoint.h"
#undef T2U_PASSPOINT_STORE

static int wpaQueue(void *ctx, const uint8_t *dest, uint16_t proto,
                    const uint8_t *data, size_t length) {
  struct WpaSession *w = ctx;
  if (proto != 0x888e || memcmp(dest, w->ap->bssid, 6) || length < 4 ||
      length > 2048 || w->pendingLength || w->state == WPA_DISCONNECTED) return -1;
  uint8_t payload[2056] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  memcpy(payload + 8, data, length);
  // Prepare before upstream installs any replacement key. Retries are newly
  // queued frames with new packet numbers, never a PN rollback after USB error.
  if (w->keySet[4])
    w->pendingLength = ccmpEncrypt(w, dest, payload, length + 8, -1, w->pending);
  else {
    memset(w->pending, 0, 64);
    uint8_t *frame = w->pending + 40;
    frame[0] = 8; frame[1] = 1;
    memcpy(frame + 4, w->ap->bssid, 6);
    memcpy(frame + 10, w->own, 6);
    memcpy(frame + 16, dest, 6);
    memcpy(frame + 24, payload, length + 8);
    w->pendingLength = 72 + length;
    txDescriptor(w->pending, w->pendingLength - 40, w->ap->channel, 0);
  }
  forced_memzero(payload, sizeof(payload));
  if (!w->pendingLength) return -1;
  w->sends++;
  return 0;
}

static size_t ccmpDecrypt(struct WpaSession *w, const uint8_t *frame, size_t length,
                            uint8_t plain[4096]) {
  if (!w || !w->ap || !frame || !plain || length < 24) return 0;
  bool moreFrags = (frame[1] & 0x04) != 0;
  uint8_t fragNum = frame[22] & 0x0f;
  bool isFrag = moreFrags || fragNum != 0;
  if (w->wep)
    return isFrag ? 0 : wepDecryptFrame(w, frame, length, plain);
  if (w->open) {
    if (length < 28 || (frame[1] & (isFrag ? 0x43 : 0x47)) != 0x02 ||
        memcmp(frame + 10, w->ap->bssid, 6)) {
      if (isFrag && (frame[1] & 0x40)) w->rxFrag.securityRejects++;
      return 0;
    }
    bool group = is_multicast_ether_addr(frame + 4);
    if (!group && memcmp(frame + 4, w->own, 6)) return 0;
    size_t header = isFrag ? dataHeaderLengthFrag(frame, length) : dataHeaderLength(frame, length);
    if (!header || length <= header + 4) return 0;
    size_t payloadLength = length - header - 4;
    if (payloadLength > 4096) return 0;
    if (!isFrag) {
      uint8_t tid = frame[0] == 0x88 ? (frame[24] & 15) : 16;
      rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, tid, WPA_GET_LE16(frame + 22) >> 4);
      memcpy(plain, frame + header, payloadLength);
      return payloadLength;
    }
    if (group || w->state != WPA_COMPLETED) { w->rxFrag.securityRejects++; return 0; }
    bool qos = frame[0] == 0x88;
    bool isAmsdu = qos && (frame[24] & 0x80) != 0;
    uint8_t tid = qos ? (frame[24] & 15) : 16;
    return rxFragFeed(&w->rxFrag, frame + 10, frame + 4, tid, WPA_GET_LE16(frame + 22) >> 4,
                      fragNum, moreFrags, qos, isAmsdu, false, RX_FRAG_SLOT_OPEN, 0,
                      monotonicMs(), frame + header, payloadLength, plain);
  }
  if (length < 44 || (frame[1] & (isFrag ? 0x43 : 0x47)) != 0x42 ||
      memcmp(frame + 10, w->ap->bssid, 6)) {
    if (isFrag && !(frame[1] & 0x40)) w->rxFrag.securityRejects++;
    return 0;
  }
  bool group = is_multicast_ether_addr(frame + 4);
  if (!group && memcmp(frame + 4, w->own, 6)) return 0;
  size_t header = isFrag ? dataHeaderLengthFrag(frame, length) : dataHeaderLength(frame, length);
  if (!header || length < header + 20) return 0;
  bool qos = frame[0] == 0x88;
  bool isAmsdu = qos && (frame[24] & 0x80) != 0;
  if (isFrag && (group || isAmsdu || w->state != WPA_COMPLETED)) {
    w->rxFrag.securityRejects++;
    return 0;
  }
  const uint8_t *iv = frame + header;
  unsigned rxSlot = group ? (unsigned)(iv[3] >> 6) : 4u;
  if ((w->keySet[rxSlot] && w->keyCipher[rxSlot] == WPA_CIPHER_TKIP) ||
      (w->wpa1 && (group ? w->groupCipher : w->pairwiseCipher) == WPA_CIPHER_TKIP))
    return isFrag ? 0 : tkipDecrypt(w, frame, length, plain);
  if (iv[2] || (iv[3] & 0x3f) != 0x20 || (!group && (iv[3] >> 6))) return 0;
  unsigned slot = group ? iv[3] >> 6 : 4, tid = qos ? frame[24] & 15 : 16;
  if (!w->keySet[slot]) return 0;
  uint64_t pn = iv[0] | (uint64_t)iv[1] << 8;
  for (unsigned i = 2; i < 6; i++) pn |= (uint64_t)iv[i + 2] << (8 * i);
  uint8_t aad[24], nonce[13], tag[8];
  size_t aadLength = isFrag ? ccmpHeaderFrag(frame, length, pn, aad, nonce) :
                              ccmpHeader(frame, length, pn, aad, nonce);
  size_t payloadLength = length - header - 20; // CCMP IV + MIC + FCS.
  if (!aadLength || !payloadLength || payloadLength > 4096) return 0;
  uint16_t seqNum = WPA_GET_LE16(frame + 22) >> 4;
  uint64_t now = isFrag ? monotonicMs() : 0;
  if (pn > w->rxPn[slot][tid] &&
      (!isFrag || rxFragCanAcceptNext(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                      fragNum, moreFrags, qos, isAmsdu, true,
                                      (uint8_t)slot, pn, now, payloadLength))) {
    uint8_t scratch[4096], *dest = isFrag ? scratch : plain;
    memcpy(tag, frame + length - 12, 8);
    if (!ccm(false, w->keys[slot], nonce, aad, aadLength, iv + 8, payloadLength, dest, tag)) {
      if (isFrag && rxFragRejectsEapol(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                       fragNum, dest, payloadLength)) {
        forced_memzero(scratch, payloadLength);
        return 0;
      }
      w->rxPn[slot][tid] = pn; // Advance only after authentication succeeds.
      if (!group) forced_memzero(&w->previousPairwise, sizeof(w->previousPairwise));
      if (!isFrag) {
        rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, tid, seqNum);
        return payloadLength;
      }
      size_t outLen = rxFragFeed(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                 fragNum, moreFrags, qos, isAmsdu, true,
                                 (uint8_t)slot, pn, now, dest, payloadLength, plain);
      forced_memzero(scratch, payloadLength);
      return outLen;
    }
  }
  if (!group && previousPairwiseAlive(w, monotonicMs()) &&
      pn > w->previousPairwise.rxPn[tid] &&
      (!isFrag || rxFragCanAcceptNext(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                      fragNum, moreFrags, qos, isAmsdu, true,
                                      RX_FRAG_SLOT_PREV_PTK, pn, now, payloadLength))) {
    uint8_t scratch[4096], *dest = isFrag ? scratch : plain;
    memcpy(tag, frame + length - 12, 8);
    if (!ccm(false, w->previousPairwise.key, nonce, aad, aadLength,
             iv + 8, payloadLength, dest, tag)) {
      if (isFrag && rxFragRejectsEapol(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                       fragNum, dest, payloadLength)) {
        forced_memzero(scratch, payloadLength);
        return 0;
      }
      w->previousPairwise.rxPn[tid] = pn;
      if (!isFrag) {
        rxFragClearMatch(&w->rxFrag, frame + 10, frame + 4, tid, seqNum);
        return payloadLength;
      }
      size_t outLen = rxFragFeed(&w->rxFrag, frame + 10, frame + 4, tid, seqNum,
                                 fragNum, moreFrags, qos, isAmsdu, true,
                                 RX_FRAG_SLOT_PREV_PTK, pn, now, dest, payloadLength, plain);
      forced_memzero(scratch, payloadLength);
      return outLen;
    }
  }
  return 0;
}

#define T2U_PS_DEFRAG_CRYPTO
#include "t2u_ps_defrag.h"

// Modulo-4096 order. Exactly half the space counts as older, so a sequence that is
// not older than head is at most 2047 ahead and the window can always reach it.
static bool sequenceLess(unsigned a, unsigned b) { return ((a - b) & 0xfff) >= 2048; }

static void baAdvance(struct RxBa *ba) {
  ba->head = (ba->head + 1) & 0xfff;
  if (sequenceLess(ba->floor, ba->head)) ba->floor = ba->head;
}

// Next held MPDU that is in order, or that follows a gap which was given up.
static struct RxHeld *baRelease(struct WpaSession *w, struct RxBa *ba, uint64_t now) {
  for (;;) {
    struct RxHeld **slot = &ba->slot[ba->head % BA_SLOTS], *held = *slot;
    if (held || sequenceLess(ba->head, ba->floor)) {
      *slot = NULL; baAdvance(ba);
      if (held) { ba->held--; return held; }
      w->baStats.missing++;
      continue;
    }
    if (!ba->held) return NULL;
    unsigned gap = 0; // held > 0, so another slot is occupied.
    uint64_t oldest = now; // The first held MPDU can be a newer arrival than those behind it.
    for (unsigned i = BA_SLOTS - 1; i; i--) {
      const struct RxHeld *other = ba->slot[(ba->head + i) % BA_SLOTS];
      if (!other) continue;
      gap = i;
      if (other->at < oldest) oldest = other->at;
    }
    if (now - oldest < BA_HOLD_MS) return NULL;
    ba->floor = (ba->head + gap) & 0xfff; // The AP stopped retrying this gap.
    w->baStats.timeouts++;
  }
}

// Replaces decodeRx in the managed loops: same records, but MPDUs under a BlockAck
// agreement come out in sequence order. Call with size 0 to release expired gaps.
// Sequence numbers are not authenticated yet: they choose order, never acceptance.
static bool nextRx(struct WpaSession *w, const uint8_t *buffer, size_t size, size_t *offset,
                   uint64_t now, struct RxRecord *rx) {
  free(w->rxLoan); w->rxLoan = NULL;
  for (;;) {
    for (unsigned i = 0; i < COUNT(w->rxBa); i++)
      if (w->rxBa[i].active && (w->rxLoan = baRelease(w, &w->rxBa[i], now))) {
        *rx = w->rxLoan->rx; return true;
      }
    if (size < 24 || *offset > size - 24 || decodeRx(buffer + *offset, size - *offset, rx)) return false;
    size_t next = *offset + rx->consumed;
    const uint8_t *f = rx->frame;
    bool ours = !rx->bad && !rx->c2h && rx->length >= 24 &&
      !memcmp(f + 4, w->own, 6) && !memcmp(f + 10, w->ap->bssid, 6);
    if (ours && f[0] == 0x84) { // BlockAckReq (20 bytes + FCS): the AP gave up older MPDUs.
      struct RxBa *ba = &w->rxBa[(f[17] >> 4) & 7];
      unsigned start = WPA_GET_LE16(f + 18) >> 4;
      *offset = next;
      if ((f[17] & 0x80) || (f[16] & 6) != 4 || !ba->active) continue; // Compressed, one TID 0..7.
      w->baStats.bars++;
      if (sequenceLess(ba->floor, start)) ba->floor = start;
      continue;
    }
    struct RxBa *ba = ours && rx->length >= 26 && f[0] == 0x88 && !(f[24] & 8) ? &w->rxBa[f[24] & 7] : NULL;
    // Fragments, No-Ack and PSMP frames are outside the agreement; ccmpDecrypt decides.
    if (!ba || !ba->active || (f[1] & 4) || (f[22] & 15) ||
        ((f[24] & 0x60) && (f[24] & 0x60) != 0x60)) { *offset = next; return true; }
    unsigned sequence = WPA_GET_LE16(f + 22) >> 4;
    if (sequenceLess(sequence, ba->head)) {
      // A duplicate, sent before the agreement, or valid after a forged header or a long
      // outage moved the window: ccmpDecrypt decides by packet number.
      if (ba->started) w->baStats.late++;
      *offset = next; return true;
    }
    ba->started = true;
    if (!sequenceLess(sequence, (ba->head + ba->size) & 0xfff)) {
      ba->floor = (sequence - ba->size + 1) & 0xfff;
      continue; // Release what leaves the window, then read this record again.
    }
    *offset = next;
    struct RxHeld **slot = &ba->slot[sequence % BA_SLOTS];
    if (*slot) { w->baStats.late++; continue; }
    w->baStats.mpdus++;
    if (sequence == ba->head) { baAdvance(ba); return true; }
    // Larger MPDUs than HT Control header + CCMP + 4096 + FCS never decrypt.
    if (rx->length > 4146 || !(*slot = malloc(sizeof(**slot) + rx->length))) {
      w->baStats.discarded++; continue;
    }
    **slot = (struct RxHeld){.rx=*rx, .at=now};
    memcpy((*slot)->data, f, rx->length);
    (*slot)->rx.frame = (*slot)->data;
    ba->held++; w->baStats.held++;
  }
}

// USB read timeout: short while a gap may expire.
static int rxWaitMs(const struct WpaSession *w) {
  if (w->csa.pending || w->bgScan.active || w->ps.pollPending) return 10;
  for (unsigned i = 0; i < COUNT(w->rxBa); i++) if (w->rxBa[i].held) return 10;
  return 100;
}

// ADDBA request (action 0) or response (1); both carry three 16-bit fields after the token.
static void addbaFrame(const struct WpaSession *w, uint8_t buffer[BA_FRAME], uint8_t action,
                       uint8_t token, unsigned first, unsigned second, unsigned third) {
  memset(buffer, 0, BA_FRAME);
  uint8_t *f = buffer + 40;
  f[0] = 0xd0;
  memcpy(f + 4, w->ap->bssid, 6); memcpy(f + 10, w->own, 6); memcpy(f + 16, w->ap->bssid, 6);
  f[24] = 3; f[25] = action; f[26] = token;
  WPA_PUT_LE16(f + 27, first); WPA_PUT_LE16(f + 29, second); WPA_PUT_LE16(f + 31, third);
  // A request stays behind queued TID 0 data: the AP drops MPDUs older than its start sequence.
  txDescriptor(buffer, BA_FRAME - 40, w->ap->channel, action ? 18 : 0);
}

// Asks for a TID 0 agreement at most three times, one second apart. Until the AP accepts,
// or if it never does, data stays unaggregated. The first request waits one second after the
// first data frame.
static bool txBaRequest(struct WpaSession *w, uint64_t now, uint8_t buffer[BA_FRAME]) {
  if (w->state != WPA_COMPLETED || !w->txBa.at || now < w->txBa.at || w->txBa.pairs ||
      w->txBa.tries >= 3) return false;
  w->txBa.tries++; w->txBa.at = now + BA_ASK_MS; w->txBa.asked = true;
  if (!++w->txBa.token) w->txBa.token = 1;
  // Immediate BlockAck, TID 0, 64 MPDUs, no A-MSDU, no inactivity limit.
  addbaFrame(w, buffer, 0, w->txBa.token, 2 | 64 << 6, 0, w->txSeq[0] << 4);
  w->baStats.txRequests++;
  return true;
}

static void txBaResponse(struct WpaSession *w, const uint8_t *f) {
  if (!w->txBa.asked || f[26] != w->txBa.token) return;
  w->txBa.asked = false;
  unsigned parameters = WPA_GET_LE16(f + 29), size = parameters >> 6;
  if (WPA_GET_LE16(f + 27) || (parameters & 0x3e) != 2) return; // Refused, or not immediate TID 0.
  // rtw88 uses (4 << factor) - 1 pairs, which overruns the AP's byte limit with full packets.
  // 1560: largest MPDU sent here (1500-byte IP packet) plus delimiter and padding.
  unsigned pairs = (8192u << (w->ap->htAmpdu & 3)) / 1560 / 2;
  w->txBa.pairs = size / 2 < pairs ? size / 2 : pairs;
  if (w->txBa.pairs) w->baStats.txAccepted++;
}

// BlockAck Action frame addressed to this station, FCS included. Unprotected without PMF.
static void receiveBlockAck(struct WpaSession *w, const uint8_t *f, size_t length) {
  if (!w || !w->ap || length < 34 || f[0] != 0xd0 || (f[1] & 0xc7) || (f[22] & 15) || f[24] != 3 ||
      memcmp(f + 4, w->own, 6) || memcmp(f + 10, w->ap->bssid, 6) ||
      memcmp(f + 16, w->ap->bssid, 6)) return;
  if (f[25] == 2) { // DELBA; bit 11 set: from the sender of the data.
    unsigned parameters = WPA_GET_LE16(f + 26), tid = parameters >> 12;
    if (!(parameters & 0x0800) && !tid && w->txBa.pairs) { // The next data frame asks again.
      w->txBa.pairs = w->txBa.tries = 0; w->txBa.at = 0; w->baStats.txEnded++;
      return;
    }
    if (!(parameters & 0x0800) || tid >= COUNT(w->rxBa) || !w->rxBa[tid].active) return;
    baStop(w, &w->rxBa[tid]); w->baStats.ended++;
    return;
  }
  if (length < 37) return;
  if (f[25] == 1) txBaResponse(w, f);
  if (f[25] != 0) return;
  unsigned parameters = WPA_GET_LE16(f + 27), tid = (parameters >> 2) & 15, size = parameters >> 6;
  bool accept = (parameters & 2) && tid < COUNT(w->rxBa) && w->ap->htEnabled && (w->keySet[4] || w->open);
  if (!size || size > BA_SLOTS) size = BA_SLOTS;
  w->baStats.requests++;
  if (accept) {
    struct RxBa *ba = &w->rxBa[tid];
    baStop(w, ba);
    ba->active = true; ba->size = size;
    ba->head = ba->floor = WPA_GET_LE16(f + 31) >> 4;
    w->baStats.accepted++;
  }
  // Status 37: request declined. Timeout 0: no inactivity limit.
  addbaFrame(w, w->baReply, 1, f[26], accept ? 0 : 37, (parameters & 0x3f) | size << 6, 0);
  w->baReplyPending = true;
}

static void baSummary(const struct WpaSession *w, char text[480]) {
  snprintf(text, 480, " rx_ba_requests=%u rx_ba_accepted=%u rx_ba_ended=%u rx_ba_bars=%u rx_ba_mpdus=%u"
           " rx_ba_held=%u rx_ba_gap_timeouts=%u rx_ba_missing=%u rx_ba_late=%u rx_ba_discarded=%u"
           " tx_ba_requests=%u tx_ba_accepted=%u tx_ba_ended=%u tx_ba_mpdus=%u",
           w->baStats.requests, w->baStats.accepted, w->baStats.ended, w->baStats.bars, w->baStats.mpdus,
           w->baStats.held, w->baStats.timeouts, w->baStats.missing, w->baStats.late, w->baStats.discarded,
           w->baStats.txRequests, w->baStats.txAccepted, w->baStats.txEnded, w->baStats.txMpdus);
}

static bool bipVerify(struct WpaSession *w, const uint8_t *frame, size_t length);
static size_t ccmpMgmtDecrypt(struct WpaSession *w, const uint8_t *frame,
                              size_t length, uint8_t out[4096]);
static bool ccmpMgmtHeader(const uint8_t *frame, size_t length, uint64_t pn,
                           uint8_t aad[22], uint8_t nonce[13]);
static size_t ccmpMgmtEncrypt(struct WpaSession *w, const uint8_t *mgmtNoFcs,
                              size_t mgmtLen, uint8_t buffer[4096], unsigned queue);
static bool isRobustActionCategory(uint8_t cat);
static bool queueSaQueryResponse(struct WpaSession *w, const uint8_t *plainMgmt, size_t lenWithFcs);

static void kvrUpsertCandidate(struct WpaSession *w, const struct NeighborInfo *n,
                               bool fromBtm, bool abridged, bool preferred) {
  if (!w || !n || n->inconsistent || !n->channel || !stationTxChannel(n->channel)) return;
  if (w->ap && !memcmp(n->bssid, w->ap->bssid, 6)) return;
  struct RoamCandidate *slot = NULL;
  for (unsigned i = 0; i < w->roamCandCount; i++) {
    if (!memcmp(w->roamCands[i].bssid, n->bssid, 6)) { slot = &w->roamCands[i]; break; }
  }
  if (!slot) {
    if (w->roamCandCount >= COUNT(w->roamCands)) return;
    slot = &w->roamCands[w->roamCandCount++];
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->bssid, n->bssid, 6);
  }
  slot->channel = n->channel;
  slot->opClass = n->opClass;
  slot->bssidInfo = n->bssidInfo;
  slot->inconsistent = n->inconsistent;
  if (n->hasPreference) { slot->btmPref = n->preference; slot->hasBtmPref = true; }
  if (fromBtm) {
    slot->fromBtm = true;
    slot->abridged = abridged;
    slot->preferred = preferred;
  }
}

static size_t kvrPrepareMgmtTx(struct WpaSession *w, const uint8_t *raw, size_t rawLen,
                               uint8_t out[4096]) {
  if (!w || !w->ap || !raw || rawLen < 26 || rawLen > 3900) return 0;
  if (w->pmfActive && w->keySet[4])
    return ccmpMgmtEncrypt(w, raw, rawLen, out, 18);
  memset(out, 0, 40);
  memcpy(out + 40, raw, rawLen);
  txDescriptor(out, rawLen, w->ap->channel, 18);
  return 40 + rawLen;
}

static int kvrSendAction(libusb_device_handle *usb, struct WpaSession *w,
                         const uint8_t *raw, size_t rawLen) {
  if (!usb || !w) return LIBUSB_ERROR_INVALID_PARAM;
  uint8_t tx[4096];
  size_t n = kvrPrepareMgmtTx(w, raw, rawLen, tx);
  if (!n) return LIBUSB_ERROR_INVALID_PARAM;
  int r = transmitFrame(usb, 0x09, tx, n);
  forced_memzero(tx, n);
  return r;
}

static int serviceStaRoam(libusb_device_handle *usb, struct WpaSession *w, uint64_t now) {
  if (!w || !w->ap) return 0;
  if (w->btmRespRawLen) {
    bool quiet = staCsaQuiet(&w->csa) || w->dfsBeaconWait || w->bgScan.active;
    int r = quiet ? 0 : kvrSendAction(usb, w, w->btmRespRaw, w->btmRespRawLen);
    if (r < 0) return r;
    if (!quiet) {
      forced_memzero(w->btmRespRaw, sizeof(w->btmRespRaw));
      w->btmRespRawLen = 0;
    }
  }
  if (!roamRssiEnabled || w->state != WPA_COMPLETED || !w->hasLastSignal ||
      w->lastSignalDbm >= roamRssiThreshold || staCsaQuiet(&w->csa) ||
      w->dfsBeaconWait || w->bgScan.active || now == UINT64_MAX)
    return 0;
  if (!w->roamLastReqMs || now - w->roamLastReqMs >= 10000) {
    uint8_t req[96];
    uint8_t tok = ++w->roamDialogToken;
    if (!tok) tok = ++w->roamDialogToken;
    size_t nrLen = kvrBuildNeighborReq(req, sizeof(req), w->own, w->ap->bssid,
                                       tok, w->ap->ssid, w->ap->ssidLength);
    if (nrLen) {
      int r = kvrSendAction(usb, w, req, nrLen);
      if (r < 0) return r;
    }
    size_t qLen = kvrBuildBtmQuery(req, sizeof(req), w->own, w->ap->bssid, tok, 1);
    if (qLen) {
      int r = kvrSendAction(usb, w, req, qLen);
      if (r < 0) return r;
    }
    w->roamLastReqMs = now;
  }
  if (!w->roamRequested && w->roamCandCount) {
    int score = 0;
    int idx = kvrSelectRoamTarget(w->ap->bssid, w->roamCands, w->roamCandCount,
                                  w->lastSignalDbm, &score);
    if (idx >= 0) {
      const struct RoamCandidate *best = &w->roamCands[idx];
      if (jsonOutput) kvrPrintRoamCandidateJson(best, score, w->lastSignalDbm, "low_rssi");
      memcpy(w->roamTargetBssid, best->bssid, 6);
      w->roamTargetChannel = best->channel;
      w->roamRequested = true;
    }
  }
  return 0;
}

static void receiveKvrAction(struct WpaSession *w, const uint8_t *frame, size_t length) {
  if (!w || !w->ap || (!jsonOutput && !roamRssiEnabled)) return;
  struct BtmInfo btm;
  if (kvrParseBtmRequest(frame, length, w->own, w->ap->bssid, &btm)) {
    if (jsonOutput) kvrPrintBtmJson(&btm);
    bool abridged = (btm.mode & WNM_BSS_TM_REQ_ABRIDGED) != 0;
    bool preferred = (btm.mode & WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED) != 0;
    for (unsigned i = 0; i < btm.parsedCandidates && i < KVR_MAX_NEIGHBORS; i++)
      kvrUpsertCandidate(w, &btm.candidates[i], true, abridged, preferred);
    if (roamRssiEnabled) {
      int curRssi = w->hasLastSignal ? (int)w->lastSignalDbm : -100;
      int score = 0;
      int idx = kvrSelectRoamTarget(w->ap->bssid, w->roamCands, w->roamCandCount,
                                    curRssi, &score);
      if (idx >= 0) {
        const struct RoamCandidate *best = &w->roamCands[idx];
        w->btmRespRawLen = kvrBuildBtmResponse(w->btmRespRaw, sizeof(w->btmRespRaw),
                                               w->own, w->ap->bssid, btm.dialogToken,
                                               WNM_BSS_TM_ACCEPT, 0, best->bssid);
        if (jsonOutput) kvrPrintRoamCandidateJson(best, score, curRssi, "btm_request");
        memcpy(w->roamTargetBssid, best->bssid, 6);
        w->roamTargetChannel = best->channel;
        w->roamRequested = true;
      } else {
        w->btmRespRawLen = kvrBuildBtmResponse(w->btmRespRaw, sizeof(w->btmRespRaw),
                                               w->own, w->ap->bssid, btm.dialogToken,
                                               WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES,
                                               0, NULL);
      }
    }
  }
  struct NeighborInfo neighbors[KVR_MAX_NEIGHBORS];
  unsigned truncated = 0;
  unsigned count = kvrParseNeighborFrame(frame, length, w->own, w->ap->bssid,
                                         neighbors, &truncated);
  for (unsigned i = 0; i < count; i++) {
    if (jsonOutput) kvrPrintNeighborJson(&neighbors[i]);
    kvrUpsertCandidate(w, &neighbors[i], false, false, false);
  }
}

static size_t receiveWpa(struct WpaSession *w, const uint8_t *frame, size_t length,
                          uint8_t plain[4096]) {
  uint64_t now = monotonicMs();
  if (!wpaLinkAlive(w, now)) return 0;
  const uint8_t broadcast[6] = {255,255,255,255,255,255};
  struct Beacon beacon;
  if (length >= 40 && length <= 4096 && frame[0] == 0x80 &&
      !(frame[1] & 0xc7) && !(frame[22] & 15) &&
      !memcmp(frame + 4, broadcast, 6) && !memcmp(frame + 10, w->ap->bssid, 6) &&
      !memcmp(frame + 16, w->ap->bssid, 6) &&
      (uint32_t)crc32(0, frame, (uInt)length - 4) == WPA_GET_LE32(frame + length - 4)) {
    int parsed = decodeBeacon(frame, length, &beacon);
    if (now != UINT64_MAX && staCsaExpired(&w->csa, now)) w->csa.pending = false;
    uint8_t csaMode = 0, csaCh = 0, csaCount = 0;
    if (!parsed && now != UINT64_MAX &&
        staCsaParseIe(frame + 36, length - 40, &csaMode, &csaCh, &csaCount) == 1 &&
        staCsaChannelAllowed(w->ap->channel, csaCh) && stationTxChannel(csaCh)) {
      staCsaObserve(&w->csa, csaMode, csaCh, csaCount, apWidth(w->ap), htSecondaryDir(w->ap), now);
    }
    // The join rule also decides which live changes end the session.
    beacon.ht40 = w->ap->ht40; beacon.vht = w->ap->vht; beacon.vht80 = w->ap->vht80;
    // If DS Params moved to our pending CSA target ahead of our retune, do not treat that
    // one field as an unexpected AP channel change (still validate all HT/WMM parameters).
    bool csaAhead = !parsed && w->csa.pending && beacon.channel == w->csa.targetChannel &&
                    beacon.channel != w->ap->channel;
    uint8_t savedHtPrimary = beacon.htOperation[0];
    if (csaAhead) {
      beacon.channel = w->ap->channel;
      beacon.htOperation[0] = w->ap->channel;
    }
    uint32_t updatedEdca[4];
    bool invalidHt = w->ap->htEnabled && (parsed || beacon.channel != w->ap->channel ||
      !htTarget(&beacon, w->ap->htShortGi));
    beacon.htOperation[0] = savedHtPrimary;
    if (!invalidHt && (parsed || (beacon.channel && beacon.channel != w->ap->channel) ||
        (memcmp(beacon.ssid, (const uint8_t[32]){0}, beacon.ssidLength) &&
         (beacon.ssidLength != w->ap->ssidLength ||
          memcmp(beacon.ssid, w->ap->ssid, beacon.ssidLength))))) return 0;
    if (invalidHt || (w->ap->qosEnabled && (!beacon.hasWmm || !edcaValues(&beacon, updatedEdca)))) {
      w->failure = SESSION_LINK_LOST;
      if (w->sm) wpa_sm_notify_disassoc(w->sm);
      wpaState(w, WPA_DISCONNECTED);
      fputs("AP WMM/HT parameters invalid or removed; stopping bounded QoS session\n", stderr);
      fprintf(stderr, "AP change detail: parse=%d ht_invalid=%d\n", parsed, invalidHt);
      if (!parsed)
        fprintf(stderr, "HT primary=%u->%u params=%02x->%02x mode=%04x->%04x; WMM=%d slot=%d\n",
                w->ap->htOperation[0], beacon.htOperation[0],
                w->ap->htOperation[1], beacon.htOperation[1],
                WPA_GET_LE16(w->ap->htOperation + 2), WPA_GET_LE16(beacon.htOperation + 2),
                !beacon.hasWmm || !edcaValues(&beacon, updatedEdca),
                w->ap->channel <= 14 && ((beacon.capability ^ w->activeCapability) & 0x400) != 0);
      return 0;
    }
    if (w->ap->qosEnabled &&
        ((w->ap->channel <= 14 && ((beacon.capability ^ w->activeCapability) & 0x400)) ||
         memcmp(beacon.wmmAc, w->activeWmmAc, sizeof(beacon.wmmAc)))) {
      w->activeCapability = beacon.capability;
      memcpy(w->activeWmmAc, beacon.wmmAc, sizeof(w->activeWmmAc));
      w->edcaDirty = true;
    }
    w->activeProtection = beacon.htOperation[2] & 3;
    if (beacon.hasCountryMaxPower || beacon.hasPowerConstraint) {
      int clamped = phyTuneClampPowerIndex((int)w->tpcTxPowerDbm * 2,
                                           beacon.hasCountryMaxPower, beacon.countryMaxPowerDbm,
                                           beacon.hasPowerConstraint, beacon.powerConstraintDb,
                                           phyTuneCfg.hasTxPowerCap, phyTuneCfg.txPowerCapDbm);
      if (clamped >= 0 && clamped / 2 < w->tpcTxPowerDbm)
        w->tpcTxPowerDbm = (int8_t)(clamped / 2);
    }
    if (w->dfsBeaconWait && (!beacon.channel || beacon.channel == w->ap->channel))
      w->dfsBeaconReady = true;
    if (w->ps.enabled && w->state == WPA_COMPLETED && w->ap->aid >= 1 && w->ap->aid <= 2007) {
      struct StaTimInfo tim;
      if (staTimParseIe(frame + 36, length - 40, w->ap->aid, &tim) == 1)
        staPsOnTim(&w->ps, &tim, now);
    }
    w->lastLinkMs = now; w->linkBeacons++;
    return 0; // Availability only; this profile does not authenticate beacons.
  }
  if (length >= 40 && length <= 4096 && frame[0] == 0x50 &&
      !(frame[1] & 0xc7) && !(frame[22] & 15) &&
      (!memcmp(frame + 4, w->own, 6) || !memcmp(frame + 4, broadcast, 6)) &&
      !memcmp(frame + 10, w->ap->bssid, 6) && !memcmp(frame + 16, w->ap->bssid, 6) &&
      (uint32_t)crc32(0, frame, (uInt)length - 4) == WPA_GET_LE32(frame + length - 4)) {
    uint8_t csaMode = 0, csaCh = 0, csaCount = 0;
    if (now != UINT64_MAX &&
        staCsaParseIe(frame + 36, length - 40, &csaMode, &csaCh, &csaCount) == 1 &&
        staCsaChannelAllowed(w->ap->channel, csaCh) && stationTxChannel(csaCh)) {
      staCsaObserve(&w->csa, csaMode, csaCh, csaCount, apWidth(w->ap), htSecondaryDir(w->ap), now);
    }
    return 0;
  }
  if (length >= 30 && (frame[0] == 0xa0 || frame[0] == 0xc0) &&
      !(frame[1] & 0x87) && !(frame[22] & 15) &&
      (!memcmp(frame + 4, w->own, 6) || !memcmp(frame + 4, broadcast, 6)) &&
      !memcmp(frame + 10, w->ap->bssid, 6) && !memcmp(frame + 16, w->ap->bssid, 6)) {
    bool isBcast = is_multicast_ether_addr(frame + 4);
    bool isProt = (frame[1] & 0x40) != 0;
    uint16_t reason = WPA_GET_LE16(frame + 24);
    if (w->pmfActive && w->keySet[4]) {
      if (isBcast) {
        if (isProt || !bipVerify(w, frame, length)) return 0; // Reject forged/replayed broadcast disconnect.
      } else {
        if (!isProt) return 0; // IEEE 802.11w: ignore unprotected unicast Deauth/Disassoc when PMF active.
        uint8_t decMgmt[4096];
        size_t decLen = ccmpMgmtDecrypt(w, frame, length, decMgmt);
        if (decLen < 30) return 0;
        reason = WPA_GET_LE16(decMgmt + 24);
        forced_memzero(decMgmt, decLen);
      }
    } else if (isProt) {
      return 0;
    }
    w->failure = SESSION_LINK_LOST;
    if (w->sm) wpa_sm_notify_disassoc(w->sm);
    wpaState(w, WPA_DISCONNECTED);
    fprintf(stderr, "AP %s received (%s), reason=%u; stopping this station\n",
            frame[0] == 0xa0 ? "disassociation" : "deauthentication",
            (w->pmfActive && w->keySet[4]) ? "PMF-authenticated" : "unprotected", reason);
    return 0;
  }
  if (length >= 26 && frame[0] == 0xd0) {
    if (frame[1] & 0x40) {
      if (w->pmfActive && w->keySet[4]) {
        uint8_t decMgmt[4096];
        size_t decLen = ccmpMgmtDecrypt(w, frame, length, decMgmt);
        if (decLen >= 30) {
          if (decMgmt[24] == 0 && decMgmt[25] == 4) {
            const uint8_t *body = NULL; size_t bodyLen = 0;
            uint8_t csaMode = 0, csaCh = 0, csaCount = 0;
            if (staCsaValidAction(decMgmt, decLen, w->own, w->ap->bssid, false, &body, &bodyLen) &&
                staCsaParseIe(body, bodyLen, &csaMode, &csaCh, &csaCount) == 1 &&
                staCsaChannelAllowed(w->ap->channel, csaCh) && stationTxChannel(csaCh) &&
                now != UINT64_MAX) {
              staCsaObserve(&w->csa, csaMode, csaCh, csaCount, apWidth(w->ap), htSecondaryDir(w->ap), now);
            }
          } else if (decMgmt[24] == 0 && decMgmt[25] == WLAN_SM_ACTION_TPC_REQUEST) {
            uint8_t token = 0;
            if (phyTuneParseTpcRequest(decMgmt, decLen, w->own, w->ap->bssid, &token))
              w->tpcReplyLen = phyTuneBuildTpcReportFrame(w->tpcReply, w->own, w->ap->bssid,
                                                          token, w->tpcTxPowerDbm, 0);
          } else if (decMgmt[24] == 8 && decMgmt[25] == 0) (void)queueSaQueryResponse(w, decMgmt, decLen);
          else if (decMgmt[24] == 3) receiveBlockAck(w, decMgmt, decLen);
          else receiveKvrAction(w, decMgmt, decLen);
          forced_memzero(decMgmt, decLen);
        }
      }
      return 0;
    }
    // Spectrum Management CSA/TPC Actions (category 0). Protected actions were handled above.
    if (frame[24] == 0 && (frame[25] == 4 || frame[25] == WLAN_SM_ACTION_TPC_REQUEST)) {
      if (!(w->pmfActive && w->keySet[4])) {
        if (frame[25] == 4) {
          const uint8_t *body = NULL; size_t bodyLen = 0;
          uint8_t csaMode = 0, csaCh = 0, csaCount = 0;
          if (staCsaValidAction(frame, length, w->own, w->ap->bssid, false, &body, &bodyLen) &&
              staCsaParseIe(body, bodyLen, &csaMode, &csaCh, &csaCount) == 1 &&
              staCsaChannelAllowed(w->ap->channel, csaCh) && stationTxChannel(csaCh) &&
              now != UINT64_MAX) {
            staCsaObserve(&w->csa, csaMode, csaCh, csaCount, apWidth(w->ap), htSecondaryDir(w->ap), now);
          }
        } else {
          uint8_t token = 0;
          if (phyTuneParseTpcRequest(frame, length, w->own, w->ap->bssid, &token))
            w->tpcReplyLen = phyTuneBuildTpcReportFrame(w->tpcReply, w->own, w->ap->bssid,
                                                        token, w->tpcTxPowerDbm, 0);
        }
      }
      return 0;
    }
    if (w->pmfActive && w->keySet[4] && isRobustActionCategory(frame[24])) return 0;
    if (frame[24] == WLAN_ACTION_PUBLIC && frame[25] == WLAN_TDLS_DISCOVERY_RESPONSE) {
      (void)tdlsHandleDiscoveryResp(w, frame, length);
      return 0;
    }
    receiveKvrAction(w, frame, length);
    receiveBlockAck(w, frame, length);
    return 0;
  }
  bool directTdls = false;
  size_t dataLength = 0;
  const uint8_t *eapol = NULL;
  size_t eapolLength = 0;
  enum frame_encryption encrypted = FRAME_NOT_ENCRYPTED;
  if (w->tdls.active && w->tdls.tpkSet && !w->open && length >= 47 &&
      frame[0] == 0x88 && (frame[1] & 0x47) == 0x40) {
    dataLength = tdlsDecryptDirect(w, &w->tdls, frame, length, plain);
    if (!dataLength) return 0;
    directTdls = true;
    w->lastLinkMs = now;
  } else {
    eapolLength = (w->open || w->wep) ? 0 : eapolPayload(frame, length, w->own, w->ap->bssid, &eapol);
    if (!eapolLength) {
      dataLength = w->rxHwDecrypted ? ccmpHwDecryptDefrag(w, frame, length, false, plain) :
                   ccmpDecrypt(w, frame, length, plain);
      if (dataLength) {
        w->lastLinkMs = now;
        staPsOnDataRx(&w->ps, (frame[1] & 0x20) != 0, is_multicast_ether_addr(frame + 4), now);
      }
      if (dataLength && frame[0] == 0x88 && (frame[24] & 0x80)) {
        if (w->state == WPA_COMPLETED) return dataLength; // splitMsdu validates before delivery.
        goto consumed;
      }
      if (!w->open && !w->wep && dataLength >= 8 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x88\x8e", 8)) {
        if ((frame[1] & 4) || (frame[22] & 15) || dataLength < 12 ||
            memcmp(frame + 4, w->own, 6) || memcmp(frame + 16, w->ap->bssid, 6)) goto consumed;
        eapol = plain + 8; eapolLength = dataLength - 8;
        encrypted = FRAME_ENCRYPTED;
      }
    }
  }
  if (!eapolLength && w->state == WPA_COMPLETED && !w->open &&
      dataLength >= 12 && !memcmp(plain, tdlsSnapHdr, 8) && w->tdls.enabled) {
    (void)tdlsProcessEncapFrame(&w->tdls, directTdls ? frame + 10 : frame + 16, plain, dataLength);
    goto consumed;
  }
  if (eapolLength && w->sm) {
    if (w->state == WPA_COMPLETED && w->keySet[4] && encrypted == FRAME_NOT_ENCRYPTED)
      goto consumed;
    int handled = w->eapol ? eapol_sm_rx_eapol(w->eapol, w->ap->bssid, eapol, eapolLength, encrypted) : 0;
    if (handled <= 0) (void)wpa_sm_rx_eapol(w->sm, w->ap->bssid, eapol, eapolLength, encrypted);
    w->received++;
    goto consumed;
  }
  if (w->state == WPA_COMPLETED) return dataLength;
consumed:
  forced_memzero(plain, dataLength);
  return 0;
}

static size_t receiveManaged(struct WpaSession *w, const struct RxRecord *rx, uint8_t plain[4096]) {
  bool allowHw = w->hwCryptoActive && hwCryptoSessionAllowed(w);
  if (rx->icvError && allowHw) return 0;
  if (!rx->bad && !rx->c2h && rx->length >= 10)
    phyStatsObserveRx(&w->phyStats, rx->frame[0], rx->rate, rx->bandwidth);
  unsigned beacons = w->linkBeacons;
  w->rxHwDecrypted = allowHw && rx->hwDecrypted && rx->encType == 4 && !rx->icvError;
  size_t length = receiveWpa(w, rx->frame, rx->length, plain);
  w->rxHwDecrypted = false;
  observePeerSignal(w, rx, length || w->linkBeacons != beacons, monotonicMs());
  return length;
}

enum { MAX_RX_MSDUS = 4096 / 22 };
struct Msdu { const uint8_t *data, *source; size_t length; };

static size_t splitMsdu(const uint8_t *frame, const uint8_t *plain, size_t length,
                        const uint8_t own[6], struct Msdu parts[MAX_RX_MSDUS]) {
  // Only called with receiveWpa's authenticated, completed-session output.
  if (!length || length > 4096) return 0;
  if (frame[0] != 0x88 || !(frame[24] & 0x80)) {
    const uint8_t *src = ((frame[1] & 3) == 0) ? (frame + 10) : (frame + 16);
    parts[0] = (struct Msdu){plain, src, length};
    return 1;
  }
  if (memcmp(frame + 4, own, 6)) return 0; // Aggregated MPDU receiver must be this station.
  size_t count = 0;
  for (size_t offset = 0; offset < length;) {
    if (length - offset < 22 || count == MAX_RX_MSDUS) return 0;
    const uint8_t *sub = plain + offset;
    size_t size = WPA_GET_BE16(sub + 12);
    if (size < 8 || size > length - offset - 14 || !unicastMac(sub + 6) ||
        (!(sub[0] & 1) && memcmp(sub, own, 6)) ||
        !memcmp(sub, "\xaa\xaa\x03\0\0\0", 6) ||
        (!memcmp(sub + 14, "\xaa\xaa\x03", 3) && WPA_GET_BE16(sub + 20) == 0x888e)) return 0;
    parts[count++] = (struct Msdu){sub + 14, sub + 6, size};
    offset += 14 + size;
    if (offset == length) return count;
    size_t padding = (4 - ((14 + size) & 3)) & 3;
    if (length - offset < padding + 22) return 0; // No trailing pad without a next subframe.
    offset += padding;
  }
  return 0;
}

static size_t splitReceivedData(struct WpaSession *w, const struct RxRecord *rx,
                                const uint8_t *plain, size_t length, struct Msdu *parts) {
  if (rx->bad || rx->c2h || rx->rate >= COUNT(w->rxDataRates)) return 0;
  size_t count = splitMsdu(rx->frame, plain, length, w->own, parts);
  if (count) { // One authenticated MPDU, not each A-MSDU subframe.
    w->rxDataRates[rx->rate]++; w->rxDataWidths[rx->bandwidth & 3]++;
  }
  return count;
}

static int ccmpSelftest(void) {
  // RFC 3610 packet vector 1: independently published ciphertext and tag.
  uint8_t key[16], input[31], output[31], tag[8], plain[4096];
  for (unsigned i = 0; i < 16; i++) key[i] = 0xc0 + i;
  for (unsigned i = 0; i < 31; i++) input[i] = i;
  const uint8_t nonce[] = {0,0,0,3,2,1,0,0xa0,0xa1,0xa2,0xa3,0xa4,0xa5};
  const uint8_t expected[] = {0x58,0x8c,0x97,0x9a,0x61,0xc6,0x63,0xd2,0xf0,0x66,
    0xd0,0xc2,0xc0,0xf9,0x89,0x80,0x6d,0x5f,0x6b,0x61,0xda,0xc3,0x84,
    0x17,0xe8,0xd1,0x2c,0xfd,0xf9,0x26,0xe0};
  if (ccm(true, key, nonce, input, 8, input + 8, 23, output, tag) ||
      memcmp(output, expected, 23) || memcmp(tag, expected + 23, 8) ||
      ccm(false, key, nonce, input, 8, output, 23, plain, tag) ||
      memcmp(plain, input + 8, 23)) return 1;
  tag[0] ^= 1;
  if (!ccm(false, key, nonce, input, 8, output, 23, plain, tag)) return 1;
  for (unsigned i = 0; i < 23; i++) if (plain[i]) return 1;
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36};
  struct WpaSession w = {.state=WPA_COMPLETED, .ap=&ap, .own={2,0,0,0,0,2}};
  w.keySet[4] = true; memcpy(w.keys[4], key, 16);
  uint8_t buffer[4096], aad[24], n[13];
  if (ccmpEncrypt(&w, ap.bssid, input, 31, -1, buffer) != 111 || w.txPn != 1 ||
      ccmpHeader(buffer + 40, 24, w.txPn, aad, n) != 22 ||
      memcmp(aad, "\x08\x41", 2) || memcmp(aad + 2, ap.bssid, 6) ||
      memcmp(n + 1, w.own, 6) || n[12] != 1) return 1;
  struct WpaSession qos = w;
  qos.txPn = 0;
  uint8_t qosBuffer[4096];
  for (unsigned tid = 0; tid < 8; tid++) {
    qos.txSeq[tid] = 4095;
    for (unsigned round = 0; round < 3; round++) {
      unsigned sequence = (4095 + round) & 4095;
      uint64_t pn = qos.txPn + 1;
      uint16_t prior[8]; memcpy(prior, qos.txSeq, sizeof(prior));
      if (ccmpEncrypt(&qos, ap.bssid, input, 31, tid, qosBuffer) != 113 ||
          qos.txPn != pn || qos.txSeq[tid] != ((sequence + 1) & 4095)) return 1;
      for (unsigned other = 0; other < 8; other++)
        if (other != tid && qos.txSeq[other] != prior[other]) return 1;
      const uint8_t *q = qosBuffer + 40;
      if (q[0] != 0x88 || q[1] != 0x41 || q[24] != tid || q[25] ||
          WPA_GET_LE16(q + 22) != sequence << 4 || q[26] != pn || q[29] != 0x20 ||
          WPA_GET_LE16(qosBuffer) != 73 || (WPA_GET_LE32(qosBuffer) & (1u << 31)) ||
          ((WPA_GET_LE32(qosBuffer + 4) >> 8) & 31) != tid ||
          WPA_GET_LE32(qosBuffer + 32) ||
          WPA_GET_LE32(qosBuffer + 36) != sequence << 12) return 1;
      uint16_t checksum = 0;
      for (unsigned j = 0; j < 32; j += 2) checksum ^= WPA_GET_LE16(qosBuffer + j);
      if (checksum) return 1;
      // Literal expected uplink AAD/nonce: do not reuse ccmpHeader to verify itself.
      uint8_t expectedAad[24] = {0x88,0x41,2,0,0,0,0,1,2,0,0,0,0,2,
                                2,0,0,0,0,1,0,0,0,0};
      uint8_t expectedNonce[13] = {0,2,0,0,0,0,2,0,0,0,0,0,0};
      expectedAad[22] = expectedNonce[0] = tid;
      expectedNonce[12] = pn;
      memcpy(tag, q + 65, 8);
      if (ccm(false, key, expectedNonce, expectedAad, 24, q + 34, 31, plain, tag) ||
          memcmp(plain, input, 31)) return 1;
      expectedNonce[0] ^= 1;
      if (!ccm(false, key, expectedNonce, expectedAad, 24, q + 34, 31, plain, tag)) return 1;
    }
  }
  ap.htEnabled = true;
  for (unsigned profile = 0; profile < 32; profile++) {
    unsigned mcs = (profile / 2) % 8, band = profile % 2;
    ap.htShortGi = profile >= 16;
    ap.htCapabilities = ap.htShortGi ? 0x20 : 0;
    ap.htTxMcs = mcs;
    ap.channel = band ? 36 : 1;
    for (int tid = -1; tid < 8; tid++) {
      if (ccmpEncrypt(&qos, ap.bssid, input, 31, tid, qosBuffer) !=
          (size_t)(tid < 0 ? 111 : 113)) return 1;
      unsigned rate = WPA_GET_LE32(qosBuffer + 16) & 127;
      if (rate != (unsigned)(tid < 0 ? (band ? 4 : 0) : 12 + mcs) ||
          (tid >= 0 && ((WPA_GET_LE32(qosBuffer + 4) >> 16) & 31) != (band ? 5u : 3u)) ||
          (WPA_GET_LE32(qosBuffer + 12) & 0x500) != 0x500 ||
          WPA_GET_LE32(qosBuffer + 20) != (tid >= 0 && ap.htShortGi ? 0x10u : 0u)) return 1;
      uint16_t sum = 0;
      for (unsigned j = 0; j < 32; j += 2) sum ^= WPA_GET_LE16(qosBuffer + j);
      if (sum) return 1;
    }
    const uint8_t eapol[12] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
    qos.state = WPA_4WAY_HANDSHAKE;
    uint64_t before = qos.txPn;
    if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) || qos.txPn != before ||
        ccmpEncrypt(&qos, ap.bssid, eapol, sizeof(eapol), -1, qosBuffer) != 92 ||
        (WPA_GET_LE32(qosBuffer + 16) & 127) != (band ? 4u : 0u) ||
        WPA_GET_LE32(qosBuffer + 20)) return 1;
    qos.state = WPA_COMPLETED;
  }
  struct Beacon narrowAp = ap;
  ap.ht40 = true; ap.htShortGi = false; ap.channel = 36; ap.htCapabilities = 2;
  ap.hasHt = ap.hasHtOperation = ap.hasWmm = true; ap.htMcs[0] = 255;
  memset(ap.htOperation, 0, sizeof(ap.htOperation));
  ap.htOperation[0] = 36; ap.htOperation[1] = 5;
  for (unsigned mcs = 0; mcs < 8; mcs++) {
    ap.htTxMcs = mcs;
    for (int tid = -1; tid < 8; tid++) {
      if (!ccmpEncrypt(&qos, ap.bssid, input, 31, tid, qosBuffer) ||
          WPA_GET_LE32(qosBuffer + 20) != (tid < 0 ? 0u : 0x20u) ||
          (WPA_GET_LE32(qosBuffer + 16) & 127) != (tid < 0 ? 4u : 12 + mcs)) return 1;
      uint16_t checksum = 0;
      for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(qosBuffer + i);
      if (checksum) return 1;
    }
  }
  uint64_t widePn = qos.txPn;
  ap.htOperation[1] = 0;
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) || qos.txPn != widePn) return 1;
  // Firmware rate control owns rate selection and succeeds from the highest HT MCS.
  ap.htOperation[1] = 5; ap.htFirmware = true; ap.htAdaptive = true;
  if (!ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) || qos.txPn != widePn + 1 ||
      (WPA_GET_LE32(qosBuffer + 16) & 127) != 19 || WPA_GET_LE32(qosBuffer + 20) != 0x20) return 1;
  ap.htFirmware = false; ap.htAdaptive = ap.txReports = true;
  uint8_t wideReport[9] = {3};
  struct RxRecord wideRx = {.frame=wideReport, .length=9, .c2h=true};
  for (unsigned initial = 0; initial < 8; initial++) {
    qos.rateMcs = initial; qos.rateFallback = qos.rateAcks = qos.rateWatermark = 0;
    qos.txReportCount = 2; qos.txReportPending = 6;
    if (!ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
        (WPA_GET_LE32(qosBuffer + 16) & 127) != 12 + initial ||
        WPA_GET_LE32(qosBuffer + 20) != 0x20) return 1;
    wideReport[8] = 4; wideReport[2] = 0xc0;
    observeTxReport(&qos, &wideRx);
    if (qos.rateMcs || qos.rateWatermark != 2) return 1;
    wideReport[8] = 8; wideReport[2] = 0;
    observeTxReport(&qos, &wideRx); // Old-rate ACK cannot seed the new rate's probe.
    observeTxReport(&qos, &wideRx); // Duplicate cannot either.
    if (qos.rateAcks) return 1;
    for (unsigned index = 3; index <= 6; index++) {
      qos.txReportCount = index; qos.txReportPending |= UINT64_C(1) << index;
      wideReport[8] = index << 2;
      observeTxReport(&qos, &wideRx);
    }
    if (qos.rateMcs != 1 || qos.rateWatermark != 6 ||
        !ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
        (WPA_GET_LE32(qosBuffer + 16) & 127) != 13 ||
        WPA_GET_LE32(qosBuffer + 20) != 0x20) return 1;
    uint16_t checksum = 0;
    for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(qosBuffer + i);
    if (checksum) return 1;
  }
  puts("PASS: adaptive HT40 initial rates, baseline recovery, stale/duplicate ACK isolation and width retention");
  ap = narrowAp;
  ap.htCapabilities = 0;
  uint64_t beforeSgiReject = qos.txPn;
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
      qos.txPn != beforeSgiReject) return 1;
  ap.htCapabilities = 0x20;
  ap.htFirmware = true;
  // Firmware RA owns short GI (RA_INFO SGI_EN); the descriptor keeps DATA_SHORT clear.
  if (!ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
      qos.txPn != beforeSgiReject + 1 || WPA_GET_LE32(qosBuffer + 20)) return 1;
  ap.htShortGi = false;
  for (unsigned profile = 0; profile < 12; profile++) {
    ap.channel = profile % 6 ? 32 + 4 * (profile % 6 - (profile % 6 > 1)) : 1; // 1, 36, HT40 36..48.
    ap.ht40 = profile % 6 > 1;
    if (ap.ht40) {
      ap.htCapabilities = 2; ap.hasHt = ap.hasHtOperation = ap.hasWmm = true;
      ap.htMcs[0] = 255; memset(ap.htOperation, 0, sizeof(ap.htOperation));
      ap.htOperation[0] = ap.channel; ap.htOperation[1] = ap.channel % 8 == 4 ? 5 : 7;
    }
    bool shortGi = profile >= 6;
    qos.activeProtection = profile / 6 * 3; // Protection adds RTS at 6M to HT data only.
    uint8_t command[8], expected[8] = {0x40,0,0x23,0x40,profile % 6 ? 0x30 : 0x15,0xf0,0x0f,0};
    expected[2] = (profile % 6 ? 0x25 : 0x23) | (shortGi ? 0x80 : 0); // Initial RA level1, rate ID5/3.
    expected[3] = ap.ht40 ? 0x41 : 0x40;
    if (!firmwareRaCommand(ap.channel, ap.ht40 ? 40 : 20, 0, shortGi, command) || memcmp(command, expected, 8)) return 1;
    for (int tid = -1; tid < 8; tid++) {
      bool rts = tid >= 0 && qos.activeProtection;
      if (!ccmpEncrypt(&qos, ap.bssid, input, 31, tid, qosBuffer) ||
          WPA_GET_LE32(qosBuffer + 12) != (tid < 0 ? 0x500u : rts ? 0x1000u : 0u) ||
          WPA_GET_LE32(qosBuffer + 16) >> 24 != (rts ? 4u : 0u) ||
          WPA_GET_LE32(qosBuffer + 20) != (tid >= 0 && ap.ht40 ? 0x20u : 0u) ||
          (WPA_GET_LE32(qosBuffer + 4) & 127) ||
          (WPA_GET_LE32(qosBuffer + 8) & (1u << 19))) return 1;
      uint16_t checksum = 0;
      for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(qosBuffer + i);
      if (checksum) return 1;
    }
  }
  qos.activeProtection = 0;
  uint8_t invalidCommand[8];
  if (!firmwareRaCommand(1, 40, 0, false, invalidCommand) ||
      memcmp(invalidCommand, (uint8_t[8]){0x40,0,0x21,0x41,0x15,0xf0,0x0f,0}, 8)) return 1;
  const uint8_t invalidRa[][2] = {{0,20},{14,20},{52,20},{144,20},{14,40},{52,40},{165,40},{1,80},{36,80},{36,0}};
  for (unsigned i = 0; i < COUNT(invalidRa); i++)
    if (firmwareRaCommand(invalidRa[i][0], invalidRa[i][1], 0, false, invalidCommand)) return 1;
  // VHT: rate ID 10, VHT enable, width code, MCS0..7/8/9 mask with 6M; descriptor rate ID, first rate and DATA_BW.
  const struct { uint8_t width, rates; bool sgi; uint8_t command[8]; } vhtRa[] = {
    {40,10,true,{0x40,0,0xaa,0x51,0x10,0xf0,0x3f,0}}, {80,10,false,{0x40,0,0x2a,0x52,0x10,0xf0,0x3f,0}},
    {80,9,true,{0x40,0,0xaa,0x52,0x10,0xf0,0x1f,0}}, {40,8,false,{0x40,0,0x2a,0x51,0x10,0xf0,0x0f,0}}};
  ap.channel = ap.htOperation[0] = 44; ap.htOperation[1] = 5; ap.ht40 = true; ap.htCapabilities = 2;
  ap.hasVht = ap.hasVhtOperation = true; ap.vhtRxMap = 0xffea;
  memcpy(ap.vhtOperation, (uint8_t[5]){1,42,0,0xfc,0xff}, 5);
  for (unsigned i = 0; i < COUNT(vhtRa); i++) {
    uint8_t command[8];
    if (!firmwareRaCommand(i ? 44 : 161, vhtRa[i].width, vhtRa[i].rates, vhtRa[i].sgi, command) ||
        memcmp(command, vhtRa[i].command, 8)) return 1;
    ap.vht = true; ap.vht80 = vhtRa[i].width == 80;
    for (int tid = -1; tid < 1; tid++)
      if (!ccmpEncrypt(&qos, ap.bssid, input, 31, tid, qosBuffer) ||
          (WPA_GET_LE32(qosBuffer + 4) >> 16 & 31) != (tid < 0 ? 7u : 10u) ||
          (WPA_GET_LE32(qosBuffer + 16) & 127) != (tid < 0 ? 4u : 53u) || // Highest VHT rate, MCS9.
          WPA_GET_LE32(qosBuffer + 20) != (tid < 0 ? 0u : ap.vht80 ? 0x40u : 0x20u)) return 1;
  }
  if (firmwareRaCommand(44, 20, 10, false, invalidCommand) || firmwareRaCommand(1, 40, 10, false, invalidCommand) ||
      firmwareRaCommand(165, 80, 10, false, invalidCommand) || firmwareRaCommand(58, 80, 10, false, invalidCommand) ||
      firmwareRaCommand(44, 80, 7, false, invalidCommand) || firmwareRaCommand(44, 80, 11, false, invalidCommand)) return 1;
  ap.vht80 = true; ap.vhtOperation[1] = 155; // The AP's 80 MHz block is no longer ours.
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer)) return 1;
  ap.vhtOperation[1] = 42; ap.htFirmware = false; // Fixed VHT MCS0..9 now works.
  ap.htShortGi = true; ap.vhtCapabilities = 0x20; // SGI80 at 80 MHz.
  for (unsigned mcs = 7; mcs < 10; mcs++) {
    ap.htTxMcs = mcs;
    if (!ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
        (WPA_GET_LE32(qosBuffer + 4) >> 16 & 31) != 10u ||
        (WPA_GET_LE32(qosBuffer + 16) & 127) != 44u + mcs ||
        WPA_GET_LE32(qosBuffer + 20) != 0x50u) return 1; // DATA_BW=80 and DATA_SHORT.
  }
  ap.vhtCapabilities = 0;
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer)) return 1; // SGI80 needs the AP bit.
  ap.vhtCapabilities = 0x20;
  ap.vht = ap.vht80 = ap.ht40 = false; ap.htShortGi = false; ap.htCapabilities = 2;
  puts("PASS: VHT RA rate ID/width/MCS mask, descriptor rate ID and bandwidth, channel and fixed-rate refusal");
  puts("PASS: firmware RA literal HT mask, band IDs, short GI, HT40 primaries, protection RTS, legacy EAPOL and checksum");
  ap.htTxMcs = 8;
  uint64_t invalidMcsPn = qos.txPn;
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) || qos.txPn != invalidMcsPn) return 1;
  ap.htTxMcs = 0;
  ap.htAdaptive = ap.txReports = true;
  qos.rateMcs = qos.rateFallback = qos.rateAcks = qos.rateWatermark = 0;
  qos.txReportCount = 9; qos.txReportPending = 0x3fe; // Tokens1..9 issued at one rate.
  uint8_t adaptiveReport[9] = {3};
  struct RxRecord adaptiveRx = {.frame=adaptiveReport, .length=9, .c2h=true};
  for (unsigned index = 1; index <= 4; index++) {
    adaptiveReport[8] = index << 2;
    observeTxReport(&qos, &adaptiveRx);
    unsigned expectedMcs = index == 4 ? 1 : 0;
    if (qos.rateMcs != expectedMcs ||
        ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) != 113 ||
        (WPA_GET_LE32(qosBuffer + 16) & 127) != 12 + expectedMcs) return 1;
  }
  if (qos.rateWatermark != 9) return 1;
  for (unsigned index = 5; index <= 9; index++) {
    adaptiveReport[8] = index << 2; adaptiveReport[2] = 0xc0;
    observeTxReport(&qos, &adaptiveRx); // Delayed old-rate failures must not lower MCS1.
    observeTxReport(&qos, &adaptiveRx); // Nor duplicates.
    if (qos.rateMcs != 1 || qos.rateAcks) return 1;
  }
  if (qos.txReportPending) return 1;
  for (unsigned index = 10; index <= 13; index++) {
    qos.txReportCount = index; qos.txReportPending |= UINT64_C(1) << index;
    adaptiveReport[8] = index << 2; adaptiveReport[2] = 0;
    observeTxReport(&qos, &adaptiveRx);
  }
  if (qos.rateMcs != 2 || qos.rateFallback != 1 || qos.rateWatermark != 13) return 1;
  for (unsigned index = 14; index <= 15; index++) {
    qos.txReportCount = index; qos.txReportPending |= UINT64_C(1) << index;
    adaptiveReport[8] = index << 2; adaptiveReport[2] = 0xc0;
    observeTxReport(&qos, &adaptiveRx);
    if (qos.rateMcs != 15 - index || qos.rateAcks) return 1;
  }
  qos.rateMcs = 7; qos.rateAcks = 3; qos.txReportCount = 16;
  qos.txReportPending = UINT64_C(1) << 16;
  adaptiveReport[8] = 64; adaptiveReport[2] = 0;
  observeTxReport(&qos, &adaptiveRx);
  if (qos.rateMcs != 7 || qos.rateAcks) return 1;
  qos.state = WPA_DISCONNECTED; qos.txReportCount = 17;
  qos.txReportPending = UINT64_C(1) << 17;
  adaptiveReport[8] = 68; adaptiveReport[2] = 0xc0;
  observeTxReport(&qos, &adaptiveRx);
  if (qos.rateMcs != 7) return 1;
  qos.state = WPA_COMPLETED; qos.rateMcs = 8;
  invalidMcsPn = qos.txPn;
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) || qos.txPn != invalidMcsPn) return 1;
  ap.htAdaptive = ap.txReports = false;
  puts("PASS: adaptive HT probe/fallback, old-rate/duplicate feedback, bounds and actual descriptor selection");
  ap.htEnabled = false; ap.channel = 36;
  puts("PASS: HT20 MCS0..7 long/short GI both-band/TID descriptors, peer guards, checksum and legacy EAPOL");
  uint64_t savedPn = qos.txPn;
  const int invalidTids[] = {-2,8,15,16,255};
  for (unsigned i = 0; i < COUNT(invalidTids); i++)
    if (ccmpEncrypt(&qos, ap.bssid, input, 31, invalidTids[i], qosBuffer) ||
        qos.txPn != savedPn) return 1;
  uint8_t largePayload[4001] = {0};
  if (ccmpEncrypt(&qos, ap.bssid, largePayload, 0, 0, qosBuffer) ||
      ccmpEncrypt(&qos, ap.bssid, largePayload, 4001, 0, qosBuffer) ||
      qos.txPn != savedPn ||
      ccmpEncrypt(&qos, ap.bssid, largePayload, 4000, 0, qosBuffer) != 4082) return 1;
  uint8_t qosEapol[12] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  savedPn = qos.txPn;
  if (ccmpEncrypt(&qos, ap.bssid, qosEapol, sizeof(qosEapol), 0, qosBuffer) ||
      qos.txPn != savedPn) return 1;
  qos.txPn = UINT64_C(0xffffffffffff);
  if (ccmpEncrypt(&qos, ap.bssid, input, 31, 0, qosBuffer) ||
      qos.txPn != UINT64_C(0xffffffffffff)) return 1;
  puts("PASS: QoS TX literal crypto framing, per-priority sequences/wrap, descriptor and PN bounds");
  // Turn the fixture into an AP downlink and authenticate it using the same
  // standard framing helper; RFC vector above independently checks the cipher.
  uint8_t *f = buffer + 40;
  f[1] = 0x42; memcpy(f + 4, w.own, 6); memcpy(f + 10, ap.bssid, 6);
  size_t a = ccmpHeader(f, 24, 1, aad, n);
  if (ccm(true, key, n, aad, a, input, 31, f + 32, f + 63)) return 1;
  f[63] ^= 1;
  if (ccmpDecrypt(&w, f, 75, plain) || w.rxPn[4][16]) return 1;
  f[63] ^= 1;
  if (ccmpDecrypt(&w, f, 75, plain) != 31 || memcmp(plain, input, 31) ||
      w.rxPn[4][16] != 1 || ccmpDecrypt(&w, f, 75, plain)) return 1;
  // Group RSC applies to every TID and duplicate key installation cannot reset
  // either receive counters or a live pairwise transmit packet number.
  const uint8_t broadcast[6] = {255,255,255,255,255,255}, rsc[6] = {5,0,0,0,0,0};
  if (wpaKey(&w, -1, WPA_ALG_CCMP, broadcast, 1, 0, rsc, 6, key, 16,
               KEY_FLAG_GROUP_RX)) return 1;
  w.txPn = 9;
  if (wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, rsc, 6, key, 16,
               KEY_FLAG_PAIRWISE_RX_TX) || w.txPn != 9 || w.rxPn[4][16] != 1) return 1;
  f[0] = 0x88; memcpy(f + 4, broadcast, 6);
  memset(f + 24, 0, 10); f[24] = 3; f[26] = 6; f[29] = 0x60;
  a = ccmpHeader(f, 26, 6, aad, n);
  if (a != 24 || aad[22] != 3 || n[0] != 3 || n[12] != 6 ||
      ccm(true, key, n, aad, a, input, 31, f + 34, f + 65) ||
      ccmpDecrypt(&w, f, 77, plain) != 31 || w.rxPn[1][3] != 6 || w.rxPn[1][2] != 5 ||
      wpaKey(&w, -1, WPA_ALG_CCMP, broadcast, 1, 0, rsc, 6, key, 16,
               KEY_FLAG_GROUP_RX) || w.rxPn[1][3] != 6 || ccmpDecrypt(&w, f, 77, plain)) return 1;
  // Fragments, wrong transmitter, reserved CCMP bits, unknown key.
  const unsigned invalidOffsets[] = {22, 10, 28, 29};
  const uint8_t invalidMasks[] = {1, 1, 1, 0x40};
  w.rxPn[1][3] = 0;
  for (unsigned i = 0; i < COUNT(invalidOffsets); i++) {
    f[invalidOffsets[i]] ^= invalidMasks[i];
    if (ccmpDecrypt(&w, f, 77, plain)) return 1;
    f[invalidOffsets[i]] ^= invalidMasks[i];
  }
  uint8_t ht[81] = {0x88, 0xc2}; // QoS + HT Control, 31-byte encrypted payload.
  memcpy(ht + 4, w.own, 6); memcpy(ht + 10, ap.bssid, 6); memcpy(ht + 16, ap.bssid, 6);
  ht[24] = 7; ht[26] = 0x12; ht[27] = 0x34; ht[28] = 0x56; ht[29] = 0x78;
  ht[30] = 7; ht[33] = 0x20;
  // Independent expected AAD/nonce: HT Control and QoS Order are not authenticated.
  const uint8_t htAad[24] = {0x88,0x42,2,0,0,0,0,2,2,0,0,0,0,1,2,0,0,0,0,1,0,0,7,0};
  const uint8_t htNonce[13] = {7,2,0,0,0,0,1,0,0,0,0,0,7};
  if (ccmpHeader(ht, 30, 7, aad, n) != 24 || memcmp(aad, htAad, 24) ||
      memcmp(n, htNonce, 13) ||
      ccm(true, key, htNonce, htAad, 24, input, 31, ht + 38, ht + 69)) return 1;
  ht[69] ^= 1;
  if (ccmpDecrypt(&w, ht, sizeof(ht), plain) || w.rxPn[4][7]) return 1;
  ht[69] ^= 1;
  if (ccmpDecrypt(&w, ht, sizeof(ht), plain) != 31 || memcmp(plain, input, 31) ||
      w.rxPn[4][7] != 7 || ccmpDecrypt(&w, ht, sizeof(ht), plain)) return 1;
  ht[26] ^= 1; w.rxPn[4][7] = 0;
  if (ccmpDecrypt(&w, ht, sizeof(ht), plain) != 31) return 1;
  for (size_t length = 0; length < sizeof(ht); length++) {
    w.rxPn[4][7] = 0;
    if (ccmpDecrypt(&w, ht, length, plain) || w.rxPn[4][7]) return 1;
  }
  ht[24] = 8;
  if (ccmpDecrypt(&w, ht, sizeof(ht), plain) || w.rxPn[4][8]) return 1;
  ht[0] = 8;
  if (dataHeaderLength(ht, sizeof(ht))) return 1;
  w.txPn = UINT64_C(0xffffffffffff);
  if (ccmpEncrypt(&w, ap.bssid, input, 31, -1, buffer)) return 1;
  for (size_t i = 0; i < 77; i++) (void)ccmpDecrypt(&w, f, i, plain);
  uint8_t eapol[48] = {0x88,2};
  memcpy(eapol + 4, w.own, 6); memcpy(eapol + 10, ap.bssid, 6);
  memcpy(eapol + 16, ap.bssid, 6);
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  memcpy(eapol + 26, snap, 8);
  const uint8_t *payload = NULL;
  if (eapolPayload(eapol, sizeof(eapol), w.own, ap.bssid, &payload) != 10 ||
      payload != eapol + 34) return 1;
  eapol[1] |= 0x40;
  if (eapolPayload(eapol, sizeof(eapol), w.own, ap.bssid, &payload)) return 1;
  eapol[1] = 2; eapol[24] = 0x80;
  if (eapolPayload(eapol, sizeof(eapol), w.own, ap.bssid, &payload)) return 1;
  uint8_t htEapol[52];
  memcpy(htEapol, eapol, 26);
  htEapol[1] = 0x82; htEapol[24] = 3;
  memset(htEapol + 26, 0xab, 4);
  memcpy(htEapol + 30, eapol + 26, 22);
  if (eapolPayload(htEapol, sizeof(htEapol), w.own, ap.bssid, &payload) != 10 ||
      payload != htEapol + 38) return 1;
  for (size_t length = 0; length < 42; length++)
    if (eapolPayload(htEapol, length, w.own, ap.bssid, &payload)) return 1;
  htEapol[24] |= 0x80;
  if (eapolPayload(htEapol, sizeof(htEapol), w.own, ap.bssid, &payload)) return 1;
  puts("PASS: QoS HT Control framing, explicit CCMP AAD/nonce, MIC, replay, TID and EAPOL offsets");
  struct Msdu parts[MAX_RX_MSDUS];
  uint8_t aggregate[64] = {0}, outer[128] = {0x88,0x42};
  memcpy(outer + 4, w.own, 6); memcpy(outer + 10, ap.bssid, 6);
  memcpy(outer + 16, ap.bssid, 6); outer[24] = 0x84;
  memcpy(aggregate, w.own, 6); memcpy(aggregate + 6, ap.bssid, 6);
  WPA_PUT_BE16(aggregate + 12, 9);
  memcpy(aggregate + 14, "\xaa\xaa\x03\0\0\0\x08\0\x31", 9);
  memcpy(aggregate + 24, broadcast, 6); memcpy(aggregate + 30, ap.bssid, 6);
  aggregate[35] = 3; WPA_PUT_BE16(aggregate + 36, 8);
  memcpy(aggregate + 38, "\xaa\xaa\x03\0\0\0\x08\x06", 8);
  if (splitMsdu(outer, aggregate, 46, w.own, parts) != 2 ||
      parts[0].length != 9 || parts[1].length != 8 ||
      parts[0].data != aggregate + 14 || parts[1].source != aggregate + 30 ||
      parts[1].source[5] != 3) return 1;
  for (size_t length = 0; length < 46; length++)
    if (length != 23 && splitMsdu(outer, aggregate, length, w.own, parts)) return 1;
  if (splitMsdu(outer, aggregate, 47, w.own, parts) ||
      splitMsdu(outer, aggregate, 4097, w.own, parts)) return 1;
  const unsigned badAggregateOffsets[] = {0,6,36,44};
  const uint8_t badAggregateValues[] = {4,1,0xff,0x88};
  for (unsigned i = 0; i < COUNT(badAggregateOffsets); i++) {
    unsigned offset = badAggregateOffsets[i]; uint8_t old = aggregate[offset];
    aggregate[offset] = badAggregateValues[i];
    if (i == 3) aggregate[45] = 0x8e;
    if (splitMsdu(outer, aggregate, 46, w.own, parts)) return 1;
    aggregate[offset] = old; aggregate[45] = 6;
  }
  uint8_t disguised[46]; memcpy(disguised, aggregate, 46);
  memcpy(disguised, "\xaa\xaa\x03\0\0\0", 6);
  if (splitMsdu(outer, disguised, 46, w.own, parts)) return 1;
  uint8_t disguisedHeader[26]; memcpy(disguisedHeader, outer, 26);
  memcpy(disguisedHeader + 4, disguised, 6);
  // Exercise the RFC1042 guard independently of destination-address filtering.
  if (splitMsdu(disguisedHeader, disguised, 46, disguised, parts)) return 1;
  uint8_t dense[4096] = {0};
  for (unsigned i = 0; i < 170; i++) {
    memcpy(dense + i * 24, w.own, 6); memcpy(dense + i * 24 + 6, ap.bssid, 6);
    WPA_PUT_BE16(dense + i * 24 + 12, 8);
    memcpy(dense + i * 24 + 14, aggregate + 14, 8);
  }
  if (splitMsdu(outer, dense, 4078, w.own, parts) != 170 ||
      splitMsdu(outer, dense, sizeof(dense), w.own, parts)) return 1;
  outer[26] = 17; outer[29] = 0x20;
  a = ccmpHeader(outer, 26, 17, aad, n);
  if (a != 24 || aad[22] != 4 ||
      ccm(true, key, n, aad, a, aggregate, 46, outer + 34, outer + 80)) return 1;
  outer[80] ^= 1;
  if (ccmpDecrypt(&w, outer, 92, plain) || w.rxPn[4][4]) return 1;
  outer[80] ^= 1;
  size_t aggregateLength = ccmpDecrypt(&w, outer, 92, plain);
  if (aggregateLength != 46 || splitMsdu(outer, plain, aggregateLength, w.own, parts) != 2 ||
      w.rxPn[4][4] != 17 || ccmpDecrypt(&w, outer, 92, plain)) return 1;
  w.rxPn[4][4] = 0; w.lastLinkMs = monotonicMs();
  aggregateLength = receiveWpa(&w, outer, 92, plain);
  struct RxRecord aggregateRx = {.frame=outer, .length=92, .rate=12};
  if (aggregateLength != 46 || splitReceivedData(&w, &aggregateRx, plain, aggregateLength, parts) != 2 ||
      w.rxDataRates[12] != 1 ||
      w.received || receiveWpa(&w, outer, 92, plain)) return 1;
  if (splitReceivedData(&w, &aggregateRx, aggregate, 47, parts) || w.rxDataRates[12] != 1) return 1;
  outer[24] &= ~0x80;
  if (splitMsdu(outer, aggregate + 14, 9, w.own, parts) != 1 ||
      parts[0].data != aggregate + 14 || parts[0].source != outer + 16) return 1;
  outer[1] = 0x40; // Direct TDLS (ToDS=0, FromDS=0): source is A2/TA (frame+10).
  if (splitMsdu(outer, aggregate + 14, 9, w.own, parts) != 1 ||
      parts[0].source != outer + 10) return 1;
  outer[1] = 0x42;
  puts("PASS: authenticated A-MSDU split, full validation, source identity, injection rejection and replay");
  eapol[24] = 0; eapol[4] ^= 1;
  if (eapolPayload(eapol, sizeof(eapol), w.own, ap.bssid, &payload)) return 1;
  for (size_t i = 0; i < 38; i++)
    if (eapolPayload(eapol, i, w.own, ap.bssid, &payload)) return 1;
  forced_memzero(&w, sizeof(w));
  puts("PASS: CCMP published vector, framing, MIC rejection, replay and PN exhaustion");
  return 0;
}

// VHT80 + short GI + A-MSDU coverage for the throughput path.
static int throughputSelftest(void) {
  const uint8_t own[6] = {2,0,0,0,0,2}, peer[6] = {2,0,0,0,0,1}, peer2[6] = {2,0,0,0,0,9};
  uint8_t key[16];
  for (unsigned i = 0; i < 16; i++) key[i] = (uint8_t)(0x40 + i);
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=36, .ssid="vht", .ssidLength=3,
    .hasWmm=true, .hasHt=true, .hasHtOperation=true, .hasVht=true, .hasVhtOperation=true,
    .htCapabilities=0x62, .htMcs={255}, .htOperation={36,5}, .ht40=true,
    .vhtCapabilities=0x01800120, .vhtRxMap=0xfffe, .vhtOperation={1,42,0,0xfc,0xff},
    .rates={12}, .rateCount=1, .open=true, .capability=1,
    .vht=true, .vht80=true, .qosEnabled=true, .htEnabled=true, .htFirmware=true};
  // Real-world Basic VHT-MCS/NSS maps: only the 1SS field matters; 0x0002/0x0000 must keep VHT80.
  const uint16_t vhtBasic[] = {0xfffc, 0xfffe, 0x0002, 0x0000, 0x000a, 0xff00, 0xfff0};
  for (unsigned i = 0; i < COUNT(vhtBasic); i++) {
    ap.vhtOperation[3] = (uint8_t)vhtBasic[i]; ap.vhtOperation[4] = (uint8_t)(vhtBasic[i] >> 8);
    if (!htTarget(&ap, false)) return 1;
  }
  ap.vhtOperation[3] = 0xff; ap.vhtOperation[4] = 0xff; // 1SS = not supported: refuse VHT.
  if (htTarget(&ap, false)) return 1;
  ap.vhtOperation[3] = 0xff; ap.vhtOperation[4] = 0x00; // 0x00ff: 1SS = not supported.
  if (htTarget(&ap, false)) return 1;
  ap.vhtOperation[3] = 0xfc; ap.vhtOperation[4] = 0xff;
  // STBC beacon (0x0100) and L-SIG TXOP (0x0200) are harmless; dual beacon/CTS and PCO still refuse.
  if (!htTarget(&ap, false) || !htTarget(&ap, true)) return 1;
  ap.htOperation[5] = 0x01;
  if (!htTarget(&ap, false)) return 1;
  ap.htOperation[5] = 0x02;
  if (!htTarget(&ap, false)) return 1;
  ap.htOperation[5] = 0x04; // PCO active (bit 10).
  if (htTarget(&ap, false)) return 1;
  ap.htOperation[5] = 0;
  ap.htOperation[4] = 0x40; // Dual beacon (bit 6).
  if (htTarget(&ap, false)) return 1;
  ap.htOperation[4] = 0;
  // HT40 short GI needs the AP's SGI40 bit (HT40-only AP); VHT80 needs VHT SGI80.
  struct Beacon ht40ap = ap;
  ht40ap.vht = ht40ap.vht80 = false;
  ht40ap.htCapabilities = 0x22; // 40 MHz + SGI20, no SGI40.
  if (htTarget(&ht40ap, true)) return 1;
  ht40ap.htCapabilities = 0x42; // 40 MHz + SGI40.
  if (!htTarget(&ht40ap, true)) return 1;
  ap.vhtCapabilities = 0x01800100; // No SGI80.
  if (htTarget(&ap, true)) return 1;
  ap.vhtCapabilities = 0x01800120;
  if (!htTarget(&ap, true)) return 1;
  // Association request advertises 1SS RX STBC, SGI80, MCS0..9 and keeps exponent 3 / 3895-byte MPDU.
  htTest = qosTest = true; htSgiTest = false;
  bool savedOpenMode = secCfg.openMode; secCfg.openMode = true;
  uint8_t frame[512];
  size_t frameLength = managementFrame(frame, &ap, own, 0);
  secCfg.openMode = savedOpenMode; htTest = qosTest = false;
  struct ieee802_11_elems elems;
  if (frameLength != 40 + 28 + 5 + 3 + 9 + 28 + 14 ||
      ieee802_11_parse_elems(frame + 40 + 28, frameLength - 40 - 28, &elems, 0) == ParseFailed ||
      !elems.ht_capabilities || !elems.vht_capabilities) return 1; // An association request carries no HT/VHT Operation IE.
  struct Beacon offered = {.channel=36};
  if (decodeHt(45, elems.ht_capabilities, 26, &offered) || decodeHt(191, elems.vht_capabilities, 12, &offered) ||
      decodeHt(192, (const uint8_t[5]){1,42,0,0xfc,0xff}, 5, &offered)) return 1;
  if ((offered.htCapabilities & 0x100) != 0x100 || offered.vhtCapabilities != 0x01800120u ||
      WPA_GET_LE16(elems.vht_capabilities + 4) != 0xfffe ||
      WPA_GET_LE16(elems.vht_capabilities + 8) != 0xfffe ||
      WPA_GET_LE16(elems.vht_capabilities + 6) != 390 || WPA_GET_LE16(elems.vht_capabilities + 10) != 390 ||
      vhtRates(&offered) != 10 || WPA_GET_LE16(elems.ht_capabilities) != 0x016e) return 1;
  // VHT80 CCMP: fixed MCS8/9, adaptive MCS9, DATA_BW=80, short GI, literal AAD/nonce and MIC check.
  uint8_t input[40], tx[4096], decrypted[64], aad[24] = {0x88,0x41}, nonce[13] = {0}, tag[8];
  for (unsigned i = 0; i < sizeof(input); i++) input[i] = (uint8_t)(0x30 + i);
  memcpy(aad + 2, ap.bssid, 6); memcpy(aad + 8, own, 6); memcpy(aad + 14, peer, 6);
  memcpy(nonce + 1, own, 6);
  struct WpaSession w = {.state=WPA_COMPLETED, .ap=&ap, .own={2,0,0,0,0,2}};
  memcpy(w.keys[4], key, 16); w.keySet[4] = true;
  ap.htFirmware = false; ap.htShortGi = true; // Fixed/adaptive host rate control.
  for (unsigned mcs = 7; mcs < 10; mcs++) {
    ap.htTxMcs = (uint8_t)mcs;
    if (ccmpEncrypt(&w, peer, input, 31, 0, tx) != 40 + 26 + 16 + 31 ||
        (WPA_GET_LE32(tx + 4) >> 16 & 31) != 10 || (WPA_GET_LE32(tx + 16) & 127) != 44 + mcs ||
        WPA_GET_LE32(tx + 20) != 0x50 || tx[40] != 0x88 || tx[64] != 0 || tx[65] != 0) return 1;
    nonce[12] = (uint8_t)w.txPn;
    memcpy(tag, tx + 40 + 26 + 8 + 31, 8);
    if (ccm(false, key, nonce, aad, 24, tx + 40 + 26 + 8, 31, decrypted, tag) ||
        memcmp(decrypted, input, 31)) return 1;
    tag[0] ^= 1;
    if (!ccm(false, key, nonce, aad, 24, tx + 40 + 26 + 8, 31, decrypted, tag)) return 1;
  }
  ap.htAdaptive = ap.txReports = true; w.rateMcs = 8;
  if (!ccmpEncrypt(&w, peer, input, 31, 0, tx) || (WPA_GET_LE32(tx + 16) & 127) != 52 ||
      WPA_GET_LE32(tx + 20) != 0x50) return 1;
  // Four ACKs probe MCS8 -> 9 and stop at 9; a failure drops back.
  uint8_t report[9] = {3};
  struct RxRecord reportRx = {.frame=report, .length=9, .c2h=true};
  w.rateAcks = w.rateFallback = w.rateWatermark = 0; w.txReportCount = 1;
  for (unsigned index = 1; index <= 4; index++) {
    w.txReportCount = index; w.txReportPending = UINT64_C(1) << index; report[8] = (uint8_t)(index << 2);
    observeTxReport(&w, &reportRx);
  }
  if (w.rateMcs != 9 || !ccmpEncrypt(&w, peer, input, 31, 0, tx) || (WPA_GET_LE32(tx + 16) & 127) != 53) return 1;
  w.txReportCount = 5; w.txReportPending = UINT64_C(1) << 5; report[8] = 5 << 2; report[2] = 0xc0;
  observeTxReport(&w, &reportRx);
  if (w.rateMcs != 8 || !ccmpEncrypt(&w, peer, input, 31, 0, tx) || (WPA_GET_LE32(tx + 16) & 127) != 52) return 1;
  w.txReportCount = 6; w.txReportPending = UINT64_C(1) << 6; report[8] = 6 << 2;
  observeTxReport(&w, &reportRx);
  if (w.rateMcs || w.rateFallback || !ccmpEncrypt(&w, peer, input, 31, 0, tx) ||
      (WPA_GET_LE32(tx + 16) & 127) != 44) return 1; // Repeated loss falls back to MCS0.
  ap.htAdaptive = ap.txReports = false; ap.htTxMcs = 7; ap.htShortGi = false;
  // Beacon HT protection adds RTS at 6M to VHT QoS frames too.
  w.activeProtection = 1;
  if (!ccmpEncrypt(&w, peer, input, 31, 0, tx) || !(WPA_GET_LE32(tx + 12) & 1u << 12) ||
      (WPA_GET_LE32(tx + 16) >> 24) != 4 || (WPA_GET_LE32(tx + 20) & 1u << 12)) return 1;
  w.activeProtection = 0;
  // Hardware AES offload frames the same VHT80 MPDU without the 8-byte MIC.
  w.hwCryptoActive = true;
  if (ccmpEncrypt(&w, peer, input, 31, 0, tx) != 40 + 26 + 8 + 31 ||
      ((WPA_GET_LE32(tx + 4) >> 22) & 3) != 3 || memcmp(tx + 74, input, 31) ||
      (WPA_GET_LE32(tx + 16) & 127) != 51 || WPA_GET_LE32(tx + 20) != 0x40) return 1;
  w.hwCryptoActive = false;
  // A-MSDU: DA[6] SA[6] length BE[2] MSDU, padded to 4 bytes between subframes, never after the last.
  ap.htFirmware = true;
  struct WpaSession q = {.state=WPA_COMPLETED, .ap=&ap, .own={2,0,0,0,0,2}, .txBa={.pairs=4}};
  memcpy(q.keys[4], key, 16); q.keySet[4] = true;
  const uint8_t s1[9] = {0xaa,0xaa,3,0,0,0,8,0,0x11};
  const uint8_t s2[10] = {0xaa,0xaa,3,0,0,0,8,0,0x21,0x22};
  const uint8_t s2b[9] = {0xaa,0xaa,3,0,0,0,0x86,0xdd,0x31};
  const uint8_t s3[13] = {0xaa,0xaa,3,0,0,0,8,0,0x41,0x42,0x43,0x44,0x45};
  struct TxPending pending = {0};
  if (!amsduAppend(&pending, &q, peer, s1, sizeof(s1)) || pending.count != 1 || pending.length != 23 ||
      memcmp(pending.plain, peer, 6) || memcmp(pending.plain + 6, q.own, 6) ||
      WPA_GET_BE16(pending.plain + 12) != 9 || pending.plain[22] != 0x11) return 1;
  if (ccmpEncryptAmsdu(&q, &pending, tx)) return 1; // One subframe stays a plain QoS MPDU.
  if (!amsduAppend(&pending, &q, peer, s2, sizeof(s2)) || pending.count != 2 || pending.length != 48 ||
      pending.plain[23] != 0 || WPA_GET_BE16(pending.plain + 24 + 12) != 10 ||
      pending.plain[47] != 0x22) return 1; // Byte 23 is the only pad; byte 47 is payload, not trailing pad.
  uint8_t amsduFrame[4096], amsduPlain[4096];
  if (ccmpEncryptAmsdu(&q, &pending, amsduFrame) != 40 + 26 + 16 + 48 || q.txSeq[0] != 1 ||
      amsduFrame[40 + 24] != 0x80 || (WPA_GET_LE32(amsduFrame + 4) >> 16 & 31) != 10 ||
      WPA_GET_LE32(amsduFrame + 8) != 0x1000 || WPA_GET_LE32(amsduFrame + 12) != 0x00081000 ||
      WPA_GET_LE32(amsduFrame + 16) != 0x04001f35 || WPA_GET_LE32(amsduFrame + 20) != 0x40) return 1;
  memset(aad, 0, sizeof(aad)); aad[0] = 0x88; aad[1] = 0x41;
  memcpy(aad + 2, ap.bssid, 6); memcpy(aad + 8, own, 6); memcpy(aad + 14, peer, 6);
  nonce[0] = 0; memcpy(nonce + 1, own, 6); nonce[12] = (uint8_t)q.txPn; // A-MSDU Present bit is not authenticated.
  memcpy(tag, amsduFrame + 40 + 26 + 8 + 48, 8);
  if (ccm(false, key, nonce, aad, 24, amsduFrame + 40 + 26 + 8, 48, decrypted, tag) ||
      memcmp(decrypted, pending.plain, 48)) return 1;
  // Hardware AES CAM offload also carries A-MSDU with QoS bit 7, single PN/seq, and no 8B MIC.
  q.hwCryptoActive = true;
  uint64_t hwPnBefore = q.txPn; uint16_t hwSeqBefore = q.txSeq[0];
  if (ccmpEncryptAmsdu(&q, &pending, amsduFrame) != 40 + 26 + 8 + 48 ||
      q.txPn != hwPnBefore + 1 || q.txSeq[0] != hwSeqBefore + 1 ||
      amsduFrame[40 + 24] != 0x80 || ((WPA_GET_LE32(amsduFrame + 4) >> 22) & 3) != 3 ||
      amsduFrame[40 + 26] != (uint8_t)q.txPn || amsduFrame[40 + 29] != 0x20 ||
      memcmp(amsduFrame + 40 + 26 + 8, pending.plain, 48)) return 1;
  q.hwCryptoActive = false;
  forced_memzero(&pending, sizeof(pending));
  // Three subframes: pads after both the first and second, none after the third.
  if (!amsduAppend(&pending, &q, peer, s1, sizeof(s1)) || !amsduAppend(&pending, &q, peer, s2b, sizeof(s2b)) ||
      !amsduAppend(&pending, &q, peer, s3, sizeof(s3)) || pending.count != 3 || pending.length != 75 ||
      pending.plain[23] != 0 || WPA_GET_BE16(pending.plain + 24 + 12) != 9 ||
      pending.plain[47] != 0 || WPA_GET_BE16(pending.plain + 48 + 12) != 13 || pending.plain[74] != 0x45) return 1;
  if (ccmpEncryptAmsdu(&q, &pending, amsduFrame) != 40 + 26 + 16 + 75 || q.txSeq[0] != 3) return 1;
  // Downlink split: DA is this station, SA is the AP; ciphertext authenticates and splits exactly.
  memcpy(amsduPlain, pending.plain, 75);
  for (unsigned i = 0; i < 3; i++) {
    size_t offset = i == 0 ? 0 : i == 1 ? 24 : 48;
    memcpy(amsduPlain + offset, own, 6); memcpy(amsduPlain + offset + 6, ap.bssid, 6);
  }
  uint8_t outer[160] = {0x88,0x42}, rxPlain[4096];
  memcpy(outer + 4, own, 6); memcpy(outer + 10, ap.bssid, 6); memcpy(outer + 16, ap.bssid, 6);
  outer[24] = 0x80; outer[26] = 6; outer[29] = 0x20;
  uint8_t downAad[24] = {0x88,0x42}, downNonce[13] = {0};
  memcpy(downAad + 2, own, 6); memcpy(downAad + 8, ap.bssid, 6); memcpy(downAad + 14, ap.bssid, 6);
  memcpy(downNonce + 1, ap.bssid, 6); downNonce[12] = 6;
  if (ccm(true, key, downNonce, downAad, 24, amsduPlain, 75, outer + 34, outer + 34 + 75)) return 1;
  struct Msdu parts[MAX_RX_MSDUS];
  if (ccmpDecrypt(&q, outer, 26 + 8 + 75 + 8 + 4, rxPlain) != 75 ||
      splitMsdu(outer, rxPlain, 75, q.own, parts) != 3 ||
      parts[0].length != 9 || parts[0].data != rxPlain + 14 || parts[0].source != rxPlain + 6 ||
      parts[1].length != 9 || parts[1].data != rxPlain + 24 + 14 || parts[1].source != rxPlain + 24 + 6 ||
      parts[2].length != 13 || parts[2].data != rxPlain + 48 + 14 || parts[2].source != rxPlain + 48 + 6 ||
      memcmp(parts[0].data, s1, 9) || memcmp(parts[1].data, s2b, 9) || memcmp(parts[2].data, s3, 13) ||
      splitMsdu(outer, rxPlain, 76, q.own, parts)) return 1; // Trailing pad or extra byte is refused.
  forced_memzero(&pending, sizeof(pending));
  // Eligibility: multicast/broadcast, EAPOL, short/oversize subframes, 2.4 GHz, host rates and no BA refuse.
  const uint8_t mcast[6] = {1,0,0x5e,0,0,0xfb}, bcast[6] = {255,255,255,255,255,255};
  const uint8_t eapol[12] = {0xaa,0xaa,3,0,0,0,0x88,0x8e,1,3,0,0}, tiny[7] = {1,2,3,4,5,6,7};
  uint8_t full[AMSDU_MAX_SUBFRAME] = {0}, big[AMSDU_MAX_SUBFRAME + 1] = {0};
  struct Beacon two = ap; two.channel = 6; two.vht = two.vht80 = two.ht40 = false;
  struct Beacon host = ap; host.htFirmware = false;
  struct WpaSession noBa = q, low = q, slow = q;
  noBa.txBa.pairs = 0; low.ap = &two; slow.ap = &host;
  if (amsduAppend(&pending, &q, mcast, s1, sizeof(s1)) || amsduAppend(&pending, &q, bcast, s1, sizeof(s1)) ||
      amsduAppend(&pending, &q, peer, eapol, sizeof(eapol)) || amsduAppend(&pending, &q, peer, tiny, sizeof(tiny)) ||
      amsduAppend(&pending, &q, peer, big, sizeof(big)) || amsduAppend(&pending, &noBa, peer, s1, sizeof(s1)) ||
      amsduAppend(&pending, &low, peer, s1, sizeof(s1)) || amsduAppend(&pending, &slow, peer, s1, sizeof(s1)) ||
      pending.count) return 1;
  // 3800-byte plaintext cap and one destination per group.
  if (!amsduAppend(&pending, &q, peer, full, sizeof(full)) || !amsduAppend(&pending, &q, peer, full, sizeof(full)) ||
      !amsduAppend(&pending, &q, peer, full, sizeof(full)) || pending.count != 3 ||
      pending.length != 1038 + 2 + 1038 + 2 + 1038 || amsduAppend(&pending, &q, peer, full, sizeof(full)) ||
      amsduAppend(&pending, &q, peer2, s1, sizeof(s1)) || pending.count != 3) return 1;
  forced_memzero(&pending, sizeof(pending));
  // A different next hop starts a separate group; flushing it yields one plain MPDU, never a mixed A-MSDU.
  if (!amsduAppend(&pending, &q, peer, s1, sizeof(s1)) || amsduAppend(&pending, &q, peer2, s1, sizeof(s1)) ||
      pending.count != 1 || pending.length != 23) return 1;
  forced_memzero(&pending, sizeof(pending));
  // 2.4 GHz peer never gets VHT rates even if a stale vht flag were set.
  ap.vht = true; ap.vht80 = true; ap.ht40 = false; ap.channel = 6; ap.htFirmware = false;
  struct WpaSession bad = w; bad.rateMcs = 8; bad.ap = &ap; bad.own[5] = 2;
  ap.htAdaptive = true;
  if (ccmpEncrypt(&bad, peer, input, 31, 0, tx)) return 1;
  ap.htAdaptive = false; ap.htTxMcs = 8;
  if (ccmpEncrypt(&bad, peer, input, 31, 0, tx)) return 1;
  ap.htFirmware = true;
  if (!ccmpEncrypt(&bad, peer, input, 31, 0, tx) || (WPA_GET_LE32(tx + 4) >> 16 & 31) != 3 ||
      (WPA_GET_LE32(tx + 16) & 127) != 19 || WPA_GET_LE32(tx + 20) != 0) return 1;
  // VHT AP advertising MCS0..7 only caps host-adaptive probing and fixed MCS at 7.
  ap.channel = 36; ap.ht40 = true; ap.vht = true; ap.vht80 = false; ap.vhtRxMap = 0xfffc;
  ap.htFirmware = false; ap.htShortGi = false; ap.htAdaptive = ap.txReports = true;
  bad.rateMcs = 7; bad.rateAcks = 3; bad.rateWatermark = 0; bad.txReportCount = 1;
  bad.txReportPending = 2; bad.txReportSeq[1] = 0; report[2] = 0; report[8] = 4;
  observeTxReport(&bad, &reportRx);
  if (bad.rateMcs != 7) return 1;
  bad.rateMcs = 8;
  if (ccmpEncrypt(&bad, peer, input, 31, 0, tx)) return 1;
  puts("PASS: VHT80 capabilities/STBC/SGI80, fixed+adaptive MCS8/9 descriptors, protection RTS, HW offload and A-MSDU framing");
  return 0;
}

static uint16_t internetChecksum(const uint8_t *data, size_t length, uint32_t sum) {
  for (; length >= 2; length -= 2, data += 2) sum += WPA_GET_BE16(data);
  if (length) sum += (uint32_t)*data << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)~sum;
}

struct Nd6Message {
  struct in6_addr source, destination, target;
  uint8_t type, flags, mac[6];
  bool hasMac;
};

static uint16_t nd6Checksum(const uint8_t *ip, size_t payloadLength) {
  uint32_t sum = (uint16_t)~internetChecksum(ip + 8, 32, 58 + (uint32_t)payloadLength);
  return internetChecksum(ip + 40, payloadLength, sum);
}

// Staged resolver input, not wired to forwarding yet.
static bool decodeNd6(const uint8_t *packet, size_t length, struct Nd6Message *out) {
  if (length < 72 || memcmp(packet, "\xaa\xaa\x03\0\0\0\x86\xdd", 8)) return false;
  const uint8_t *ip = packet + 8;
  size_t payloadLength = WPA_GET_BE16(ip + 4);
  if (ip[0] >> 4 != 6 || ip[7] != 255 || payloadLength < 24 ||
      payloadLength > 1460 || payloadLength > length - 48) return false;
  size_t offset = 40, end = 40 + payloadLength;
  unsigned next = ip[6];
  while (next != 58) {
    // Fragmented ND is prohibited (RFC6980). AH/ESP need IPsec, not blind skipping.
    if ((next != 0 && next != 60 && next != 43) || end - offset < 8 ||
        (next == 0 && offset != 40)) return false;
    size_t size = ((size_t)ip[offset + 1] + 1) * 8;
    if (size > end - offset) return false;
    if (next == 43) {
      if (ip[offset + 3]) return false; // Not the final destination of this route.
    } else {
      for (size_t option = offset + 2; option < offset + size;) {
        if (!ip[option]) { option++; continue; } // Pad1 has no length byte.
        if (offset + size - option < 2 || (ip[option] & 0xc0)) return false;
        size_t optionSize = 2 + (size_t)ip[option + 1];
        if (optionSize > offset + size - option) return false;
        option += optionSize;
      }
    }
    next = ip[offset]; offset += size;
  }
  payloadLength = end - offset;
  const uint8_t *icmp = ip + offset;
  uint32_t sum = (uint16_t)~internetChecksum(ip + 8, 32, 58 + (uint32_t)payloadLength);
  if (payloadLength < 24 || (icmp[0] != 135 && icmp[0] != 136) || icmp[1] ||
      internetChecksum(icmp, payloadLength, sum)) return false;
  struct Nd6Message n = {.type=icmp[0], .flags=icmp[0] == 136 ? icmp[4] & 0xe0 : 0};
  memcpy(&n.source, ip + 8, 16); memcpy(&n.destination, ip + 24, 16);
  memcpy(&n.target, icmp + 8, 16);
  if (IN6_IS_ADDR_MULTICAST(&n.source) || IN6_IS_ADDR_LOOPBACK(&n.source) ||
      IN6_IS_ADDR_V4MAPPED(&n.source) || IN6_IS_ADDR_UNSPECIFIED(&n.destination) ||
      IN6_IS_ADDR_LOOPBACK(&n.destination) || IN6_IS_ADDR_V4MAPPED(&n.destination) ||
      IN6_IS_ADDR_MULTICAST(&n.target) || IN6_IS_ADDR_UNSPECIFIED(&n.target) ||
      IN6_IS_ADDR_LOOPBACK(&n.target) || IN6_IS_ADDR_V4MAPPED(&n.target)) return false;
  bool dad = IN6_IS_ADDR_UNSPECIFIED(&n.source);
  const uint8_t solicitedPrefix[13] = {0xff,2,0,0,0,0,0,0,0,0,0,1,0xff};
  if (dad && (n.type != 135 || memcmp(ip + 24, solicitedPrefix, 13) ||
              memcmp(ip + 37, icmp + 21, 3))) return false;
  if (n.type == 136 && IN6_IS_ADDR_MULTICAST(&n.destination) && (n.flags & 0x40)) return false;
  for (size_t offset = 24; offset < payloadLength;) {
    if (payloadLength - offset < 2) return false;
    const uint8_t *option = icmp + offset;
    size_t size = (size_t)option[1] * 8;
    if (!size || size > payloadLength - offset) return false;
    if (option[0] == (n.type == 135 ? 1 : 2)) {
      if (dad || size != 8 || !unicastMac(option + 2) ||
          (n.hasMac && memcmp(n.mac, option + 2, 6))) return false;
      memcpy(n.mac, option + 2, 6); n.hasMac = true;
    }
    offset += size; // Unknown and inapplicable ND options are ignored, not learned.
  }
  *out = n;
  return true;
}

static bool nd6Unicast(const struct in6_addr *address) {
  return !IN6_IS_ADDR_UNSPECIFIED(address) && !IN6_IS_ADDR_MULTICAST(address) &&
    !IN6_IS_ADDR_LOOPBACK(address) && !IN6_IS_ADDR_V4MAPPED(address);
}

static size_t solicit6Packet(uint8_t packet[80], const struct in6_addr *own,
                             const struct in6_addr *target, const uint8_t mac[6], bool unicast) {
  bool dad = IN6_IS_ADDR_UNSPECIFIED(own);
  if ((dad && unicast) || (!dad && !nd6Unicast(own)) || !nd6Unicast(target) ||
      (!dad && !unicastMac(mac)) || !memcmp(own, target, 16)) return 0;
  memset(packet, 0, 80); memcpy(packet, "\xaa\xaa\x03\0\0\0\x86\xdd", 8);
  uint8_t *ip = packet + 8, *icmp = ip + 40;
  ip[0] = 0x60; ip[6] = 58; ip[7] = 255;
  memcpy(ip + 8, own, 16);
  const uint8_t prefix[13] = {0xff,2,0,0,0,0,0,0,0,0,0,1,0xff};
  memcpy(ip + 24, prefix, 13); memcpy(ip + 37, target->s6_addr + 13, 3);
  if (unicast) memcpy(ip + 24, target, 16);
  icmp[0] = 135; memcpy(icmp + 8, target, 16);
  size_t payload = dad ? 24 : 32;
  if (!dad) { icmp[24] = 1; icmp[25] = 1; memcpy(icmp + 26, mac, 6); }
  WPA_PUT_BE16(ip + 4, payload); WPA_PUT_BE16(icmp + 2, nd6Checksum(ip, payload));
  return 48 + payload;
}

enum Nd6State { ND6_INCOMPLETE, ND6_REACHABLE, ND6_STALE, ND6_DELAY, ND6_PROBE, ND6_FAILED };
struct Nd6Resolution {
  struct in6_addr target;
  uint64_t updatedAt, nextProbe;
  unsigned probes;
  unsigned reachableMs; // Caller supplies randomized reachability interval.
  uint8_t mac[6];
  enum Nd6State state;
};

// 1=multicast resolution, 2=unicast reachability probe, 0=no transmission due.
static int nd6Due(struct Nd6Resolution *n, uint64_t now) {
  if (!nd6Unicast(&n->target) || now == UINT64_MAX || now < n->updatedAt)
    return LIBUSB_ERROR_IO;
  n->updatedAt = now;
  if (n->state == ND6_FAILED) return LIBUSB_ERROR_TIMEOUT;
  if (n->state == ND6_REACHABLE && now >= n->nextProbe) n->state = ND6_STALE;
  if (n->state == ND6_DELAY && now >= n->nextProbe) { n->state = ND6_PROBE; n->probes = 0; }
  if (n->state != ND6_INCOMPLETE && n->state != ND6_PROBE) return 0;
  if (now < n->nextProbe) return 0;
  if (n->probes >= 3) { n->state = ND6_FAILED; return LIBUSB_ERROR_TIMEOUT; }
  return n->state == ND6_PROBE ? 2 : 1;
}

// Called when data needs this neighbor. Stale use starts DELAY; cached MAC
// remains usable during DELAY/PROBE, but never after failed reachability.
static int nd6Use(struct Nd6Resolution *n, uint64_t now) {
  int due = nd6Due(n, now);
  if (due < 0) return due;
  if (n->state == ND6_INCOMPLETE) return 0;
  if (!unicastMac(n->mac)) return LIBUSB_ERROR_IO;
  if (n->state == ND6_STALE) {
    if (now > UINT64_MAX - 5000) return LIBUSB_ERROR_IO;
    n->state = ND6_DELAY; n->nextProbe = now + 5000;
  }
  return 1;
}

// Arm only after successful USB transmission; a caller must stop on send error.
static int nd6Sent(struct Nd6Resolution *n, uint64_t now, unsigned retransmitMs) {
  if (!retransmitMs || now > UINT64_MAX - retransmitMs || nd6Due(n, now) <= 0)
    return LIBUSB_ERROR_IO;
  n->probes++; n->updatedAt = now; n->nextProbe = now + retransmitMs;
  return 0;
}

// Only use decoded messages from WPA-authenticated frames of this connection.
static bool nd6Reply(struct Nd6Resolution *n, const struct in6_addr *own,
                     const struct Nd6Message *message, const uint8_t sourceMac[6], uint64_t now) {
  if (!n->probes || (n->state != ND6_INCOMPLETE && n->state != ND6_PROBE) ||
      !n->reachableMs || now > UINT64_MAX - n->reachableMs || now < n->updatedAt ||
      (n->probes >= 3 && now >= n->nextProbe) || message->type != 136 ||
      !(message->flags & 0x40) || !nd6Unicast(own) ||
      memcmp(&message->destination, own, 16) || memcmp(&message->target, &n->target, 16) ||
      !unicastMac(sourceMac)) return false;
  // Unicast probes may be answered without TLLA (RFC4861 section 7.2.4).
  // Initial resolution still needs it; omission cannot replace a cached MAC.
  if (message->hasMac ? memcmp(message->mac, sourceMac, 6) :
      (n->state != ND6_PROBE || memcmp(n->mac, sourceMac, 6))) return false;
  memcpy(n->mac, sourceMac, 6); n->updatedAt = now; n->state = ND6_REACHABLE;
  n->nextProbe = now + n->reachableMs; n->probes = 0;
  return true;
}

static size_t nd6Fixture(uint8_t packet[128], unsigned type, bool dad) {
  memset(packet, 0, 128); memcpy(packet, "\xaa\xaa\x03\0\0\0\x86\xdd", 8);
  uint8_t *ip = packet + 8, *icmp = ip + 40;
  ip[0] = 0x60; ip[6] = 58; ip[7] = 255;
  if (!dad) inet_pton(AF_INET6, "fe80::1", ip + 8);
  inet_pton(AF_INET6, dad ? "ff02::1:ff00:2" : "fe80::2", ip + 24);
  inet_pton(AF_INET6, "fe80::2", icmp + 8);
  icmp[0] = type; icmp[4] = type == 136 ? 0x60 : 0;
  size_t size = dad ? 24 : 32;
  if (!dad) { icmp[24] = type == 135 ? 1 : 2; icmp[25] = 1; icmp[26] = 2; icmp[31] = 1; }
  WPA_PUT_BE16(ip + 4, size); WPA_PUT_BE16(icmp + 2, nd6Checksum(ip, size));
  return size + 48;
}

static int nd6Selftest(void) {
  uint8_t packet[128], changed[128]; struct Nd6Message n;
  for (unsigned type = 135; type <= 136; type++) {
    size_t length = nd6Fixture(packet, type, false);
    // Independently calculated via Python socket/struct + folded 16-bit sum.
    if (WPA_GET_BE16(packet + 50) != (type == 135 ? 0x7a1b : 0x181b)) return 1;
    if (!decodeNd6(packet, length, &n) || n.type != type || !n.hasMac || n.mac[5] != 1) return 1;
    for (size_t cut = 0; cut < length; cut++) if (decodeNd6(packet, cut, &n)) return 1;
    for (size_t byte = 0; byte < length; byte++) {
      memcpy(changed, packet, sizeof(changed)); changed[byte] ^= 1;
      // Traffic-class/flow-label bits are outside the ICMPv6 pseudoheader.
      if (byte >= 8 && byte <= 11) continue;
      if (decodeNd6(changed, length, &n)) return 1;
    }
    for (unsigned fault = 0; fault < 7; fault++) {
      memcpy(changed, packet, sizeof(changed));
      if (fault == 0) changed[15] = 254;
      if (fault == 1) changed[49] = 1;
      if (fault == 2) changed[56] = 0xff;
      if (fault == 3) changed[73] = 0;
      if (fault == 4) changed[73] = 2;
      if (fault == 5) changed[74] = 3;
      if (fault == 6) memset(changed + 16, 0, 16);
      WPA_PUT_BE16(changed + 50, 0);
      WPA_PUT_BE16(changed + 50, nd6Checksum(changed + 8, 32));
      if (decodeNd6(changed, length, &n)) return 1;
    }
    memcpy(changed, packet, sizeof(changed)); changed[80] = 253; changed[81] = 1;
    WPA_PUT_BE16(changed + 12, 40); WPA_PUT_BE16(changed + 50, 0);
    WPA_PUT_BE16(changed + 50, nd6Checksum(changed + 8, 40));
    if (!decodeNd6(changed, 88, &n)) return 1;
    memcpy(changed + 80, packet + 72, 8); WPA_PUT_BE16(changed + 50, 0);
    WPA_PUT_BE16(changed + 50, nd6Checksum(changed + 8, 40));
    if (!decodeNd6(changed, 88, &n)) return 1; // Identical duplicate is harmless.
    changed[87] ^= 1; WPA_PUT_BE16(changed + 50, 0);
    WPA_PUT_BE16(changed + 50, nd6Checksum(changed + 8, 40));
    if (decodeNd6(changed, 88, &n)) return 1;
    memcpy(changed, packet, sizeof(changed)); changed[72] = type == 135 ? 2 : 1;
    WPA_PUT_BE16(changed + 50, 0); WPA_PUT_BE16(changed + 50, nd6Checksum(changed + 8, 32));
    if (!decodeNd6(changed, length, &n) || n.hasMac) return 1;
    memcpy(changed, packet, sizeof(changed)); changed[14] = 44; // ND fragmentation prohibited.
    if (decodeNd6(changed, length, &n)) return 1;
    const uint8_t extensions[] = {0,60,43,44,51,50,59};
    for (unsigned e = 0; e < COUNT(extensions); e++) {
      memcpy(changed, packet, 48); memset(changed + 48, 0, 8);
      memcpy(changed + 56, packet + 48, 32);
      changed[14] = extensions[e]; changed[48] = 58;
      if (extensions[e] == 43) changed[50] = 253; // Unknown routing type, segments-left zero.
      WPA_PUT_BE16(changed + 12, 40);
      if (decodeNd6(changed, 88, &n) != (e < 3)) return 1;
      for (size_t cut = 48; cut < 88; cut++) if (decodeNd6(changed, cut, &n)) return 1;
      changed[49] = 255;
      if (decodeNd6(changed, 88, &n)) return 1;
    }
    // Hop-by-hop -> Destination options -> ICMPv6. ICMP checksum is unchanged.
    memcpy(changed, packet, 48); memset(changed + 48, 0, 16);
    memcpy(changed + 64, packet + 48, 32);
    changed[14] = 0; changed[48] = 60; changed[56] = 58;
    WPA_PUT_BE16(changed + 12, 48);
    if (!decodeNd6(changed, 96, &n)) return 1;
    changed[48] = 0; // Hop-by-hop must not occur after another extension.
    if (decodeNd6(changed, 96, &n)) return 1;
    changed[48] = 60; changed[58] = 0x1e; changed[59] = 2; // Skip-unknown option.
    if (!decodeNd6(changed, 96, &n)) return 1;
    changed[58] = 0x40; // Unknown option explicitly requires discard.
    if (decodeNd6(changed, 96, &n)) return 1;
    changed[58] = 0x1e; changed[59] = 255;
    if (decodeNd6(changed, 96, &n)) return 1;
    changed[48] = 43; changed[59] = 1; // Routing segments left nonzero.
    if (decodeNd6(changed, 96, &n)) return 1;
  }
  nd6Fixture(packet, 136, false); inet_pton(AF_INET6, "ff02::1", packet + 32);
  WPA_PUT_BE16(packet + 50, 0); WPA_PUT_BE16(packet + 50, nd6Checksum(packet + 8, 32));
  if (decodeNd6(packet, 80, &n)) return 1; // Solicited flag cannot accompany multicast NA.
  packet[52] &= ~0x40; WPA_PUT_BE16(packet + 50, 0);
  WPA_PUT_BE16(packet + 50, nd6Checksum(packet + 8, 32));
  if (!decodeNd6(packet, 80, &n) || n.flags != 0x20) return 1;
  size_t length = nd6Fixture(packet, 135, true);
  if (!decodeNd6(packet, length, &n) || n.hasMac || !IN6_IS_ADDR_UNSPECIFIED(&n.source)) return 1;
  packet[47] ^= 1; WPA_PUT_BE16(packet + 50, 0);
  WPA_PUT_BE16(packet + 50, nd6Checksum(packet + 8, 24));
  if (decodeNd6(packet, length, &n)) return 1;
  puts("PASS: staged IPv6 NS/NA checksum, bounds, options, source/target rules and DAD validation");
  puts("PASS: ND extension chains, upper-layer checksum, bounded options and fragmented ND rejection");
  struct in6_addr own, target, unspecified = {0};
  inet_pton(AF_INET6, "fe80::1", &own); inet_pton(AF_INET6, "fe80::2", &target);
  const uint8_t mac[6] = {2,0,0,0,0,1};
  for (unsigned dad = 0; dad < 2; dad++) {
    size_t size = solicit6Packet(packet, dad ? &unspecified : &own, &target, mac, false);
    if (size != (dad ? 72u : 80u) || !decodeNd6(packet, size, &n) ||
        n.hasMac == (bool)dad || memcmp(&n.target, &target, 16) ||
        memcmp(&n.source, dad ? &unspecified : &own, 16)) return 1;
  }
  if (solicit6Packet(packet, &own, &own, mac, false) ||
      solicit6Packet(packet, &own, &unspecified, mac, false) ||
      solicit6Packet(packet, &unspecified, &target, mac, true) ||
      solicit6Packet(packet, &own, &target, NULL, false)) return 1;
  if (solicit6Packet(packet, &unspecified, &target, NULL, false) != 72 ||
      !decodeNd6(packet, 72, &n) || n.hasMac || !IN6_IS_ADDR_UNSPECIFIED(&n.source)) return 1;
  if (solicit6Packet(packet, &own, &target, mac, true) != 80 ||
      !decodeNd6(packet, 80, &n) || memcmp(&n.destination, &target, 16)) return 1;
  struct Nd6Resolution pending = {.target=target, .updatedAt=1000, .reachableMs=30000};
  nd6Fixture(packet, 136, false);
  memcpy(packet + 16, &target, 16);
  memcpy(packet + 32, &own, 16); WPA_PUT_BE16(packet + 50, 0);
  WPA_PUT_BE16(packet + 50, nd6Checksum(packet + 8, 32));
  if (!decodeNd6(packet, 80, &n) || nd6Reply(&pending, &own, &n, mac, 1000) ||
      nd6Due(&pending, 999) != LIBUSB_ERROR_IO) return 1;
  for (unsigned attempt = 0; attempt < 3; attempt++) {
    uint64_t now = 1000 + attempt * 2000;
    if (nd6Due(&pending, now) != 1 || nd6Sent(&pending, now + 1000, 1000) ||
        nd6Due(&pending, now + 1999)) return 1;
  }
  struct Nd6Resolution expired = pending;
  if (nd6Due(&expired, 7000) != LIBUSB_ERROR_TIMEOUT || expired.state != ND6_FAILED ||
      nd6Reply(&expired, &own, &n, mac, 7000) ||
      nd6Sent(&expired, 7000, 1000) != LIBUSB_ERROR_IO) return 1;
  struct Nd6Message wrong = n; wrong.target.s6_addr[15] ^= 1;
  if (nd6Reply(&pending, &own, &wrong, mac, 6999)) return 1;
  wrong = n; wrong.destination.s6_addr[15] ^= 1;
  if (nd6Reply(&pending, &own, &wrong, mac, 6999)) return 1;
  wrong = n; wrong.hasMac = false;
  if (nd6Reply(&pending, &own, &wrong, mac, 6999) ||
      nd6Reply(&pending, &own, &n, mac, UINT64_MAX) ||
      nd6Reply(&pending, &own, &n, mac, 5999)) return 1;
  wrong = n; wrong.flags &= ~0x40;
  if (nd6Reply(&pending, &own, &wrong, mac, 6999) ||
      nd6Reply(&pending, &own, &n, (uint8_t[]){2,0,0,0,0,3}, 6999) ||
      !nd6Reply(&pending, &own, &n, mac, 6999) || nd6Due(&pending, 7000) ||
      memcmp(pending.mac, mac, 6) || nd6Reply(&pending, &own, &n, mac, 7000)) return 1;
  if (nd6Due(&pending, 36999) || pending.state != ND6_STALE ||
      nd6Use(&pending, 37000) != 1 || pending.state != ND6_DELAY ||
      nd6Due(&pending, 41999) || nd6Due(&pending, 42000) != 2 ||
      pending.state != ND6_PROBE || nd6Use(&pending, 42000) != 1 ||
      nd6Sent(&pending, 42001, 1000) || !nd6Reply(&pending, &own, &n, mac, 42002) ||
      pending.state != ND6_REACHABLE || pending.probes) return 1;
  struct Nd6Resolution noOption = pending;
  noOption.state = ND6_PROBE; noOption.probes = 1; noOption.nextProbe = 43002;
  WPA_PUT_BE16(packet + 12, 24); WPA_PUT_BE16(packet + 50, 0);
  WPA_PUT_BE16(packet + 50, nd6Checksum(packet + 8, 24));
  struct Nd6Message withoutMac;
  if (!decodeNd6(packet, 72, &withoutMac) || withoutMac.hasMac ||
      nd6Reply(&noOption, &own, &withoutMac, (uint8_t[]){2,0,0,0,0,3}, 42003) ||
      !nd6Reply(&noOption, &own, &withoutMac, mac, 42003) ||
      noOption.state != ND6_REACHABLE || memcmp(noOption.mac, mac, 6)) return 1;
  if (nd6Use(&pending, 72002) != 1 || pending.state != ND6_DELAY) return 1;
  for (unsigned attempt = 0; attempt < 3; attempt++)
    if (nd6Due(&pending, 77002 + 1000 * attempt) != 2 ||
        nd6Sent(&pending, 77002 + 1000 * attempt, 1000)) return 1;
  if (nd6Use(&pending, 80002) != LIBUSB_ERROR_TIMEOUT ||
      nd6Use(&pending, 80001) != LIBUSB_ERROR_IO ||
      nd6Reply(&pending, &own, &n, mac, 80003)) return 1;
  pending = (struct Nd6Resolution){.target=target, .reachableMs=30000};
  if (nd6Sent(&pending, UINT64_MAX, 1000) != LIBUSB_ERROR_IO ||
      nd6Sent(&pending, 1000, 0) != LIBUSB_ERROR_IO) return 1;
  puts("PASS: IPv6 NS/DAD construction and solicited resolution timing, retry limit, identity and replay gates");
  puts("PASS: IPv6 reachable/stale/delay/unicast-probe transitions, refreshed reachability and terminal failure");
  return 0;
}

struct DhcpLease {
  uint32_t address, server, mask, router, dns, seconds, renew, rebind;
  uint8_t type, provided; // Bits 0/1/2: mask/router/DNS explicitly supplied.
};
enum { DHCP_RENEW = 0x103, DHCP_REBIND = 0x203 }; // Both are DHCPREQUEST on the wire.
static size_t dhcpPacket(uint8_t packet[336], const uint8_t own[6], uint32_t xid,
                          unsigned type, const struct DhcpLease *lease) {
  if (type != 1 && type != 3 && type != 7 && type != DHCP_RENEW && type != DHCP_REBIND) return 0;
  bool renewing = type == DHCP_RENEW || type == DHCP_REBIND;
  memset(packet, 0, 336);
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  memcpy(packet, snap, 8);
  uint8_t *ip = packet + 8, *udp = ip + 20, *b = udp + 8;
  ip[0] = 0x45; ip[8] = 64; ip[9] = 17;
  WPA_PUT_BE16(ip + 2, 328);
  WPA_PUT_BE32(ip + 12, type == 7 || renewing ? lease->address : 0);
  WPA_PUT_BE32(ip + 16, type == 7 || type == DHCP_RENEW ? lease->server : UINT32_MAX);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  WPA_PUT_BE16(udp, 68); WPA_PUT_BE16(udp + 2, 67); WPA_PUT_BE16(udp + 4, 308);
  b[0] = 1; b[1] = 1; b[2] = 6;
  WPA_PUT_BE32(b + 4, xid);
  if (type == 7 || renewing) WPA_PUT_BE32(b + 12, lease->address);
  else WPA_PUT_BE16(b + 10, 0x8000);
  memcpy(b + 28, own, 6);
  WPA_PUT_BE32(b + 236, 0x63825363);
  size_t p = 240;
  b[p++] = 53; b[p++] = 1; b[p++] = type & 255;
  b[p++] = 61; b[p++] = 7; b[p++] = 1;
  memcpy(b + p, own, 6); p += 6;
  if (type == 3) { b[p++] = 50; b[p++] = 4; WPA_PUT_BE32(b + p, lease->address); p += 4; }
  if (type == 3 || type == 7) {
    b[p++] = 54; b[p++] = 4; WPA_PUT_BE32(b + p, lease->server); p += 4;
  }
  if (type != 7) {
    const uint8_t request[] = {55,6,1,3,6,51,58,59};
    memcpy(b + p, request, sizeof(request)); p += sizeof(request);
  }
  b[p] = 255;
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + 308);
  uint16_t check = internetChecksum(udp, 308, sum);
  WPA_PUT_BE16(udp + 6, check ? check : 0xffff);
  return 336;
}

static bool unicastIp(uint32_t ip) {
  return (ip >> 24) != 0 && (ip >> 24) != 127 && (ip >> 24) < 224;
}
static int decodeDhcp(const uint8_t *packet, size_t length, const uint8_t own[6],
                        uint32_t xid, struct DhcpLease *lease) {
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  if (length < 8 + 20 + 8 + 240 || memcmp(packet, snap, 8)) return -1;
  const uint8_t *ip = packet + 8;
  size_t header = (ip[0] & 15) * 4, total = WPA_GET_BE16(ip + 2);
  if ((ip[0] >> 4) != 4 || header < 20 || total > length - 8 || total < header + 248 ||
      ip[9] != 17 || (WPA_GET_BE16(ip + 6) & 0x3fff) || internetChecksum(ip, header, 0)) return -1;
  const uint8_t *udp = ip + header, *b = udp + 8;
  size_t udpLength = WPA_GET_BE16(udp + 4);
  if (udpLength != total - header || WPA_GET_BE16(udp) != 67 ||
      WPA_GET_BE16(udp + 2) != 68) return -1;
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)udpLength);
  if (WPA_GET_BE16(udp + 6) && internetChecksum(udp, udpLength, sum)) return -1;
  if (b[0] != 2 || b[1] != 1 || b[2] != 6 || WPA_GET_BE32(b + 4) != xid ||
      memcmp(b + 28, own, 6) || WPA_GET_BE32(b + 236) != 0x63825363) return -1;
  struct DhcpLease result = {.address=WPA_GET_BE32(b + 16)};
  bool seen[256] = {0}, end = false;
  for (size_t p = 240; p < udpLength - 8;) {
    unsigned id = b[p++];
    if (id == 255) { end = true; break; }
    if (id == 0) continue;
    if (p == udpLength - 8) return -1;
    unsigned n = b[p++];
    if (n > udpLength - 8 - p || seen[id]) return -1;
    seen[id] = true;
    if (id == 53) { if (n != 1) return -1; result.type = b[p]; }
    else if (id == 52) return -1; // Option overload not supported by this bounded test.
    else if (id == 1 || id == 3 || id == 6 || id == 51 || id == 54 || id == 58 || id == 59) {
      if (n < 4 || n % 4 || ((id != 3 && id != 6) && n != 4)) return -1;
      uint32_t value = WPA_GET_BE32(b + p);
      if (id == 1) { result.mask = value; result.provided |= 1; }
      if (id == 3) { result.router = value; result.provided |= 2; }
      if (id == 6) { result.dns = value; result.provided |= 4; }
      if (id == 51) result.seconds = value;
      if (id == 54) result.server = value;
      if (id == 58) result.renew = value;
      if (id == 59) result.rebind = value;
    }
    p += n;
  }
  if (!end || (result.type != 2 && result.type != 5 && result.type != 6) ||
      !unicastIp(result.server) || (result.type != 6 && !unicastIp(result.address))) return -1;
  if (!seen[58]) result.renew = result.seconds / 2;
  if (!seen[59]) result.rebind = (uint64_t)result.seconds * 7 / 8;
  if (result.seconds != UINT32_MAX && (result.seconds || seen[58] || seen[59]) &&
      (!result.renew || result.renew >= result.rebind || result.rebind >= result.seconds)) return -1;
  *lease = result;
  return 0;
}

static bool usableLease(const struct DhcpLease *lease) {
  uint32_t hosts = ~lease->mask;
  return lease->seconds >= 30 && lease->mask && hosts >= 3 && !(hosts & (hosts + 1)) &&
    unicastIp(lease->address) && unicastIp(lease->router) && lease->address != lease->router &&
    (lease->address & lease->mask) == (lease->router & lease->mask) &&
    (lease->address & hosts) && (lease->address & hosts) != hosts &&
    (lease->router & hosts) && (lease->router & hosts) != hosts;
}

enum LeasePhase { LEASE_BOUND, LEASE_RENEWING, LEASE_REBINDING, LEASE_EXPIRED };
struct LeaseState {
  struct DhcpLease lease;
  uint8_t serverHop[6];
  uint64_t start, requestAt, next;
  uint32_t xid;
  enum LeasePhase phase;
  unsigned renewals;
  bool pending;
};
static bool leaseAlive(const struct LeaseState *s, uint64_t now) {
  return s->phase != LEASE_EXPIRED && now != UINT64_MAX && now >= s->start &&
    (s->lease.seconds == UINT32_MAX || now - s->start < (uint64_t)s->lease.seconds * 1000);
}
static int checkLease(struct LeaseState *s, uint64_t now) {
  bool clockValid = now != UINT64_MAX && now >= s->start &&
    (!s->pending || now >= s->requestAt);
  if (clockValid && leaseAlive(s, now)) return 0;
  s->phase = LEASE_EXPIRED;
  return clockValid ? SESSION_LEASE_LOST : LIBUSB_ERROR_IO;
}
// 0=no request, 1=unicast renew, 2=broadcast rebind, -1=stop all leased traffic.
static int leaseDue(struct LeaseState *s, uint64_t now) {
  if (!leaseAlive(s, now)) { s->phase = LEASE_EXPIRED; return -1; }
  if (s->lease.seconds == UINT32_MAX) {
    if (s->phase == LEASE_BOUND || now < s->next) return 0;
    s->next = now + 60000;
    return LEASE_RENEWING; // Only an explicitly requested early renewal.
  }
  uint64_t age = now - s->start;
  if (age >= (uint64_t)s->lease.rebind * 1000 && s->phase != LEASE_REBINDING) {
    s->phase = LEASE_REBINDING; s->next = 0;
  } else if (s->phase == LEASE_BOUND && age >= (uint64_t)s->lease.renew * 1000) {
    s->phase = LEASE_RENEWING; s->next = 0;
  }
  if (s->phase == LEASE_BOUND || now < s->next) return 0;
  uint64_t deadline = s->start + (uint64_t)(s->phase == LEASE_RENEWING ?
    s->lease.rebind : s->lease.seconds) * 1000;
  uint64_t remaining = deadline - now;
  uint64_t floor = remaining > 60000 ? 60000 : 5000;
  uint64_t delay = remaining / 2;
  if (delay < floor) delay = floor;
  s->next = delay < remaining ? now + delay : deadline;
  return s->phase;
}
// The caller first validates CCMP, DHCP framing, identity and the current xid.
static int leaseReply(struct LeaseState *s, const struct DhcpLease *reply, uint64_t now) {
  if (!s->pending || (s->phase != LEASE_RENEWING && s->phase != LEASE_REBINDING) ||
      (s->phase == LEASE_RENEWING && reply->server != s->lease.server) ||
      (reply->type != 5 && reply->type != 6)) return 0;
  if (!leaseAlive(s, now) || reply->type == 6) goto invalid;
  struct DhcpLease updated = *reply;
  if (!(updated.provided & 1)) updated.mask = s->lease.mask;
  if (!(updated.provided & 2)) updated.router = s->lease.router;
  if (!(updated.provided & 4)) updated.dns = s->lease.dns;
  if (!usableLease(&updated) || updated.address != s->lease.address ||
      updated.mask != s->lease.mask || updated.router != s->lease.router ||
      (updated.seconds != UINT32_MAX && (!updated.renew || updated.renew >= updated.rebind ||
       updated.rebind >= updated.seconds || now - s->requestAt >= (uint64_t)updated.seconds * 1000)) ||
      now < s->requestAt) goto invalid;
  s->lease = updated; s->start = s->requestAt;
  s->phase = LEASE_BOUND; s->pending = false; s->next = 0; s->renewals++;
  return 1;
invalid:
  s->phase = LEASE_EXPIRED;
  return -1;
}

static bool unicastMac(const uint8_t mac[6]) {
  return mac && !(mac[0] & 1) && memcmp(mac, "\0\0\0\0\0\0", 6);
}

static void arpPacket(uint8_t packet[36], unsigned operation, const uint8_t own[6],
                      uint32_t local, const uint8_t target[6], uint32_t remote) {
  const uint8_t header[] = {0xaa,0xaa,3,0,0,0,8,6,0,1,8,0,6,4};
  memcpy(packet, header, sizeof(header));
  WPA_PUT_BE16(packet + 14, operation);
  memcpy(packet + 16, own, 6); WPA_PUT_BE32(packet + 22, local);
  memcpy(packet + 26, target, 6); WPA_PUT_BE32(packet + 32, remote);
}

// Only call after CCMP authentication. ARP fields must agree with the frame source.
static bool validArp(const uint8_t *packet, size_t length, const uint8_t source[6]) {
  const uint8_t header[] = {0xaa,0xaa,3,0,0,0,8,6,0,1,8,0,6,4};
  return length >= 36 && !memcmp(packet, header, sizeof(header)) &&
    (WPA_GET_BE16(packet + 14) == 1 || WPA_GET_BE16(packet + 14) == 2) &&
    unicastMac(source) && !memcmp(packet + 16, source, 6) &&
    (!WPA_GET_BE32(packet + 22) || unicastIp(WPA_GET_BE32(packet + 22))) &&
    unicastIp(WPA_GET_BE32(packet + 32));
}

struct ApLease {
  struct DhcpLease config;
  uint64_t lastTime, expires;
  uint8_t client[255];
  size_t clientLength;
  unsigned pending;
  bool identified, declined;
};

// Returns current lease validity, or -1 on a broken clock. Expiry is fail-closed.
static int apLeaseTick(struct ApLease *state, uint64_t now) {
  if (!state || now == UINT64_MAX || now < state->lastTime) {
    if (state) { state->expires = 0; state->pending = 0; }
    return -1;
  }
  state->lastTime = now;
  if (state->expires && now >= state->expires) state->expires = 0;
  return state->expires != 0 && !state->declined;
}

// Call only after successful reply transmission. OFFER never commits a lease.
static int apDhcpSent(struct ApLease *state, uint64_t now) {
  if (apLeaseTick(state, now) < 0) return -1;
  unsigned response = state->pending; state->pending = 0;
  if (state->declined || (response != 2 && response != 5 && response != 6)) return -1;
  if (response == 5) {
    uint64_t duration = (uint64_t)state->config.seconds * 1000;
    if (duration >= UINT64_MAX - now) { state->expires = 0; return -1; }
    state->expires = now + duration;
  } else if (response == 6) state->expires = 0;
  return 0;
}

#include "t2u_phy_dm.h"
#include "t2u_ipv6.h"
#include "t2u_modes.h"
#include "t2u_ap.h"

static size_t apLocalReplySta(const struct ApSession *s, const struct ApSta *sta,
                              uint32_t local, uint32_t peer,
                              const uint8_t *packet, size_t length, uint8_t reply[4096]) {
  if (!s || !sta || !sta->inUse || !sta->authorized || s->failure || sta->pairwise != 2 ||
      !packet || !reply || !unicastIp(local) || !unicastIp(peer) || local == peer ||
      length > 4000) return 0;
  if (validArp(packet, length, sta->mac)) {
    if (WPA_GET_BE16(packet + 14) != 1 || WPA_GET_BE32(packet + 32) != local ||
        WPA_GET_BE32(packet + 22) != peer) return 0;
    arpPacket(reply, 2, apStaBssid(s, sta), local, sta->mac, peer);
    return 36;
  }
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  if (length < 36 || memcmp(packet, snap, 8)) return 0;
  const uint8_t *ip = packet + 8;
  if (ip[0] != 0x45 || !ip[8] || ip[9] != 1 ||
      WPA_GET_BE16(ip + 2) != length - 8 || (WPA_GET_BE16(ip + 6) & 0xbfff) ||
      WPA_GET_BE32(ip + 12) != peer || WPA_GET_BE32(ip + 16) != local ||
      internetChecksum(ip, 20, 0)) return 0;
  const uint8_t *icmp = ip + 20;
  size_t icmpLength = length - 28;
  if (icmp[0] != 8 || icmp[1] || internetChecksum(icmp, icmpLength, 0)) return 0;
  memmove(reply, packet, length);
  uint8_t *out = reply + 8;
  out[8] = 64;
  WPA_PUT_BE32(out + 12, local); WPA_PUT_BE32(out + 16, peer);
  WPA_PUT_BE16(out + 10, 0);
  WPA_PUT_BE16(out + 10, internetChecksum(out, 20, 0));
  out[20] = 0; WPA_PUT_BE16(out + 22, 0);
  WPA_PUT_BE16(out + 22, internetChecksum(out + 20, icmpLength, 0));
  return length;
}

static size_t apLocalReply(const struct ApSession *s, uint32_t local, uint32_t peer,
                           const uint8_t *packet, size_t length, uint8_t reply[4096]) {
  return s ? apLocalReplySta(s, &s->stas[0], local, peer, packet, length, reply) : 0;
}

static size_t apDhcpReplySta(const struct ApSession *s, const struct ApSta *sta,
                             struct ApLease *state, const uint8_t *packet, size_t length,
                             uint8_t reply[600], uint8_t destination[6], uint64_t now) {
  if (!state || apLeaseTick(state, now) < 0) return 0;
  state->pending = 0;
  const struct DhcpLease *lease = &state->config;
  if (!s || !sta || !sta->inUse || !packet || !reply || !destination || !sta->authorized ||
      state->declined || s->failure || sta->pairwise != 2 || length < 276 || length > 4000) return 0;
  uint32_t hosts = ~lease->mask;
  if (!unicastIp(lease->server) || !unicastIp(lease->address) || !lease->mask ||
      hosts < 3 || (hosts & (hosts + 1)) || lease->server == lease->address ||
      (lease->server & lease->mask) != (lease->address & lease->mask) ||
      !(lease->server & hosts) || (lease->server & hosts) == hosts ||
      !(lease->address & hosts) || (lease->address & hosts) == hosts ||
      lease->seconds < 30) return 0;
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  const uint8_t *ip = packet + 8, *udp = ip + 20, *b = udp + 8;
  size_t udpLength = length - 28;
  if (memcmp(packet, snap, 8) || ip[0] != 0x45 || !ip[8] || ip[9] != 17 ||
      WPA_GET_BE16(ip + 2) != length - 8 || (WPA_GET_BE16(ip + 6) & 0xbfff) ||
      internetChecksum(ip, 20, 0) || WPA_GET_BE16(udp) != 68 ||
      WPA_GET_BE16(udp + 2) != 67 || WPA_GET_BE16(udp + 4) != udpLength) return 0;
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)udpLength);
  if (WPA_GET_BE16(udp + 6) && internetChecksum(udp, udpLength, sum)) return 0;
  uint32_t ciaddr = WPA_GET_BE32(b + 12), target = WPA_GET_BE32(ip + 16);
  if (b[0] != 1 || b[1] != 1 || b[2] != 6 || b[3] ||
      (WPA_GET_BE16(b + 10) & 0x7fff) || WPA_GET_BE32(b + 24) ||
      memcmp(b + 28, sta->mac, 6) || WPA_GET_BE32(b + 236) != 0x63825363 ||
      WPA_GET_BE32(ip + 12) != ciaddr ||
      (target != UINT32_MAX && target != lease->server)) return 0;
  bool seen[256] = {0}, end = false;
  unsigned type = 0, clientLength = 0;
  uint32_t requested = 0, server = 0;
  const uint8_t *client = NULL;
  for (size_t p = 240; p < udpLength - 8;) {
    unsigned id = b[p++];
    if (id == 255) { end = true; break; }
    if (!id) continue;
    if (p == udpLength - 8) return 0;
    unsigned n = b[p++];
    if (n > udpLength - 8 - p || seen[id]) return 0;
    seen[id] = true;
    if (id == 52) return 0;
    if (id == 53) { if (n != 1) return 0; type = b[p]; }
    if (id == 50 || id == 54) {
      if (n != 4) return 0;
      if (id == 50) requested = WPA_GET_BE32(b + p);
      else server = WPA_GET_BE32(b + p);
    }
    if (id == 61) { if (n < 2) return 0; client = b + p; clientLength = n; }
    p += n;
  }
  if (!end || (type != 1 && type != 3 && type != 4 && type != 7)) return 0;
  if (state->identified && (clientLength != state->clientLength ||
      (clientLength && memcmp(client, state->client, clientLength)))) return 0;
  if (type == 4 || type == 7) {
    if (!state->identified || !seen[54] || server != lease->server ||
        (type == 4 ? (ciaddr || !seen[50] || requested != lease->address) :
                     (ciaddr != lease->address || seen[50]))) return 0;
    state->expires = 0;
    if (type == 4) state->declined = true;
    return 0;
  }
  unsigned response = 2;
  if (type == 1) { if (ciaddr || seen[54]) return 0; }
  else {
    if (seen[54] && server != lease->server) return 0;
    if (ciaddr ? (seen[50] || seen[54]) : (!seen[50] || !requested)) return 0;
    response = (ciaddr ? ciaddr : requested) == lease->address ? 5 : 6;
  }
  if (!state->identified) {
    state->identified = true; state->clientLength = clientLength;
    if (clientLength) memcpy(state->client, client, clientLength);
  }
  bool broadcast = response == 6 || (!ciaddr && (WPA_GET_BE16(b + 10) & 0x8000));
  memset(reply, 0, 600); memcpy(reply, snap, 8);
  uint8_t *out = reply + 8, *u = out + 20, *boot = u + 8;
  out[0] = 0x45; out[8] = 64; out[9] = 17;
  WPA_PUT_BE32(out + 12, lease->server);
  WPA_PUT_BE32(out + 16, broadcast ? UINT32_MAX : ciaddr ? ciaddr : lease->address);
  WPA_PUT_BE16(u, 67); WPA_PUT_BE16(u + 2, 68);
  boot[0] = 2; boot[1] = 1; boot[2] = 6;
  memcpy(boot + 4, b + 4, 4); memcpy(boot + 10, b + 10, 2);
  if (response != 6) {
    WPA_PUT_BE32(boot + 12, ciaddr); WPA_PUT_BE32(boot + 16, lease->address);
  }
  memcpy(boot + 28, sta->mac, 6); WPA_PUT_BE32(boot + 236, 0x63825363);
  size_t p = 240;
  boot[p++] = 53; boot[p++] = 1; boot[p++] = response;
  boot[p++] = 54; boot[p++] = 4; WPA_PUT_BE32(boot + p, lease->server); p += 4;
  if (response != 6) {
    boot[p++] = 1; boot[p++] = 4; WPA_PUT_BE32(boot + p, lease->mask); p += 4;
    boot[p++] = 51; boot[p++] = 4; WPA_PUT_BE32(boot + p, lease->seconds); p += 4;
    if (lease->dns) {
      boot[p++] = 6; boot[p++] = 4; WPA_PUT_BE32(boot + p, lease->dns); p += 4;
    }
  }
  if (client) {
    if (p + 2 + clientLength + 1 > 600 - 36) return 0;
    boot[p++] = 61; boot[p++] = clientLength; memcpy(boot + p, client, clientLength); p += clientLength;
  }
  boot[p++] = 255;
  if (p < 300) p = 300;
  WPA_PUT_BE16(u + 4, p + 8); WPA_PUT_BE16(out + 2, p + 28);
  WPA_PUT_BE16(out + 10, internetChecksum(out, 20, 0));
  sum = (uint16_t)~internetChecksum(out + 12, 8, 17 + (uint32_t)p + 8);
  uint16_t check = internetChecksum(u, p + 8, sum);
  WPA_PUT_BE16(u + 6, check ? check : 0xffff);
  if (broadcast) memset(destination, 255, 6); else memcpy(destination, sta->mac, 6);
  state->pending = response;
  return p + 36;
}

static size_t apDhcpReply(const struct ApSession *s, struct ApLease *state,
                          const uint8_t *packet, size_t length, uint8_t reply[600],
                          uint8_t destination[6], uint64_t now) {
  return s ? apDhcpReplySta(s, &s->stas[0], state, packet, length, reply, destination, now) : 0;
}

#include "t2u_repeater.h"
#include "t2u_mesh.h"

struct Gateway {
  uint8_t mac[6];
  uint64_t confirmedAt, nextProbe;
  unsigned probes;
};

// 1=send a refresh request; 0=wait/use cached entry; negative=stop session.
static int gatewayDue(struct Gateway *g, uint64_t now) {
  if (now == UINT64_MAX || now < g->confirmedAt || now > UINT64_MAX - 2000)
    return LIBUSB_ERROR_IO;
  if (g->probes && (g->nextProbe < 2000 || now < g->nextProbe - 2000)) return LIBUSB_ERROR_IO;
  if ((unicastMac(g->mac) && now - g->confirmedAt < 60000) || now < g->nextProbe) return 0;
  if (g->probes >= 3) return LIBUSB_ERROR_TIMEOUT;
  g->probes++; g->nextProbe = now + 2000;
  return 1;
}

static int gatewaySent(struct Gateway *g, uint64_t now) {
  if (!g->probes || g->nextProbe < 2000 || now < g->nextProbe - 2000 ||
      now > UINT64_MAX - 2000) return LIBUSB_ERROR_IO;
  g->nextProbe = now + 2000;
  return 0;
}

static bool arpReply(struct Gateway *g, uint32_t local, uint32_t target, const uint8_t own[6],
                          const uint8_t *packet, size_t length, const uint8_t source[6], uint64_t now) {
  if (!g->probes || now == UINT64_MAX || now < g->confirmedAt ||
      g->nextProbe < 2000 || now < g->nextProbe - 2000 ||
      (g->probes >= 3 && now >= g->nextProbe) || !validArp(packet, length, source) ||
      WPA_GET_BE16(packet + 14) != 2 || WPA_GET_BE32(packet + 22) != target ||
      WPA_GET_BE32(packet + 32) != local || memcmp(packet + 26, own, 6)) return false;
  memcpy(g->mac, source, 6);
  g->confirmedAt = now; g->probes = 0; g->nextProbe = 0;
  return true;
}

static bool gatewayReply(struct Gateway *g, const struct DhcpLease *lease, const uint8_t own[6],
                          const uint8_t *packet, size_t length, const uint8_t source[6], uint64_t now) {
  return arpReply(g, lease->address, lease->router, own, packet, length, source, now);
}

static uint32_t ipv4NextHop(const struct DhcpLease *lease, uint32_t destination) {
  if (!usableLease(lease) || !unicastIp(destination) || destination == lease->address) return 0;
  if ((destination & lease->mask) != (lease->address & lease->mask)) return lease->router;
  uint32_t host = destination & ~lease->mask;
  return host && host != ~lease->mask ? destination : 0;
}

struct Neighbor {
  uint32_t address;
  struct Gateway arp;
  size_t length;
  uint8_t packet[1508];
};

// ponytail: eight local neighbors, one pending packet each; enlarge/queue after load testing.
static struct Neighbor *neighborSlot(struct Neighbor neighbors[8], uint32_t address, uint64_t now) {
  if (!unicastIp(address) || now == UINT64_MAX) return NULL;
  struct Neighbor *oldest = NULL;
  for (unsigned i = 0; i < 8; i++) {
    if (neighbors[i].address == address) return &neighbors[i];
    if (!neighbors[i].length && (!oldest || neighbors[i].arp.confirmedAt < oldest->arp.confirmedAt))
      oldest = &neighbors[i];
  }
  if (!oldest) return NULL; // Never evict an unresolved packet to make room for another.
  forced_memzero(oldest, sizeof(*oldest));
  oldest->address = address; oldest->arp.confirmedAt = now;
  return oldest;
}

// Returns the IP length, excluding optional link-layer padding. The host stack
// handles transport protocols, options and fragment reassembly for utun traffic.
static size_t ipv4Length(const uint8_t *ip, size_t length) {
  if (length < 20 || ip[0] >> 4 != 4) return 0;
  size_t header = (ip[0] & 15) * 4, total = WPA_GET_BE16(ip + 2);
  if (header < 20 || header > total || total > length || internetChecksum(ip, header, 0))
    return 0;
  return total;
}

static bool multicastIp(uint32_t ip) { return (ip >> 28) == 14; }

static bool broadcastIp(uint32_t ip, uint32_t own, uint32_t mask) {
  uint32_t host = ~mask;
  return ip == UINT32_MAX || (unicastIp(ip) && mask && host > 1 && !(host & (host + 1)) &&
    ip == (own | host));
}

static bool ipv4MulticastMac(uint32_t ip, uint8_t mac[6]) {
  if (!multicastIp(ip)) return false;
  // RFC 1112 section 6.4: lower 23 IP bits, not lower 24 bits.
  const uint8_t mapped[6] = {1,0,0x5e,(ip >> 16) & 0x7f,ip >> 8,ip};
  memcpy(mac, mapped, sizeof(mapped));
  return true;
}

static size_t tunnelOutbound(const uint8_t *frame, size_t length, uint32_t own,
                             uint32_t remote, uint8_t out[1508]) {
  // remote=0 selects general IPv4 including multicast; nonzero pins one peer.
  if (length < 24 || length > 1504 || WPA_GET_BE32(frame) != AF_INET ||
      ipv4Length(frame + 4, length - 4) != length - 4 ||
      !unicastIp(own) || WPA_GET_BE32(frame + 16) != own) return 0;
  uint32_t peer = WPA_GET_BE32(frame + 20);
  if ((!unicastIp(peer) && (remote || (!multicastIp(peer) && peer != UINT32_MAX))) ||
      peer == own || (remote && peer != remote)) return 0;
  memcpy(out, "\xaa\xaa\x03\0\0\0\x08\0", 8);
  memcpy(out + 8, frame + 4, length - 4);
  return length + 4;
}

static size_t tunnelInbound(const uint8_t *plain, size_t length, uint32_t own,
                            uint32_t remote, uint32_t mask, uint8_t out[1504]) {
  if (length < 28 || memcmp(plain, "\xaa\xaa\x03\0\0\0\x08\0", 8)) return 0;
  size_t ipLength = ipv4Length(plain + 8, length - 8);
  uint32_t destination = WPA_GET_BE32(plain + 24);
  if (!ipLength || ipLength > 1500 || !unicastIp(own) ||
      (destination != own && (remote || (!multicastIp(destination) &&
        !broadcastIp(destination, own, mask))))) return 0;
  uint32_t peer = WPA_GET_BE32(plain + 20);
  if (!unicastIp(peer) || peer == own || broadcastIp(peer, own, mask) ||
      (remote && peer != remote)) return 0;
  WPA_PUT_BE32(out, AF_INET);
  memcpy(out + 4, plain + 8, ipLength);
  return 4 + ipLength;
}

static void dnsPacket(uint8_t packet[65], uint32_t local, uint32_t remote, const uint8_t nonce[4]) {
  memset(packet, 0, 65);
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  memcpy(packet, snap, sizeof(snap));
  uint8_t *ip = packet + 8, *udp = ip + 20, *dns = udp + 8;
  ip[0] = 0x45; ip[8] = 64; ip[9] = 17;
  WPA_PUT_BE16(ip + 2, 57); WPA_PUT_BE32(ip + 12, local); WPA_PUT_BE32(ip + 16, remote);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  WPA_PUT_BE16(udp, 49152 + (WPA_GET_BE16(nonce + 2) & 16383));
  WPA_PUT_BE16(udp + 2, 53); WPA_PUT_BE16(udp + 4, 37);
  memcpy(dns, nonce, 2); WPA_PUT_BE16(dns + 2, 0x100); WPA_PUT_BE16(dns + 4, 1);
  const uint8_t question[] = {7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  memcpy(dns + 12, question, sizeof(question));
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + 37);
  uint16_t check = internetChecksum(udp, 37, sum);
  WPA_PUT_BE16(udp + 6, check ? check : 0xffff);
}

static bool dnsReply(const uint8_t *packet, size_t length, uint32_t local,
                     uint32_t remote, const uint8_t nonce[4]) {
  const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
  if (length < 65 || memcmp(packet, snap, sizeof(snap))) return false;
  const uint8_t *ip = packet + 8;
  size_t total = ipv4Length(ip, length - 8), header = (ip[0] & 15) * 4;
  if (!total || total < header + 37 || ip[9] != 17 ||
      (WPA_GET_BE16(ip + 6) & 0xbfff) || WPA_GET_BE32(ip + 12) != remote ||
      WPA_GET_BE32(ip + 16) != local) return false;
  const uint8_t *udp = ip + header, *dns = udp + 8;
  size_t udpLength = total - header;
  uint32_t sum = (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)udpLength);
  if (WPA_GET_BE16(udp) != 53 || WPA_GET_BE16(udp + 2) !=
      49152 + (WPA_GET_BE16(nonce + 2) & 16383) || WPA_GET_BE16(udp + 4) != udpLength ||
      (WPA_GET_BE16(udp + 6) && internetChecksum(udp, udpLength, sum)) ||
      memcmp(dns, nonce, 2) || (WPA_GET_BE16(dns + 2) & 0xfa0f) != 0x8000) return false;
  // Native resolver parser handles DNS bounds and compressed names, not a new resolver.
  ns_msg message; ns_rr record;
  if (ns_initparse(dns, (int)udpLength - 8, &message) || ns_msg_count(message, ns_s_qd) != 1 ||
      ns_parserr(&message, ns_s_qd, 0, &record) || strcasecmp(ns_rr_name(record), "example.com") ||
      ns_rr_type(record) != ns_t_a || ns_rr_class(record) != ns_c_in) return false;
  bool found = false;
  for (int i = 0; i < ns_msg_count(message, ns_s_an); i++) {
    if (ns_parserr(&message, ns_s_an, i, &record)) return false;
    if (ns_rr_type(record) == ns_t_a && ns_rr_class(record) == ns_c_in &&
        !strcasecmp(ns_rr_name(record), "example.com") && ns_rr_rdlen(record) == 4 &&
        unicastIp(WPA_GET_BE32(ns_rr_rdata(record)))) found = true;
  }
  return found;
}

// fw-bench: an in-process traffic source in place of utun and its root helper.
// The thread owns the far end of the tunnel.fd socketpair and never touches
// libusb or Wi-Fi state, so ipTest runs its normal tunnel loop unchanged.
// UDP payload = seven big-endian words: magic, type, run, token, a, b, c.
enum { BENCH_MAGIC = 0x54325542, BENCH_PORT = 47800, BENCH_REPLY = 0x80,
       BENCH_HELLO = 1, BENCH_UPLOAD, BENCH_REPORT, BENCH_DOWNLOAD, BENCH_END,
       BENCH_PAYLOAD = 1400, BENCH_PACKETS = 1 << 22, BENCH_PROBES = 200, BENCH_WINDOW = 64,
       // ponytail: fixed offer, above any HT20 rate. For HT40/VHT use the MBPS argument of
       // tests/bench-peer.py: it applies to this binary and to an older baseline alike.
       BENCH_OFFERED_KBPS = 80000 };
struct BenchRate { bool measured; uint64_t sent, received; double seconds; };
static struct {
  int fd, control; // Far ends of tunnel.fd and tunnel.control.
  pthread_t thread;
  bool running, answered, udp, flood;
  _Atomic bool stop, done;
  uint32_t own, peer, run, token;
  unsigned probes, probesSent, rttCount;
  uint64_t durationUs, waitUs;
  uint32_t rttUs[BENCH_PROBES];
  struct BenchRate up, down, echo;
  // Copied by ipTest for the final line.
  char mode[64], blockAck[480];
  uint64_t dropped;
} bench = {.fd=-1, .control=-1, .probes=BENCH_PROBES, .durationUs=10000000, .waitUs=1000000};
static uint8_t benchSeen[BENCH_PACKETS / 8];

static uint64_t benchUs(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000; }

// Body starts at out + 24 (UDP/ICMP header included, checksum field zero).
static size_t benchFrame(uint8_t out[1504], uint32_t source, uint32_t destination,
                         unsigned protocol, size_t length) {
  uint8_t *ip = out + 4, *body = ip + 20;
  WPA_PUT_BE32(out, AF_INET); memset(ip, 0, 20);
  ip[0] = 0x45; ip[6] = 0x40; ip[8] = 64; ip[9] = protocol;
  WPA_PUT_BE16(ip + 2, 20 + length);
  WPA_PUT_BE32(ip + 12, source); WPA_PUT_BE32(ip + 16, destination);
  WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  uint32_t sum = protocol == 17 ? (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)length) : 0;
  uint16_t check = internetChecksum(body, length, sum);
  WPA_PUT_BE16(body + (protocol == 17 ? 6 : 2), protocol == 17 && !check ? 0xffff : check);
  return 24 + length;
}

static size_t benchUdp(uint8_t out[1504], uint32_t source, uint32_t destination,
                       const uint32_t words[7], size_t payload) {
  uint8_t *udp = out + 24;
  memset(udp, 0, 8 + payload);
  WPA_PUT_BE16(udp, BENCH_PORT); WPA_PUT_BE16(udp + 2, BENCH_PORT); WPA_PUT_BE16(udp + 4, 8 + payload);
  for (unsigned i = 0; i < 7; i++) WPA_PUT_BE32(udp + 8 + 4 * i, words[i]);
  return benchFrame(out, source, destination, 17, 8 + payload);
}

// tunnelInbound already checked addresses, length and the IP header checksum.
static const uint8_t *benchBody(const uint8_t *frame, size_t length, unsigned protocol, size_t *size) {
  const uint8_t *ip = frame + 4;
  size_t header = (ip[0] & 15) * 4;
  if (length < 4 + header + 8 || ip[9] != protocol || (WPA_GET_BE16(ip + 6) & 0x3fff)) return NULL;
  const uint8_t *body = ip + header;
  *size = length - 4 - header;
  uint32_t sum = protocol == 17 ? (uint16_t)~internetChecksum(ip + 12, 8, 17 + (uint32_t)*size) : 0;
  if (protocol == 17 && (WPA_GET_BE16(body + 4) != *size || !WPA_GET_BE16(body + 6))) return NULL;
  return internetChecksum(body, *size, sum) ? NULL : body;
}

// Returns the UDP payload size of a message for this run, or zero.
static size_t benchWords(const uint8_t *frame, size_t length, uint32_t words[7]) {
  size_t size;
  const uint8_t *udp = benchBody(frame, length, 17, &size);
  if (!udp || size < 36 || WPA_GET_BE16(udp) != BENCH_PORT || WPA_GET_BE16(udp + 2) != BENCH_PORT) return 0;
  for (unsigned i = 0; i < 7; i++) words[i] = WPA_GET_BE32(udp + 8 + 4 * i);
  return words[0] == BENCH_MAGIC && words[2] == bench.run ? size - 8 : 0;
}

// A full queue waits, as a blocking application would; it is not counted as loss.
static bool benchSend(const uint8_t *frame, size_t length) {
  while (!bench.stop) {
    ssize_t sent = send(bench.fd, frame, length, 0);
    if (sent == (ssize_t)length) return true;
    if (sent >= 0 || (errno != ENOBUFS && errno != EAGAIN && errno != EINTR)) return false;
    usleep(200);
  }
  return false;
}

static size_t benchReceive(uint8_t frame[1504], uint64_t deadline) {
  while (!bench.stop) {
    ssize_t length = recv(bench.fd, frame, 1504, 0);
    if (length > 0) return (size_t)length;
    uint64_t now = benchUs();
    if (now >= deadline || (errno != EAGAIN && errno != EINTR)) break;
    uint64_t wait = (deadline - now + 999) / 1000;
    struct pollfd p = {.fd=bench.fd, .events=POLLIN};
    (void)poll(&p, 1, wait < 50 ? (int)wait : 50); // Notice stop within 50 ms.
  }
  return 0;
}

static bool benchMessage(uint32_t type, uint32_t a, uint32_t b, uint32_t c, size_t payload) {
  uint8_t frame[1504];
  const uint32_t words[7] = {BENCH_MAGIC, type, bench.run, bench.token, a, b, c};
  return benchSend(frame, benchUdp(frame, bench.own, bench.peer, words, payload));
}

static bool benchAsk(uint32_t type, unsigned attempts, uint32_t words[7]) {
  uint8_t frame[1504]; size_t length;
  while (attempts-- && benchMessage(type, 0, 0, 0, 28)) {
    uint64_t deadline = benchUs() + bench.waitUs;
    while ((length = benchReceive(frame, deadline)))
      if (benchWords(frame, length, words) && words[1] == (type | BENCH_REPLY)) return true;
  }
  return false;
}

static bool benchEcho(uint16_t sequence, size_t payload) {
  uint8_t frame[1504] = {0}, *icmp = frame + 24;
  icmp[0] = 8;
  WPA_PUT_BE16(icmp + 4, bench.run); WPA_PUT_BE16(icmp + 6, sequence);
  return benchSend(frame, benchFrame(frame, bench.own, bench.peer, 1, 8 + payload));
}

// Returns the sequence number of our echo reply, or -1.
static int benchEchoReply(const uint8_t *frame, size_t length, size_t payload) {
  size_t size;
  const uint8_t *icmp = benchBody(frame, length, 1, &size);
  return icmp && size == 8 + payload && !icmp[0] && !icmp[1] &&
    WPA_GET_BE16(icmp + 4) == (bench.run & 0xffff) ? WPA_GET_BE16(icmp + 6) : -1;
}

// One probe in flight, so the link is idle when each one starts.
static bool benchProbe(uint16_t sequence, uint32_t *rtt) {
  uint8_t frame[1504]; size_t length;
  uint64_t start = benchUs();
  if (!benchEcho(sequence, 56)) return false;
  while ((length = benchReceive(frame, start + bench.waitUs)))
    if (benchEchoReply(frame, length, 56) == sequence) { *rtt = (uint32_t)(benchUs() - start); return true; }
  return false;
}

// Goodput time is the longer of the sending window and the receiver's first-to-last
// span: a stalled link and a late queue drain both lower the result.
static double benchSeconds(uint64_t windowUs, uint64_t spanUs) {
  return (windowUs > spanUs ? windowUs : spanUs) / 1e6;
}

static void benchUpload(void) {
  uint32_t sequence = 0, words[7];
  uint64_t start = benchUs();
  while (benchUs() - start < bench.durationUs && sequence < BENCH_PACKETS &&
         benchMessage(BENCH_UPLOAD, sequence, 0, 0, BENCH_PAYLOAD)) sequence++;
  uint64_t window = benchUs() - start;
  // The report request queues behind all data; allow a slow link to drain it.
  if (!benchAsk(BENCH_REPORT, 20, words) || words[4] > sequence) {
    if (!bench.stop) puts("bench: no valid upload count from the peer; upload is not measured");
    return;
  }
  bench.up = (struct BenchRate){sequence > 0, sequence, words[4], benchSeconds(window, words[6])};
}

static void benchDownload(void) {
  uint8_t frame[1504]; size_t length;
  uint32_t words[7];
  uint64_t first = 0, last = 0, count = 0;
  memset(benchSeen, 0, sizeof(benchSeen));
  for (unsigned attempt = 0; attempt < 5 && !first; attempt++) {
    // The peer ignores a repeated request for the same run.
    if (!benchMessage(BENCH_DOWNLOAD, (uint32_t)(bench.durationUs / 1000), BENCH_PAYLOAD,
                      BENCH_OFFERED_KBPS, 28)) return;
    uint64_t deadline = benchUs() + bench.waitUs;
    while (benchUs() < deadline && (length = benchReceive(frame, deadline))) {
      if (benchWords(frame, length, words) != BENCH_PAYLOAD || words[4] >= BENCH_PACKETS ||
          words[1] != (BENCH_DOWNLOAD | BENCH_REPLY)) continue;
      last = benchUs();
      if (!first) { first = last; deadline = first + bench.durationUs + bench.waitUs; }
      uint8_t bit = 1u << (words[4] & 7);
      if (!(benchSeen[words[4] >> 3] & bit)) { benchSeen[words[4] >> 3] |= bit; count++; }
    }
  }
  if (!benchAsk(BENCH_END, 10, words) || !words[4] || words[4] < count) {
    if (!bench.stop) puts("bench: no valid download total from the peer; download is not measured");
    return;
  }
  bench.down = (struct BenchRate){true, words[4], count, benchSeconds(bench.durationUs, last - first)};
}

// Fallback without a UDP peer: self-clocked large echoes, payload counted one way.
static void benchFlood(void) {
  struct { uint64_t at; uint16_t sequence; } slots[BENCH_WINDOW] = {0};
  uint8_t frame[1504]; size_t length;
  uint16_t next = 0;
  uint64_t start = benchUs(), last = start, sent = 0, received = 0;
  while (!bench.stop) {
    uint64_t now = benchUs();
    bool sending = now - start < bench.durationUs, waiting = false;
    for (unsigned i = 0; i < BENCH_WINDOW; i++) {
      if (slots[i].at && now - slots[i].at >= bench.waitUs) slots[i].at = 0; // Lost.
      if (!slots[i].at && sending && benchEcho(next, BENCH_PAYLOAD)) {
        slots[i].at = now; slots[i].sequence = next++; sent++;
      }
      waiting = waiting || slots[i].at;
    }
    if (!sending && !waiting) break;
    for (length = benchReceive(frame, now + 10000); length; length = benchReceive(frame, 0)) {
      int sequence = benchEchoReply(frame, length, BENCH_PAYLOAD);
      for (unsigned i = 0; i < BENCH_WINDOW; i++)
        if (slots[i].at && slots[i].sequence == sequence) { slots[i].at = 0; received++; last = benchUs(); }
    }
  }
  if (!bench.stop)
    bench.echo = (struct BenchRate){sent > 0, sent, received, benchSeconds(bench.durationUs, last - start)};
}

static void *benchRun(void *unused) {
  (void)unused;
  uint32_t words[7], rtt;
  bool echo = false;
  // Uncounted warm-up: the first packets also pay for neighbor resolution.
  for (unsigned i = 0; i < 5 && !echo && !bench.stop; i++) echo = benchProbe(0xff00 + i, &rtt);
  bench.udp = benchAsk(BENCH_HELLO, 5, words);
  if (bench.udp) bench.token = words[3];
  bench.answered = echo || bench.udp;
  if (bench.stop) return NULL;
  if (!bench.answered) puts("bench: peer unreachable: no ICMP echo reply and no answer from tests/bench-peer.py");
  if (echo) {
    printf("bench: RTT, up to %u ICMP echo probes with random spacing\n", bench.probes);
    // Time limit: lost probes must not push the download past the 60 s ARP refresh.
    uint64_t start = benchUs();
    for (unsigned i = 0; i < bench.probes && benchUs() - start < 25000000 && !bench.stop; i++) {
      // Random gap over one beacon interval (102.4 ms), so probes do not lock to it.
      usleep(1000 + arc4random_uniform(110000));
      if (benchProbe((uint16_t)i, &rtt)) bench.rttUs[bench.rttCount++] = rtt;
      bench.probesSent++;
    }
  } else if (bench.answered) puts("bench: peer does not answer ICMP echo; RTT is not measured");
  if (bench.udp) {
    if (!bench.stop) puts("bench: UDP upload, counted by the peer");
    benchUpload();
    if (!bench.stop) puts("bench: UDP download, counted by the driver");
    benchDownload();
  } else if (echo) {
    puts("bench: UDP PEER DID NOT ANSWER: upload and download are not measured (run tests/bench-peer.py on the peer)");
    if (bench.flood) { puts("bench: measuring large ICMP echo goodput instead"); benchFlood(); }
    else puts("bench: PEER_IP is a public address; large echo test skipped");
  }
  if (!bench.stop) bench.done = true;
  return NULL;
}

static int benchOpen(uint32_t own) {
  int data[2], control[2];
  if (tunnel.fd >= 0 || tunnel.control >= 0 || bench.running) return -1;
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, data)) return -1;
  tunnel.fd = data[0]; bench.fd = data[1];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, control)) return -1;
  tunnel.control = control[0]; bench.control = control[1]; // Absorbs helper heartbeats.
  const int buffer = 1 << 20, all[] = {data[0], data[1], control[0], control[1]};
  for (unsigned i = 0; i < COUNT(all); i++)
    if (fcntl(all[i], F_SETFD, FD_CLOEXEC) || fcntl(all[i], F_SETFL, O_NONBLOCK) ||
        setsockopt(all[i], SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) ||
        setsockopt(all[i], SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer))) return -1;
  uint32_t peer = tunnel.remote;
  bench.own = own; bench.peer = peer; bench.run = arc4random(); bench.token = 0;
  bench.flood = peer >> 24 == 10 || peer >> 20 == 0xac1 || peer >> 16 == 0xc0a8 ||
    peer >> 22 == 0x191; // Private and shared (100.64/10) ranges only.
  bench.answered = bench.udp = false; bench.stop = bench.done = false;
  bench.probesSent = bench.rttCount = 0;
  bench.up = bench.down = bench.echo = (struct BenchRate){0};
  if (pthread_create(&bench.thread, NULL, benchRun, NULL)) return -1;
  bench.running = true;
  printf("bench ready: peer=%u.%u.%u.%u phase=%.1fs; in-process traffic, no utun and no privileged helper\n",
         peer >> 24, (peer >> 16) & 255, (peer >> 8) & 255, peer & 255, bench.durationUs / 1e6);
  return 0;
}

static void benchClose(void) {
  bench.stop = true;
  if (bench.running) pthread_join(bench.thread, NULL);
  bench.running = false;
  int *all[] = {&tunnel.fd, &tunnel.control, &bench.fd, &bench.control};
  for (unsigned i = 0; i < COUNT(all); i++) if (*all[i] >= 0) { close(*all[i]); *all[i] = -1; }
}

static int benchOrder(const void *a, const void *b) {
  uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
  return (x > y) - (x < y);
}

// Nearest-rank percentile in milliseconds; samples are sorted.
static double benchPercentile(unsigned percent) {
  return bench.rttUs[(bench.rttCount * percent + 99) / 100 - 1] / 1000.0;
}

static void benchPrintRate(const char *name, const struct BenchRate *rate) {
  if (!rate->measured) { printf(" %s_mbps=na %s_loss_pct=na", name, name); return; }
  printf(" %s_mbps=%.3f %s_loss_pct=%.2f %s_sent=%llu %s_received=%llu %s_seconds=%.3f",
         name, rate->received * BENCH_PAYLOAD * 8 / rate->seconds / 1e6,
         name, 100.0 * (rate->sent - rate->received) / rate->sent,
         name, (unsigned long long)rate->sent, name, (unsigned long long)rate->received,
         name, rate->seconds);
}

// Call after benchClose: the thread no longer writes these results.
static void benchReport(void) {
  bool complete = bench.probesSent && (bench.udp ? bench.up.measured && bench.down.measured :
                                       tunnel.gateway && bench.echo.measured);
  printf("BENCH status=%s %s peer=%u.%u.%u.%u peer_type=%s",
         !bench.mode[0] ? "not_started" : !bench.done ? "interrupted" :
         !bench.answered ? "unreachable" : complete ? "ok" : "partial",
         bench.mode[0] ? bench.mode : "mode=na", bench.peer >> 24, (bench.peer >> 16) & 255,
         (bench.peer >> 8) & 255, bench.peer & 255, bench.udp ? "udp" : bench.answered ? "icmp" : "none");
  if (bench.rttCount) {
    qsort(bench.rttUs, bench.rttCount, sizeof(bench.rttUs[0]), benchOrder);
    printf(" rtt_p50_ms=%.3f rtt_p99_ms=%.3f rtt_max_ms=%.3f",
           benchPercentile(50), benchPercentile(99), benchPercentile(100));
  } else printf(" rtt_p50_ms=na rtt_p99_ms=na rtt_max_ms=na");
  if (bench.probesSent) printf(" rtt_loss_pct=%.2f rtt_probes=%u",
    100.0 * (bench.probesSent - bench.rttCount) / bench.probesSent, bench.probesSent);
  else printf(" rtt_loss_pct=na rtt_probes=0");
  benchPrintRate("up", &bench.up);
  benchPrintRate("down", &bench.down);
  if (bench.down.measured) printf(" down_offered_mbps=%.3f",
    (double)bench.down.sent * BENCH_PAYLOAD * 8 / bench.durationUs);
  benchPrintRate("echo", &bench.echo);
  printf(" usb_out_frames=%llu usb_out_mean_us=%.1f usb_out_max_us=%.1f tunnel_dropped=%llu%s\n",
         (unsigned long long)usbOut.frames, usbOut.frames ? usbOut.totalNs / 1e3 / usbOut.frames : 0,
         usbOut.maxNs / 1e3, (unsigned long long)bench.dropped, bench.blockAck);
}

static bool benchFixtureDeliver(const uint8_t *frame, size_t length) {
  uint8_t plain[1508] = {0xaa,0xaa,3,0,0,0,8,0}, out[1504];
  memcpy(plain + 8, frame + 4, length - 4);
  return tunnelInbound(plain, length + 4, bench.own, bench.peer, 0xffffff00, out) == length &&
    !memcmp(frame, out, length) && send(tunnel.fd, out, length, 0) == (ssize_t)length;
}

// Real generator thread and socketpair; this loop plays the driver and the peer.
static int benchSelftest(void) {
  const uint32_t own = 0xc0a80002, peer = 0xc0a80003;
  struct Tunnel saved = tunnel;
  int result = 1;
  tunnel.remote = peer; tunnel.bench = true;
  bench.probes = 5; bench.durationUs = 100000;
  for (unsigned scenario = 0; scenario < 4; scenario++) { // UDP, ICMP only, silent, stopped early.
    unsigned uploads = 0, counted = 0, echoes = 0, delivered = 0;
    bench.waitUs = scenario == 2 ? 10000 : 200000;
    if (benchOpen(own) || benchOpen(own) != -1) goto done;
    while (!bench.done && !(scenario == 3 && delivered)) {
      uint8_t frame[1504], wrapped[1508];
      struct pollfd p = {.fd=tunnel.fd, .events=POLLIN};
      if (poll(&p, 1, 10) <= 0) continue;
      ssize_t received = recv(tunnel.fd, frame, sizeof(frame), 0);
      if (received < 32) goto done;
      size_t length = (size_t)received, size;
      if (tunnelOutbound(frame, length, own, peer, wrapped) != length + 4 ||
          memcmp(wrapped + 8, frame + 4, length - 4)) goto done;
      if (scenario == 2) continue;
      const uint8_t *body = benchBody(frame, length, frame[13], &size);
      if (!body) goto done;
      if (frame[13] == 1) {
        if (size > 1000 && ++echoes % 4 == 0) continue; // Lose every fourth large echo.
        frame[24] = 0; WPA_PUT_BE16(frame + 26, 0);
        if (!benchFixtureDeliver(frame, benchFrame(frame, peer, own, 1, size))) goto done;
        delivered++; continue;
      }
      uint32_t words[7];
      size_t payload = benchWords(frame, length, words);
      if (!payload) goto done;
      if (scenario) continue;
      if (words[3] != (words[1] == BENCH_HELLO ? 0u : 0x1234u)) goto done;
      if (words[1] == BENCH_UPLOAD) {
        if (payload != BENCH_PAYLOAD || words[4] != uploads) goto done;
        if (uploads++ % 4) counted++;
        continue;
      }
      if (words[1] == BENCH_DOWNLOAD) {
        if (words[4] != 100 || words[5] != BENCH_PAYLOAD) goto done;
        words[1] |= BENCH_REPLY;
        for (unsigned i = 0; i < 100; i++) {
          words[4] = i; words[2] ^= i % 4 == 0; // Every fourth belongs to another run.
          size = benchUdp(frame, peer, own, words, BENCH_PAYLOAD);
          if (!benchFixtureDeliver(frame, size) || !benchFixtureDeliver(frame, size)) goto done; // Duplicate.
          words[2] ^= i % 4 == 0;
        }
        continue;
      }
      if (words[1] == BENCH_HELLO) words[3] = 0x1234;
      words[4] = words[1] == BENCH_REPORT ? counted : 100;
      words[6] = 2000000; // Peer span longer than the window must set the time.
      words[1] |= BENCH_REPLY;
      if (!benchFixtureDeliver(frame, benchUdp(frame, peer, own, words, 28))) goto done;
    }
    benchClose();
    if (tunnel.fd != -1 || tunnel.control != -1 || bench.fd != -1 || bench.control != -1 ||
        bench.done != (scenario != 3) || bench.udp != !scenario) goto done;
    if (scenario != 3 && bench.answered != (scenario < 2)) goto done; // Early stop leaves this open.
    if (scenario < 2 && (bench.rttCount != 5 || bench.probesSent != 5)) goto done;
    if (scenario == 0 && (!bench.up.measured || bench.up.sent != uploads || bench.up.received != counted ||
        bench.up.seconds != 2 || !bench.down.measured || bench.down.sent != 100 ||
        bench.down.received != 75 || bench.down.seconds < 0.1 || bench.echo.measured)) goto done;
    if (scenario == 1 && (bench.up.measured || bench.down.measured || !bench.echo.measured ||
        bench.echo.sent != echoes || bench.echo.received != echoes - echoes / 4 ||
        bench.echo.seconds < 0.1)) goto done;
    if (scenario >= 2 && (bench.rttCount || bench.up.measured || bench.down.measured || bench.echo.measured)) goto done;
  }
  bench.rttCount = 200;
  for (unsigned i = 0; i < 200; i++) bench.rttUs[i] = (i + 1) * 1000;
  if (benchPercentile(50) != 100 || benchPercentile(99) != 198 || benchPercentile(100) != 200 ||
      benchSeconds(3000000, 1000000) != 3) goto done;
  puts("PASS: fw-bench generator frames, RTT, delivered-only goodput, loss, duplicates, ICMP fallback and early stop");
  result = 0;
done:
  benchClose();
  tunnel = saved;
  return result;
}

static int ipSelftest(void) {
  // Aggregate address 3 is not the source of each contained Ethernet packet.
  uint8_t aggregate[102] = {0}, aggregateHeader[26] = {0x88,0x42};
  const uint8_t recipient[] = {2,0,0,0,0,2}, senders[][6] = {{2,0,0,0,0,1}, {2,0,0,0,0,3}};
  memcpy(aggregateHeader + 4, recipient, 6); aggregateHeader[24] = 0x80;
  struct Msdu parts[MAX_RX_MSDUS];
  for (unsigned i = 0; i < 2; i++) {
    uint8_t *sub = aggregate + 52 * i;
    memcpy(sub, recipient, 6); memcpy(sub + 6, senders[i], 6);
    WPA_PUT_BE16(sub + 12, 36);
    arpPacket(sub + 14, 2, senders[i], 0xc0000201 + i, recipient, 0xc0000202);
  }
  if (splitMsdu(aggregateHeader, aggregate, sizeof(aggregate), recipient, parts) != 2) return 1;
  for (unsigned i = 0; i < 2; i++)
    if (!validArp(parts[i].data, parts[i].length, parts[i].source) ||
        validArp(parts[i].data, parts[i].length, aggregateHeader + 16)) return 1;
  struct DhcpLease lease = {.address=0xc0000202, .router=0xc0000201,
    .mask=0xffffff00, .seconds=60};
  if (!usableLease(&lease)) return 1;
  const uint32_t invalidMasks[] = {0,0xffffffff,0xfffffffe,0xff00ff00};
  for (unsigned i = 0; i < COUNT(invalidMasks); i++) {
    lease.mask = invalidMasks[i];
    if (usableLease(&lease)) return 1;
  }
  lease.mask = 0xffffff00; lease.router = 0xc0000301;
  if (usableLease(&lease)) return 1;
  lease.router = 0xc0000201; lease.address = 0xc00002ff;
  if (usableLease(&lease)) return 1;
  lease.address = 0xc0000202; lease.seconds = 29;
  if (usableLease(&lease)) return 1;
  uint8_t own[] = {2,0,0,0,0,2}, peer[] = {2,0,0,0,0,1}, packet[81], nonce[4];
  for (unsigned i = 0; i < sizeof(nonce); i++) nonce[i] = i + 1;
  arpPacket(packet, 2, peer, lease.router, own, lease.address);
  if (!validArp(packet, 36, peer) || validArp(packet, 36, own) ||
      WPA_GET_BE32(packet + 22) != lease.router || memcmp(packet + 26, own, 6)) return 1;
  for (size_t i = 0; i < 36; i++) if (validArp(packet, i, peer)) return 1;
  struct Gateway neighbor = {.mac={2,0,0,0,0,9}, .confirmedAt=1000};
  if (gatewayDue(&neighbor, 60999) || gatewayDue(&neighbor, 61000) != 1 ||
      neighbor.probes != 1 || neighbor.nextProbe != 63000 || gatewayDue(&neighbor, 62999)) return 1;
  struct Gateway pending = neighbor;
  for (size_t length = 0; length < 36; length++) {
    if (gatewayReply(&neighbor, &lease, own, packet, length, peer, 61001) ||
        memcmp(&neighbor, &pending, sizeof(neighbor))) return 1;
  }
  const unsigned badNeighborOffsets[] = {0,15,16,22,26,32};
  for (unsigned i = 0; i < COUNT(badNeighborOffsets); i++) {
    packet[badNeighborOffsets[i]] ^= 1;
    if (gatewayReply(&neighbor, &lease, own, packet, 36, peer, 61001) ||
        memcmp(&neighbor, &pending, sizeof(neighbor))) return 1;
    packet[badNeighborOffsets[i]] ^= 1;
  }
  if (gatewayReply(&neighbor, &lease, own, packet, 36, own, 61001) ||
      gatewayReply(&neighbor, &lease, own, packet, 36, peer, UINT64_MAX) ||
      gatewayReply(&neighbor, &lease, own, packet, 36, peer, 60999) ||
      !gatewayReply(&neighbor, &lease, own, packet, 36, peer, 61001) ||
      memcmp(neighbor.mac, peer, 6) || neighbor.confirmedAt != 61001 || neighbor.probes ||
      gatewayReply(&neighbor, &lease, own, packet, 36, peer, 61002) ||
      gatewayDue(&neighbor, 121000) || gatewayDue(&neighbor, 121001) != 1) return 1;
  neighbor = pending;
  if (gatewayDue(&neighbor, 60999) != LIBUSB_ERROR_IO ||
      gatewayDue(&neighbor, 63000) != 1 || gatewayDue(&neighbor, 65000) != 1 ||
      gatewayDue(&neighbor, 66999) || gatewayDue(&neighbor, 67000) != LIBUSB_ERROR_TIMEOUT ||
      gatewayReply(&neighbor, &lease, own, packet, 36, peer, 67000) ||
      gatewayDue(&neighbor, UINT64_MAX) != LIBUSB_ERROR_IO) return 1;
  puts("PASS: gateway refresh timing, retry bound, replacement, addressed replies and invalid-clock rejection");
  const unsigned badArpOffsets[] = {0,8,10,12,13,14,16};
  for (unsigned i = 0; i < COUNT(badArpOffsets); i++) {
    unsigned offset = badArpOffsets[i]; uint8_t saved = packet[offset];
    packet[offset] ^= 0x80;
    if (validArp(packet, 36, peer)) return 1;
    packet[offset] = saved;
  }
  dnsPacket(packet, lease.router, lease.address, nonce);
  // Independent transformation from generated request to matching reply.
  WPA_PUT_BE16(packet + 30, WPA_GET_BE16(packet + 28)); WPA_PUT_BE16(packet + 28, 53);
  WPA_PUT_BE16(packet + 10, 73); WPA_PUT_BE16(packet + 18, 0);
  WPA_PUT_BE16(packet + 18, internetChecksum(packet + 8, 20, 0));
  WPA_PUT_BE16(packet + 32, 53); WPA_PUT_BE16(packet + 34, 0);
  WPA_PUT_BE16(packet + 38, 0x8180); WPA_PUT_BE16(packet + 42, 1);
  const uint8_t answer[] = {0xc0,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1};
  memcpy(packet + 65, answer, sizeof(answer));
  uint32_t sum = (uint16_t)~internetChecksum(packet + 20, 8, 17 + 53);
  WPA_PUT_BE16(packet + 34, internetChecksum(packet + 28, 53, sum));
  if (!dnsReply(packet, sizeof(packet), lease.address, lease.router, nonce) ||
      dnsReply(packet, sizeof(packet), lease.router, lease.address, nonce)) return 1;
  nonce[0] ^= 1;
  if (dnsReply(packet, sizeof(packet), lease.address, lease.router, nonce)) return 1;
  nonce[0] ^= 1;
  for (size_t i = 0; i < sizeof(packet); i++)
    if (dnsReply(packet, i, lease.address, lease.router, nonce)) return 1;
  for (unsigned i = 0; i < sizeof(packet); i++) {
    packet[i] ^= 1;
    if (dnsReply(packet, sizeof(packet), lease.address, lease.router, nonce)) return 1;
    packet[i] ^= 1;
  }
  // IPv4 permits zero UDP checksum. Reach the DNS parser with malformed flags,
  // counts, question, compression (including a cycle), type/class and RDATA size.
  WPA_PUT_BE16(packet + 34, 0);
  if (!dnsReply(packet, sizeof(packet), lease.address, lease.router, nonce)) return 1;
  const unsigned badDnsOffsets[] = {38,39,42,48,65,66,68,70,76};
  const uint8_t badDnsMasks[] = {0x80,3,1,0x80,0x40,0x11,1,1,1};
  for (unsigned i = 0; i < COUNT(badDnsOffsets); i++) {
    packet[badDnsOffsets[i]] ^= badDnsMasks[i];
    if (dnsReply(packet, sizeof(packet), lease.address, lease.router, nonce)) return 1;
    packet[badDnsOffsets[i]] ^= badDnsMasks[i];
  }
  uint8_t framed[1504], wrapped[1508];
  dnsPacket(packet, lease.address, 0x01010101, nonce);
  WPA_PUT_BE32(framed, AF_INET); memcpy(framed + 4, packet + 8, 57);
  if (tunnelOutbound(framed, 61, lease.address, 0x01010101, wrapped) != 65 || memcmp(wrapped, packet, 65) ||
      tunnelOutbound(framed, 61, lease.router, 0x01010101, wrapped) ||
      tunnelOutbound(framed, 61, lease.address, 0x08080808, wrapped)) return 1;
  for (size_t n = 0; n < 61; n++) if (tunnelOutbound(framed, n, lease.address, 0x01010101, wrapped)) return 1;
  for (unsigned i = 0; i < 24; i++) {
    framed[i] ^= 1;
    if (tunnelOutbound(framed, 61, lease.address, 0x01010101, wrapped)) return 1;
    framed[i] ^= 1;
  }
  dnsPacket(packet, 0x01010101, lease.address, nonce);
  if (tunnelInbound(packet, 65, lease.address, 0x01010101, lease.mask, framed) != 61 || WPA_GET_BE32(framed) != AF_INET ||
      memcmp(framed + 4, packet + 8, 57) || tunnelInbound(packet, 65, lease.router, 0x01010101, lease.mask, framed) ||
      tunnelInbound(packet, 65, lease.address, 0x08080808, lease.mask, framed)) return 1;
  for (size_t n = 0; n < 65; n++) if (tunnelInbound(packet, n, lease.address, 0x01010101, lease.mask, framed)) return 1;
  for (unsigned i = 0; i < 28; i++) {
    packet[i] ^= 1;
    if (tunnelInbound(packet, 65, lease.address, 0x01010101, lease.mask, framed)) return 1;
    packet[i] ^= 1;
  }
  puts("PASS: IPv4 lease/subnet, ARP identity/bounds and correlated UDP/DNS reply checks");
  puts("PASS: utun IPv4 family, length, checksum, address constraints and raw payload preservation");
  const uint32_t peers[] = {0x01010101,0x08080808,0x0a000001,0xc0000201,
    0,0x7f000001,0xe0000001,UINT32_MAX};
  const unsigned protocols[] = {1,6,17,47};
  for (unsigned p = 0; p < COUNT(peers); p++) {
    for (unsigned h = 20; h <= 60; h += 4) {
      for (unsigned proto = 0; proto < COUNT(protocols); proto++) {
        for (unsigned fragment = 0; fragment < 3; fragment++) {
          memset(framed, 0x5a, sizeof(framed));
          WPA_PUT_BE32(framed, AF_INET);
          uint8_t *ip = framed + 4;
          memset(ip, 0, h); ip[0] = 0x40 | h / 4; ip[8] = 64; ip[9] = protocols[proto];
          if (h > 20) memset(ip + 20, 1, h - 20); // NOP options: preserved, not interpreted here.
          WPA_PUT_BE16(ip + 2, 1500);
          WPA_PUT_BE16(ip + 6, fragment == 1 ? 0x2000 : fragment == 2 ? 1 : 0);
          WPA_PUT_BE32(ip + 12, lease.address); WPA_PUT_BE32(ip + 16, peers[p]);
          WPA_PUT_BE16(ip + 10, internetChecksum(ip, h, 0));
          size_t expected = p < 4 || p >= 6 ? 1508 : 0;
          if (tunnelOutbound(framed, sizeof(framed), lease.address, 0, wrapped) != expected ||
              (expected && memcmp(wrapped + 8, ip, 1500)) ||
              tunnelOutbound(framed, sizeof(framed), lease.address, 0x01010101, wrapped) != (p == 0 ? 1508u : 0u)) return 1;
          // Reverse only IP addresses; inbound keeps the host's complete IP datagram.
          WPA_PUT_BE32(ip + 12, peers[p]); WPA_PUT_BE32(ip + 16, lease.address);
          expected = p < 4 ? 1508 : 0; // Multicast is valid only as a destination.
          WPA_PUT_BE16(ip + 10, 0); WPA_PUT_BE16(ip + 10, internetChecksum(ip, h, 0));
          memcpy(wrapped, "\xaa\xaa\x03\0\0\0\x08\0", 8); memcpy(wrapped + 8, ip, 1500);
          uint8_t inbound[1504];
          if (tunnelInbound(wrapped, sizeof(wrapped), lease.address, 0, lease.mask, inbound) != (expected ? 1504u : 0u) ||
              (expected && memcmp(inbound, framed, sizeof(framed))) ||
              tunnelInbound(wrapped, sizeof(wrapped), lease.address, 0x01010101, lease.mask, inbound) != (p == 0 ? 1504u : 0u)) return 1;
        }
      }
    }
  }
  puts("PASS: staged general-unicast IPv4, pinned-policy preservation, full MTU/options/protocol/fragment framing");
  const uint32_t groups[] = {0xe0000001,0xe00000fb,0xe08000fb,0xefffffff};
  const uint8_t groupMacs[][6] = {{1,0,0x5e,0,0,1}, {1,0,0x5e,0,0,0xfb},
    {1,0,0x5e,0,0,0xfb}, {1,0,0x5e,0x7f,0xff,0xff}};
  uint8_t groupMac[6];
  if (ipv4MulticastMac(0xdfffffff, groupMac) || ipv4MulticastMac(0xf0000000, groupMac)) return 1;
  for (unsigned i = 0; i < COUNT(groups); i++) {
    if (!ipv4MulticastMac(groups[i], groupMac) || memcmp(groupMac, groupMacs[i], 6)) return 1;
    dnsPacket(packet, lease.address, groups[i], nonce);
    WPA_PUT_BE32(framed, AF_INET); memcpy(framed + 4, packet + 8, 57);
    if (tunnelOutbound(framed, 61, lease.address, 0, wrapped) != 65 || memcmp(wrapped, packet, 65) ||
        tunnelOutbound(framed, 61, lease.address, 0x01010101, wrapped)) return 1;
    dnsPacket(packet, lease.router, groups[i], nonce);
    if (tunnelInbound(packet, 65, lease.address, 0, lease.mask, framed) != 61 ||
        memcmp(framed + 4, packet + 8, 57) || tunnelInbound(packet, 65, lease.address, lease.router, lease.mask, framed)) return 1;
    dnsPacket(packet, groups[i], lease.address, nonce);
    if (tunnelInbound(packet, 65, lease.address, 0, lease.mask, framed)) return 1;
  }
  puts("PASS: IPv4 multicast mapping, address boundaries, general-mode forwarding and pinned isolation");
  for (unsigned prefix = 1; prefix <= 32; prefix++) {
    uint32_t mask = UINT32_MAX << (32 - prefix), destination = lease.address | ~mask;
    bool valid = prefix <= 30;
    if (broadcastIp(destination, lease.address, mask) != valid ||
        broadcastIp(lease.address, lease.address, mask)) return 1;
    dnsPacket(packet, lease.router, destination, nonce);
    if (tunnelInbound(packet, 65, lease.address, 0, mask, framed) !=
        ((valid || destination == lease.address) ? 61u : 0u)) return 1;
    if (valid) {
      if (tunnelInbound(packet, 65, lease.address, lease.router, mask, framed)) return 1;
      dnsPacket(packet, destination, lease.address, nonce);
      if (tunnelInbound(packet, 65, lease.address, 0, mask, framed)) return 1;
    }
  }
  if (broadcastIp(0xc00002ff, lease.address, 0xff00ff00) ||
      broadcastIp(0xc00002ff, lease.address, 0) ||
      broadcastIp(0xc00003ff, lease.address, lease.mask)) return 1;
  dnsPacket(packet, lease.router, UINT32_MAX, nonce);
  if (tunnelInbound(packet, 65, lease.address, 0, lease.mask, framed) != 61 ||
      memcmp(framed + 4, packet + 8, 57) ||
      tunnelInbound(packet, 65, lease.address, lease.router, lease.mask, framed)) return 1;
  puts("PASS: IPv4 limited/subnet broadcast, mask boundaries, invalid source and pinned isolation");
  // Even a broad DHCP mask cannot turn RFC1122 loopback space into wire broadcast.
  dnsPacket(packet, 0x0a000001, 0x7fffffff, nonce);
  if (broadcastIp(0x7fffffff, 0x0a000002, 0x80000000) ||
      tunnelInbound(packet, 65, 0x0a000002, 0, 0x80000000, framed)) return 1;
  dnsPacket(packet, 0x0a000002, 0x7fffffff, nonce);
  WPA_PUT_BE32(framed, AF_INET); memcpy(framed + 4, packet + 8, 57);
  if (tunnelOutbound(framed, 61, 0x0a000002, 0, wrapped)) return 1;
  puts("PASS: broad subnet masks cannot admit loopback broadcast destinations");
  if (ipv4NextHop(&lease, 0xc0000203)) return 1;
  lease.seconds = 60;
  for (unsigned host = 0; host < 256; host++) {
    uint32_t ip = 0xc0000200 | host;
    if (ipv4NextHop(&lease, ip) != (host && host != 2 && host != 255 ? ip : 0)) return 1;
  }
  if (ipv4NextHop(&lease, 0x08080808) != lease.router || ipv4NextHop(&lease, 0) ||
      ipv4NextHop(&lease, 0x7f000001) || ipv4NextHop(&lease, 0xe0000001)) return 1;
  struct Neighbor cache[8] = {0};
  for (unsigned i = 0; i < 8; i++) {
    struct Neighbor *entry = neighborSlot(cache, 0xc0000203 + i, 1000);
    if (!entry || entry->length || entry->arp.confirmedAt != 1000) return 1;
    entry->length = 1; entry->packet[0] = i + 1;
  }
  if (neighborSlot(cache, 0xc0000210, 1001) || neighborSlot(cache, 0, 1001) ||
      neighborSlot(cache, 0xc0000203, UINT64_MAX)) return 1;
  struct Neighbor *entry = neighborSlot(cache, 0xc0000203, 1001);
  if (!entry || entry->packet[0] != 1 || gatewayDue(&entry->arp, 1001) != 1 ||
      gatewayDue(&entry->arp, 1002)) return 1;
  uint8_t neighborPacket[36];
  arpPacket(neighborPacket, 2, peer, entry->address, own, lease.address);
  if (arpReply(&entry->arp, lease.address, entry->address + 1, own, neighborPacket, 36, peer, 1002) ||
      !arpReply(&entry->arp, lease.address, entry->address, own, neighborPacket, 36, peer, 1002) ||
      gatewayDue(&entry->arp, 61001) || gatewayDue(&entry->arp, 61002) != 1) return 1;
  entry->length = 0;
  if (neighborSlot(cache, 0xc0000210, 61003) != entry || entry->length || entry->packet[0] ||
      unicastMac(entry->arp.mac) || gatewayDue(&entry->arp, 61002) != LIBUSB_ERROR_IO) return 1;
  puts("PASS: IPv4 next-hop boundaries, bounded pending neighbors, solicited ARP, cache expiry and eviction");
  struct Gateway slow = {.confirmedAt=1000};
  for (unsigned attempt = 0; attempt < 3; attempt++) {
    uint64_t started = 1000 + attempt * 3000, completed = started + 1000;
    if (gatewayDue(&slow, started) != 1 || gatewaySent(&slow, completed) ||
        slow.nextProbe != completed + 2000) return 1;
  }
  arpPacket(neighborPacket, 2, peer, 0xc0000203, own, lease.address);
  if (!arpReply(&slow, lease.address, 0xc0000203, own, neighborPacket, 36, peer, 9999) ||
      gatewaySent(&slow, 10000) != LIBUSB_ERROR_IO) return 1;
  slow = (struct Gateway){.probes=1, .nextProbe=3000};
  if (gatewaySent(&slow, 999) != LIBUSB_ERROR_IO ||
      gatewaySent(&slow, UINT64_MAX) != LIBUSB_ERROR_IO) return 1;
  puts("PASS: delayed ARP sends retain full reply window; invalid send clocks rejected");
  return 0;
}

static void leaseFixture(uint8_t packet[336], const uint8_t own[6], uint32_t xid,
                          const struct DhcpLease *lease, bool timers) {
  dhcpPacket(packet, own, xid, 3, lease);
  uint8_t *ip = packet + 8, *b = packet + 36;
  WPA_PUT_BE16(packet + 28, 67); WPA_PUT_BE16(packet + 30, 68);
  WPA_PUT_BE32(ip + 12, lease->server); WPA_PUT_BE32(ip + 16, lease->address);
  WPA_PUT_BE16(ip + 10, 0); WPA_PUT_BE16(ip + 10, internetChecksum(ip, 20, 0));
  WPA_PUT_BE16(packet + 34, 0); // A zero IPv4 UDP checksum is permitted.
  b[0] = 2; WPA_PUT_BE32(b + 16, lease->address);
  memset(b + 240, 0, 60);
  b[240] = 53; b[241] = 1; b[242] = lease->type;
  const struct { uint8_t code; uint32_t value; } fields[] = {
    {54,lease->server}, {51,lease->seconds}, {1,lease->mask}, {3,lease->router},
    {6,lease->dns}, {58,lease->renew}, {59,lease->rebind}
  };
  size_t p = 243;
  for (unsigned i = 0; i < COUNT(fields); i++) {
    if ((i >= 5 && !timers) || (i >= 2 && i <= 4 && !(lease->provided & (1u << (i - 2))))) continue;
    b[p++] = fields[i].code; b[p++] = 4;
    WPA_PUT_BE32(b + p, fields[i].value); p += 4;
  }
  b[p] = 255;
}

static int leaseSelftest(void) {
  uint8_t own[6] = {2,0,0,0,0,2}, packet[336];
  struct DhcpLease lease = {.address=0xc0000202, .server=0xc0000201, .mask=0xffffff00,
    .router=0xc0000201, .dns=0x01010101, .seconds=120, .renew=60, .rebind=105,
    .type=5, .provided=7}, decoded;
  leaseFixture(packet, own, 0x12345678, &lease, false);
  if (decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded) ||
      decoded.renew != 60 || decoded.rebind != 105 || decoded.provided != 7 ||
      !decodeDhcp(packet, sizeof(packet), own, 0x12345679, &decoded)) return 1;
  const uint32_t invalid[][2] = {{0,105},{60,60},{106,105},{60,120}};
  for (unsigned i = 0; i < COUNT(invalid); i++) {
    struct DhcpLease bad = lease; bad.renew = invalid[i][0]; bad.rebind = invalid[i][1];
    leaseFixture(packet, own, 0x12345678, &bad, true);
    if (!decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  }
  for (unsigned mode = DHCP_RENEW; mode <= DHCP_REBIND; mode += 0x100) {
    if (dhcpPacket(packet, own, 0x12345678, mode, &lease) != sizeof(packet) ||
        WPA_GET_BE32(packet + 20) != lease.address ||
        WPA_GET_BE32(packet + 24) != (mode == DHCP_RENEW ? lease.server : UINT32_MAX) ||
        WPA_GET_BE32(packet + 48) != lease.address || WPA_GET_BE16(packet + 46) ||
        packet[278] != 3 || internetChecksum(packet + 8, 20, 0)) return 1;
    uint32_t sum = (uint16_t)~internetChecksum(packet + 20, 8, 17 + 308);
    if (internetChecksum(packet + 28, 308, sum)) return 1;
    bool requestedTimers = false;
    for (size_t p = 276; packet[p] != 255; p += 2 + packet[p + 1]) {
      if (packet[p] == 50 || packet[p] == 54) return 1;
      if (packet[p] == 55) requestedTimers = packet[p + 1] == 6 &&
        packet[p + 6] == 58 && packet[p + 7] == 59;
    }
    if (!requestedTimers) return 1;
  }
  struct LeaseState s = {.lease=lease, .start=1000};
  if (leaseDue(&s, 60999) || leaseDue(&s, 61000) != LEASE_RENEWING ||
      s.next != 83500 || leaseDue(&s, 61001)) return 1;
  s.pending = true; s.requestAt = 61000;
  struct LeaseState copy = s;
  struct DhcpLease reply = lease; reply.server++;
  if (leaseReply(&copy, &reply, 62000) || copy.phase != LEASE_RENEWING) return 1;
  reply = lease; reply.seconds = 240; reply.renew = 120; reply.rebind = 210;
  if (leaseReply(&s, &reply, 65000) != 1 || s.start != 61000 || s.pending ||
      s.renewals != 1 || s.phase != LEASE_BOUND || leaseReply(&s, &reply, 66000)) return 1;
  s = copy;
  if (leaseDue(&s, 106000) != LEASE_REBINDING || s.next != 113500) return 1;
  if (leaseDue(&s, 113500) != LEASE_REBINDING || s.next != 118500) return 1;
  if (leaseDue(&s, 118500) != LEASE_REBINDING || s.next != 121000) return 1;
  reply.server++; reply.provided = 0; reply.mask = reply.router = reply.dns = 0;
  if (leaseReply(&s, &reply, 107000) != 1 || s.lease.server != reply.server ||
      s.lease.mask != lease.mask || s.lease.router != lease.router || s.lease.dns != lease.dns) return 1;
  s = copy; reply = lease; reply.type = 6;
  if (leaseReply(&s, &reply, 62000) != -1 || leaseAlive(&s, 62000) ||
      checkLease(&s, 62000) != SESSION_LEASE_LOST) return 1;
  s = copy; reply = lease; reply.address++;
  if (leaseReply(&s, &reply, 62000) != -1) return 1;
  s = copy; reply = lease; reply.router++;
  if (leaseReply(&s, &reply, 62000) != -1 || checkLease(&s, 62000) != SESSION_LEASE_LOST) return 1;
  s = copy; reply = lease; reply.seconds = 30; reply.renew = 15; reply.rebind = 26;
  if (leaseReply(&s, &reply, 92000) != -1) return 1; // Delayed ACK already expired.
  s = copy;
  if (leaseDue(&s, 121000) != -1 || leaseAlive(&s, 121000) ||
      leaseReply(&s, &lease, 121001)) return 1;
  s = (struct LeaseState){.lease=lease, .start=1000, .phase=LEASE_RENEWING};
  if (leaseDue(&s, 5000) != LEASE_RENEWING) return 1; // Explicit early renewal.
  s.lease.seconds = UINT32_MAX; s.lease.renew = UINT32_MAX / 2;
  s.lease.rebind = (uint64_t)UINT32_MAX * 7 / 8;
  s.phase = LEASE_BOUND;
  if (!leaseAlive(&s, s.start + (uint64_t)UINT32_MAX * 1000 - 1) ||
      leaseDue(&s, s.start + (uint64_t)UINT32_MAX * 1000) ||
      leaseAlive(&s, s.start - 1) || leaseAlive(&s, UINT64_MAX)) return 1;
  s = (struct LeaseState){.lease=lease, .start=1000};
  if (checkLease(&s, 120999) || checkLease(&s, 121000) != SESSION_LEASE_LOST ||
      s.phase != LEASE_EXPIRED ||
      !reconnectAgain(SESSION_LEASE_LOST, true, 10, 0, false, true, true) ||
      reconnectAgain(SESSION_LEASE_LOST, false, 1, 0, false, true, true)) return 1;
  const uint64_t badClock[] = {UINT64_MAX, 999, 59999};
  for (unsigned i = 0; i < COUNT(badClock); i++) {
    s = (struct LeaseState){.lease=lease, .start=1000, .pending=true, .requestAt=60000};
    if (checkLease(&s, badClock[i]) != LIBUSB_ERROR_IO || s.phase != LEASE_EXPIRED ||
        reconnectAgain(LIBUSB_ERROR_IO, true, 1, 0, false, true, true)) return 1;
  }
  puts("PASS: DHCP renewal/rebind wire fields, timers, ACK/NAK correlation, delayed ACK and lease expiry");
  return 0;
}

static int dhcpSelftest(void) {
  uint8_t packet[336], own[6] = {2,0,0,0,0,2};
  struct DhcpLease lease = {.address=0xc0000202, .server=0xc0000201}, decoded;
  if (dhcpPacket(packet, own, 0x12345678, 3, &lease) != sizeof(packet) ||
      internetChecksum(packet + 8, 20, 0)) return 1;
  uint8_t *udp = packet + 28, *b = udp + 8;
  WPA_PUT_BE16(udp, 67); WPA_PUT_BE16(udp + 2, 68); WPA_PUT_BE16(udp + 6, 0);
  b[0] = 2; b[242] = 5; WPA_PUT_BE32(b + 16, lease.address);
  if (decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded) ||
      decoded.type != 5 || decoded.address != lease.address || decoded.server != lease.server ||
      !decodeDhcp(packet, sizeof(packet), own, 0x12345679, &decoded)) return 1;
  uint32_t sum = (uint16_t)~internetChecksum(packet + 20, 8, 17 + 308);
  WPA_PUT_BE16(udp + 6, internetChecksum(udp, 308, sum));
  if (decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  b[28] ^= 1;
  if (!decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  WPA_PUT_BE16(udp + 6, 0);
  if (!decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  b[28] ^= 1;
  b[252] = 54; // A second server identifier must not override the first.
  if (!decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  b[252] = 50; b[241] = 255;
  if (!decodeDhcp(packet, sizeof(packet), own, 0x12345678, &decoded)) return 1;
  for (size_t i = 0; i < sizeof(packet); i++)
    if (!decodeDhcp(packet, i, own, 0x12345678, &decoded)) return 1;
  puts("PASS: DHCP identity, transaction, IP/UDP checksum and truncation checks");
  return 0;
}

// Synthetic AP frames for offline security checks only; never sent to USB.
static size_t wpaFixtureFrame(struct WpaSession *w, unsigned slot, uint64_t pn,
                               const uint8_t *payload, size_t length, uint8_t frame[4096]) {
  if (slot > 4 || !w->keySet[slot] || length > 4000) return 0;
  memset(frame, 0, length + 44);
  frame[0] = 8; frame[1] = 0x42;
  if (slot == 4) memcpy(frame + 4, w->own, 6);
  else memset(frame + 4, 255, 6);
  memcpy(frame + 10, w->ap->bssid, 6); memcpy(frame + 16, w->ap->bssid, 6);
  frame[24] = pn; frame[25] = pn >> 8; frame[27] = 0x20 | (slot == 4 ? 0 : slot << 6);
  for (unsigned i = 2; i < 6; i++) frame[28 + i - 2] = pn >> (8 * i);
  uint8_t aad[24], nonce[13];
  size_t a = ccmpHeader(frame, 24, pn, aad, nonce);
  if (!a || ccm(true, w->keys[slot], nonce, aad, a, payload, length,
                 frame + 32, frame + 32 + length)) return 0;
  return length + 44;
}

// One USB receive record; returns its padded size.
static size_t rxFixtureRecord(uint8_t *out, const uint8_t *frame, size_t length) {
  size_t record = (24 + length + 7) & ~(size_t)7;
  memset(out, 0, record);
  WPA_PUT_LE32(out, (uint32_t)length); out[12] = 12; // MCS0.
  memcpy(out + 24, frame, length);
  return record;
}

// Encrypted QoS MPDU for this station on TID 0.
static size_t qosFixtureRecord(struct WpaSession *w, unsigned sequence, uint64_t pn,
                               const uint8_t *payload, size_t length, uint8_t *out) {
  uint8_t frame[4096], aad[24], nonce[13];
  size_t size = wpaFixtureFrame(w, 4, pn, payload, length, frame);
  if (!size || size + 2 > sizeof(frame)) return 0;
  memmove(frame + 26, frame + 24, size - 24);
  frame[0] = 0x88; WPA_PUT_LE16(frame + 22, sequence << 4); frame[24] = frame[25] = 0;
  size_t a = ccmpHeader(frame, 26, pn, aad, nonce);
  if (!a || ccm(true, w->keys[4], nonce, aad, a, payload, length, frame + 34, frame + 34 + length)) return 0;
  return rxFixtureRecord(out, frame, size + 2);
}

static size_t addbaFixture(const struct WpaSession *w, unsigned token, unsigned parameters,
                           unsigned start, uint8_t frame[37]) {
  memset(frame, 0, 37);
  frame[0] = 0xd0;
  memcpy(frame + 4, w->own, 6); memcpy(frame + 10, w->ap->bssid, 6); memcpy(frame + 16, w->ap->bssid, 6);
  frame[24] = 3; frame[26] = token;
  WPA_PUT_LE16(frame + 27, parameters); WPA_PUT_LE16(frame + 31, start << 4);
  return 37;
}

static struct { uint8_t usb[65536]; size_t used; unsigned got[256], count; } baFixture;

static void baPut(struct WpaSession *w, unsigned sequence, uint64_t pn) {
  uint8_t data[12] = {0xaa,0xaa,3,0,0,0,8,0};
  WPA_PUT_LE32(data + 8, sequence);
  baFixture.used += qosFixtureRecord(w, sequence, pn, data, sizeof(data), baFixture.usb + baFixture.used);
}

static void baPutBar(const struct WpaSession *w, unsigned control, unsigned start) {
  uint8_t bar[24] = {0x84};
  memcpy(bar + 4, w->own, 6); memcpy(bar + 10, w->ap->bssid, 6);
  WPA_PUT_LE16(bar + 16, control); WPA_PUT_LE16(bar + 18, start << 4);
  baFixture.used += rxFixtureRecord(baFixture.usb + baFixture.used, bar, sizeof(bar));
}

// Runs the queued multi-record buffer through the real path; keeps what CCMP accepted.
static void baDrain(struct WpaSession *w, uint64_t now) {
  struct RxRecord rx; uint8_t plain[4096];
  baFixture.count = 0;
  for (size_t offset = 0; nextRx(w, baFixture.usb, baFixture.used, &offset, now, &rx);)
    if (receiveWpa(w, rx.frame, rx.length, plain) == 12 && baFixture.count < COUNT(baFixture.got))
      baFixture.got[baFixture.count++] = WPA_GET_LE32(plain + 8);
  baFixture.used = 0;
}
static bool baExpect(struct WpaSession *w, uint64_t now, unsigned count, const unsigned *expected) {
  baDrain(w, now);
  if (baFixture.count == count && (!count || !memcmp(baFixture.got, expected, count * sizeof(*expected)))) return true;
  fprintf(stderr, "BlockAck fixture: at %llu ms got", (unsigned long long)now);
  for (unsigned i = 0; i < baFixture.count; i++) fprintf(stderr, " %u", baFixture.got[i]);
  fputc('\n', stderr);
  return false;
}
#define BA_EXPECT(now, ...) do { const unsigned e[] = {__VA_ARGS__}; \
  if (!baExpect(&w, now, COUNT(e), e)) return 1; } while (0)
#define BA_NOTHING(now) do { if (!baExpect(&w, now, 0, NULL)) return 1; } while (0)

static int blockAckSelftest(void) {
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=44, .htEnabled=true};
  struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED,
                         .keySet={[4]=true}, .keys={[4]={7}}, .lastLinkMs=monotonicMs()};
  uint8_t request[37], frame[37], plain[4096];
  baPut(&w, 100, 1); baPut(&w, 102, 3); baPut(&w, 101, 2);
  BA_EXPECT(0, 100, 102); // Without an agreement the late retransmission fails the replay check.

  // Every truncation, in an exact allocation, and every wrong header field.
  addbaFixture(&w, 9, 1 | 2 | 256 << 6, 4094, request);
  for (size_t n = 0; n <= 37; n++) {
    uint8_t *exact = malloc(n + !n);
    if (!exact) return 1;
    memcpy(exact, request, n);
    size_t decoded = receiveWpa(&w, exact, n, plain);
    free(exact);
    if (decoded || w.baReplyPending != (n == 37) || w.rxBa[0].active != (n == 37)) return 1;
  }
  const uint8_t response[33] = {0xd0,0,0,0, 2,0,0,0,0,1, 2,0,0,0,0,2, 2,0,0,0,0,1, 0,0, 3,1,9, 0,0, 3,16, 0,0};
  uint8_t descriptor[40]; txDescriptor(descriptor, sizeof(response), 44, 18);
  if (memcmp(w.baReply, descriptor, 40) || memcmp(w.baReply + 40, response, sizeof(response)) ||
      w.rxBa[0].size != 64 || w.rxBa[0].head != 4094 || w.baStats.accepted != 1) return 1;
  const struct { uint8_t at, bits; } wrong[] = {{0,0x40},{1,1},{1,2},{1,4},{1,0x40},{1,0x80},
    {4,4},{10,4},{16,4},{22,1},{24,1},{25,4}};
  for (unsigned i = 0; i < COUNT(wrong); i++) {
    w.baReplyPending = false;
    memcpy(frame, request, sizeof(frame)); frame[27] |= 1 << 2; frame[wrong[i].at] ^= wrong[i].bits;
    if (receiveWpa(&w, frame, sizeof(frame), plain) || w.baReplyPending || w.rxBa[1].active) return 1;
  }
  // Refusals are answered: delayed policy, TID 8..15, no HT, no pairwise key.
  for (unsigned i = 0; i < 4; i++) {
    addbaFixture(&w, 10 + i, (i == 0 ? 0 : 2) | (i == 1 ? 9 : 1) << 2, 0, frame);
    ap.htEnabled = i != 2; w.keySet[4] = i != 3; w.baReplyPending = false;
    if (receiveWpa(&w, frame, sizeof(frame), plain) || !w.baReplyPending || w.rxBa[1].active ||
        w.baReply[66] != 10 + i || WPA_GET_LE16(w.baReply + 67) != 37 ||
        WPA_GET_LE16(w.baReply + 69) != (WPA_GET_LE16(frame + 27) | 64 << 6)) return 1;
  }
  ap.htEnabled = w.keySet[4] = true;
  if (w.baStats.requests != 5 || w.baStats.accepted != 1) return 1;

  memset(w.rxPn, 0, sizeof(w.rxPn));
  baPut(&w, 4093, 1); baPut(&w, 4094, 2); baPut(&w, 0, 4); baPut(&w, 1, 5);
  baPut(&w, 4095, 3); baPut(&w, 4095, 3);
  BA_EXPECT(0, 4093, 4094, 4095, 0, 1); // Before the start, wrap, repair, duplicate.
  if (w.baStats.held != 2 || w.baStats.late != 1 || w.baStats.missing || rxWaitMs(&w) != 100) return 1;
  baPut(&w, 3, 7); BA_NOTHING(10);
  if (rxWaitMs(&w) != 10) return 1;
  BA_NOTHING(59); BA_EXPECT(60, 3); // The gap expires without another USB record.
  if (w.baStats.timeouts != 1 || w.baStats.missing != 1) return 1;
  baPut(&w, 2, 6); BA_NOTHING(61);
  baPut(&w, 4, 3); BA_NOTHING(62); // In-window sequence, replayed packet number.
  baPut(&w, 6, 10); baPut(&w, 7, 11);
  baPutBar(&w, 0, 6); baPutBar(&w, 4 | 2, 6); baPutBar(&w, 4 | 0x8000, 6); baPutBar(&w, 4 | 1 << 12, 6);
  baPutBar(&w, 4, 3); BA_NOTHING(70); // Basic, multi-TID, TID 8, inactive TID, old start.
  baPutBar(&w, 4, 6); BA_EXPECT(71, 6, 7);
  if (w.baStats.bars != 2 || w.baStats.missing != 2 || w.baStats.timeouts != 1) return 1;
  baPut(&w, 10, 12); baFixture.usb[24 + 22] |= 1; BA_NOTHING(72); // Fragment: not held, rejected.
  baPut(&w, 10, 12); baFixture.usb[24 + 24] |= 0x20; BA_EXPECT(72, 10); // No-Ack: never reordered.
  if (w.rxBa[0].held || w.rxBa[0].head != 8) return 1;
  baPut(&w, 9, 13); baPut(&w, 80, 84); baPut(&w, 17, 21);
  BA_EXPECT(80, 9, 17); BA_EXPECT(130, 80); // The window moves to 17..80.
  baPut(&w, 82, 86); BA_NOTHING(140);
  memcpy(frame, request, sizeof(frame)); frame[25] = 2;
  for (unsigned i = 0; i < 5; i++) { // Truncated, recipient's DELBA, TID 8, inactive TID, valid.
    WPA_PUT_LE16(frame + 26, (i == 1 ? 0 : 0x0800) | (i == 2 ? 8 : i == 3) << 12);
    if (receiveWpa(&w, frame, i ? 34 : 33, plain) || w.rxBa[0].active != (i < 4)) return 1;
  }
  if (w.baStats.ended != 1 || w.baStats.discarded != 1) return 1;
  baPut(&w, 83, 87); BA_EXPECT(141, 83);

  // Extreme windows and starts: every jump terminates and later traffic still flows.
  uint64_t pn = 1000;
  for (unsigned size = 1; size <= 64; size *= 2)
    for (unsigned jump = 2040; jump <= 2050; jump++) {
      addbaFixture(&w, 1, 2 | size << 6, 4000, frame);
      if (receiveWpa(&w, frame, sizeof(frame), plain) || w.rxBa[0].size != size) return 1;
      unsigned first = (4000 + jump) & 0xfff;
      baPut(&w, 4000, ++pn); baPut(&w, first, ++pn);
      baPutBar(&w, 4, (first + jump) & 0xfff);
      baDrain(&w, 200); baDrain(&w, 300);
      unsigned next = w.rxBa[0].head;
      if (w.rxBa[0].held) return 1;
      baPut(&w, next, ++pn); BA_EXPECT(301, next);
    }

  // 20% of the MPDUs wait for a retry: each arrives exactly once, in order.
  addbaFixture(&w, 2, 2 | 64 << 6, 0, frame);
  (void)receiveWpa(&w, frame, sizeof(frame), plain);
  bool sent[6000] = {0};
  unsigned base = 0, total = 0, seed = 1, missing = w.baStats.missing;
  for (uint64_t now = 1000; base < COUNT(sent); now++) {
    for (unsigned i = base; i < base + 64 && i < COUNT(sent); i++) {
      seed = seed * 1664525u + 1013904223u;
      if (sent[i] || (seed >> 16) % 5 == 0) continue;
      baPut(&w, i & 0xfff, pn + 1 + i); sent[i] = true;
    }
    while (base < COUNT(sent) && sent[base]) base++;
    unsigned expected[64], count = 0;
    while (total < base) expected[count++] = total++ & 0xfff;
    if (!baExpect(&w, now, count, expected)) return 1;
  }
  if (total != COUNT(sent) || w.baStats.missing != missing) return 1;

  // The oldest held MPDU ends the wait; newer arrivals nearer the head do not restart it.
  unsigned next = w.rxBa[0].head;
  pn += COUNT(sent);
  baPut(&w, next + 3, pn + 4); BA_NOTHING(1900);
  baPut(&w, next + 2, pn + 3); BA_NOTHING(1949); BA_EXPECT(1950, next + 2, next + 3);
  // A forged header moves the window; valid MPDUs behind it still arrive.
  baPut(&w, next + 4 + 2047, pn + 5); baFixture.usb[24 + 34] ^= 1; BA_NOTHING(1951);
  baPut(&w, next + 4, pn + 5); BA_EXPECT(1952, next + 4);

  // Hostile records: random headers from the AP's address must keep the window consistent.
  for (unsigned round = 0; round < 20000; round++) {
    uint8_t noise[64];
    for (unsigned i = 0; i < sizeof(noise); i++) {
      seed = seed * 1664525u + 1013904223u; noise[i] = seed >> 24;
    }
    const uint8_t types[] = {0x88, 0x88, 0x84, 0xd0};
    noise[0] = types[noise[0] & 3]; noise[1] &= noise[2];
    memcpy(noise + 4, w.own, 6); memcpy(noise + 10, ap.bssid, 6); memcpy(noise + 16, ap.bssid, 6);
    if (noise[0] == 0xd0) { noise[1] = noise[22] = 0; noise[24] = 3; noise[25] &= 3; }
    baFixture.used += rxFixtureRecord(baFixture.usb + baFixture.used, noise, 20 + noise[63] % 45);
    if (round % 8 != 7) continue;
    struct RxRecord rx;
    for (size_t offset = 0; nextRx(&w, baFixture.usb, baFixture.used, &offset, 2000 + round, &rx);)
      if (receiveWpa(&w, rx.frame, rx.length, plain)) return 1;
    baFixture.used = 0;
    for (unsigned tid = 0; tid < COUNT(w.rxBa); tid++) {
      const struct RxBa *ba = &w.rxBa[tid];
      unsigned held = 0;
      for (unsigned i = 0; i < BA_SLOTS; i++) {
        if (!ba->slot[i]) continue;
        unsigned ahead = ((WPA_GET_LE16(ba->slot[i]->data + 22) >> 4) - ba->head) & 0xfff;
        if (!ahead || ahead >= ba->size) return 1;
        held++;
      }
      if (held != ba->held || (held && !ba->active)) return 1;
    }
  }
  stopRxBa(&w);
  if (w.rxLoan || rxWaitMs(&w) != 100) return 1;
  puts("PASS: BlockAck receive: ADDBA/DELBA/BAR validation, reorder before CCMP, wrap, duplicate, timeout, replay, 6000 MPDUs at 20% retry, forged window jumps, hostile headers");
  return 0;
}

// The AP's answer to our ADDBA request, FCS included.
static void addbaResponseFixture(const struct WpaSession *w, unsigned token, unsigned status,
                                 unsigned parameters, uint8_t frame[37]) {
  addbaFixture(w, token, status, 0, frame);
  frame[25] = 1; WPA_PUT_LE16(frame + 29, parameters);
}

static int txBlockAckSelftest(void) {
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .channel=44, .qosEnabled=true, .htEnabled=true, .htFirmware=true};
  const uint8_t capabilities[26] = {0x2c,0, 0x17, 255}; // 64 KB, 4 us spacing.
  if (decodeHt(45, capabilities, sizeof(capabilities), &ap) || ap.htAmpdu != 0x17) return 1;
  struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED, .txSeq={0xabc},
                         .keySet={[4]=true}, .keys={[4]={7}}, .lastLinkMs=monotonicMs()};
  uint8_t request[BA_FRAME], frame[37], plain[4096], tx[4096];
  const uint8_t data[12] = {0xaa,0xaa,3,0,0,0,8,0}, eapol[12] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  // No data yet, too early, and key exchange in progress: no request.
  if (txBaRequest(&w, 5000, request)) return 1;
  w.txBa.at = 1000;
  if (txBaRequest(&w, 999, request)) return 1;
  w.state = WPA_4WAY_HANDSHAKE;
  if (txBaRequest(&w, 1000, request)) return 1;
  w.state = WPA_COMPLETED;
  const uint8_t expected[33] = {0xd0,0,0,0, 2,0,0,0,0,1, 2,0,0,0,0,2, 2,0,0,0,0,1, 0,0,
                                3,0,1, 2,16, 0,0, 0xc0,0xab};
  uint8_t descriptor[40]; txDescriptor(descriptor, sizeof(expected), 44, 0); // Data queue.
  if (!txBaRequest(&w, 1000, request) || memcmp(request, descriptor, 40) ||
      memcmp(request + 40, expected, sizeof(expected))) return 1;
  // Unanswered: three requests with new tokens, one second apart, then none.
  if (txBaRequest(&w, 1999, request) || !txBaRequest(&w, 2000, request) || request[66] != 2 ||
      !txBaRequest(&w, 3000, request) || request[66] != 3 || txBaRequest(&w, 90000, request)) return 1;
  // Every truncation, in an exact allocation; only the full answer to the last token counts.
  addbaResponseFixture(&w, 3, 0, 2 | 64 << 6, frame);
  for (size_t n = 0; n < 37; n++) {
    uint8_t *exact = malloc(n + !n);
    if (!exact) return 1;
    memcpy(exact, frame, n);
    size_t decoded = receiveWpa(&w, exact, n, plain);
    free(exact);
    if (decoded || w.txBa.pairs || !w.txBa.asked) return 1;
  }
  frame[26] = 2; // Late answer to an earlier token.
  if (receiveWpa(&w, frame, 37, plain) || w.txBa.pairs || !w.txBa.asked) return 1;
  // Refused, delayed policy, wrong TID, window 0 and window 1 all keep data unaggregated.
  const struct { uint16_t status, parameters; } refused[] = {{37, 2 | 64 << 6}, {0, 64 << 6},
    {0, 2 | 1 << 2 | 64 << 6}, {0, 2 | 8 << 2 | 64 << 6}, {0, 2}, {0, 2 | 1 << 6}};
  for (unsigned i = 0; i < COUNT(refused); i++) {
    w.txBa.asked = true;
    addbaResponseFixture(&w, 3, refused[i].status, refused[i].parameters, frame);
    if (receiveWpa(&w, frame, 37, plain) || w.txBa.asked || w.txBa.pairs ||
        !ccmpEncrypt(&w, ap.bssid, data, sizeof(data), 0, tx) || WPA_GET_LE32(tx + 8) ||
        WPA_GET_LE32(tx + 12)) return 1;
  }
  addbaResponseFixture(&w, 3, 0, 2 | 64 << 6, frame); // Accepted, but nothing is outstanding.
  if (receiveWpa(&w, frame, 37, plain) || w.txBa.pairs || w.baStats.txAccepted ||
      w.baStats.txRequests != 3 || w.baReplyPending) return 1;
  // Pairs of MPDUs: the AP's byte limit for full packets, then its window.
  const struct { uint8_t ampdu; uint16_t window; uint8_t pairs; } limits[] = {
    {0,64,2}, {1,64,5}, {2,64,10}, {3,64,21}, {3,1023,21}, {3,32,16}, {3,3,1}, {0x17,64,21}};
  for (unsigned i = 0; i < COUNT(limits); i++) {
    ap.htAmpdu = limits[i].ampdu; w.txBa.asked = true;
    addbaResponseFixture(&w, 3, 0, 3 | limits[i].window << 6, frame);
    if (receiveWpa(&w, frame, 37, plain) || w.txBa.pairs != limits[i].pairs) return 1;
  }
  if (w.baStats.txAccepted != COUNT(limits) || txBaRequest(&w, 90000, request)) return 1;
  // Literal descriptor words: AGG_EN, spacing 5, 21 pairs, RTS at 6M; other TIDs, EAPOL and fixed rates stay clear.
  for (int tid = -1; tid < 3; tid++) {
    if (!ccmpEncrypt(&w, ap.bssid, tid < 0 ? eapol : data, 12, tid, tx) ||
        WPA_GET_LE32(tx + 8) != (tid ? 0 : 0x00501000u) ||
        WPA_GET_LE32(tx + 12) != (tid < 0 ? 0x500u : tid ? 0 : 0x002a1000u) ||
        WPA_GET_LE32(tx + 16) != (tid < 0 ? 0x1f04u : tid ? 0x1f13u : 0x04001f13u) || // Firmware RA starts at MCS7.
        WPA_GET_LE32(tx + 20) != 0u) return 1;
    uint16_t sum = 0;
    for (unsigned i = 0; i < 32; i += 2) sum ^= WPA_GET_LE16(tx + i);
    if (sum) return 1;
  }
  ap.htFirmware = false;
  if (!ccmpEncrypt(&w, ap.bssid, data, sizeof(data), 0, tx) || WPA_GET_LE32(tx + 8) ||
      WPA_GET_LE32(tx + 12) != 0x500 || w.baStats.txMpdus != 1) return 1;
  ap.htFirmware = true;
  // DELBA from the data sender's role or for another TID is not ours; the valid one ends it.
  addbaFixture(&w, 0, 0, 0, frame); frame[25] = 2;
  const uint16_t delba[] = {0x0800, 0x1000, 0};
  for (unsigned i = 0; i < COUNT(delba); i++) {
    WPA_PUT_LE16(frame + 26, delba[i]);
    if (receiveWpa(&w, frame, 34, plain) || !w.txBa.pairs != (i == 2)) return 1;
  }
  if (!ccmpEncrypt(&w, ap.bssid, data, sizeof(data), 0, tx) || WPA_GET_LE32(tx + 8) ||
      w.baStats.txEnded != 1 || txBaRequest(&w, 90000, request)) return 1;
  w.txBa.at = 91000; // What the next data frame does.
  if (!txBaRequest(&w, 91000, request) || request[66] != 4) return 1;
  puts("PASS: BlockAck transmit: ADDBA request bytes, three tries, response/DELBA validation, AP limits, literal aggregation descriptors, unaggregated EAPOL");
  return 0;
}

static void timerFixture(void *ctx, void *unused) { (void)unused; (*(unsigned *)ctx)++; }

static int pairwiseOverlapSelftest(void) {
  struct Beacon ap = {.bssid={2,0,0,0,0,1}};
  struct WpaSession w = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED};
  const uint8_t oldKey[16] = {1}, newKey[16] = {2};
  uint8_t data[12] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
  uint8_t oldFrame[4096], newFrame[4096], plain[4096];
  // A rekey under HW crypto must drop to software CCMP: no plaintext, no frame under a stale CAM key.
  struct WpaSession hw = {.ap=&ap, .own={2,0,0,0,0,2}, .state=WPA_COMPLETED};
  if (wpaKey(&hw, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
             oldKey, 16, KEY_FLAG_PAIRWISE_RX_TX) || hw.camDirtyMask != 1u << 4) return 1;
  hw.camDirtyMask = 0; hw.hwCryptoActive = true; // As syncWpaCam() leaves it.
  if (ccmpEncrypt(&hw, ap.bssid, data, sizeof(data), -1, newFrame) != 40 + 24 + 8 + sizeof(data)) return 1;
  if (wpaKey(&hw, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
             newKey, 16, KEY_FLAG_PAIRWISE_RX_TX) || hw.hwCryptoActive || !hw.hwCryptoRetired ||
      !hw.hwRxOffPending || hw.camDirtyMask) return 1;
  if (ccmpEncrypt(&hw, ap.bssid, data, sizeof(data), -1, newFrame) != 40 + 24 + 16 + sizeof(data) ||
      !memcmp(newFrame + 72, data, sizeof(data))) return 1;
  if (wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
             oldKey, 16, KEY_FLAG_PAIRWISE_RX_TX)) return 1;
  for (unsigned tid = 0; tid < 17; tid++) w.rxPn[4][tid] = tid + 4;
  w.txPn = 42;
  size_t oldLength = wpaFixtureFrame(&w, 4, 21, data, sizeof(data), oldFrame);
  if (!oldLength || wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
                           newKey, 16, KEY_FLAG_PAIRWISE_RX_TX) || w.txPn ||
      !w.previousPairwise.valid || memcmp(w.previousPairwise.key, oldKey, 16)) return 1;
  for (unsigned tid = 0; tid < 17; tid++)
    if (w.rxPn[4][tid] || w.previousPairwise.rxPn[tid] != tid + 4) return 1;
  struct WpaSession installed = w;
  if (!wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
              oldKey, 16, KEY_FLAG_PAIRWISE_RX_TX) || memcmp(&w, &installed, sizeof(w))) return 1;
  oldFrame[oldLength - 12] ^= 1;
  if (ccmpDecrypt(&w, oldFrame, oldLength, plain) || w.previousPairwise.rxPn[16] != 20 ||
      w.rxPn[4][16] || !w.previousPairwise.valid) return 1;
  oldFrame[oldLength - 12] ^= 1;
  if (ccmpDecrypt(&w, oldFrame, oldLength, plain) != sizeof(data) ||
      memcmp(plain, data, sizeof(data)) || w.previousPairwise.rxPn[16] != 21 ||
      w.rxPn[4][16] || ccmpDecrypt(&w, oldFrame, oldLength, plain)) return 1;
  w.txPn = 9;
  if (wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
             newKey, 16, KEY_FLAG_PAIRWISE_RX_TX) || w.txPn != 9 ||
      w.previousPairwise.rxPn[16] != 21 ||
      w.previousPairwise.installedAt != installed.previousPairwise.installedAt) return 1;
  const uint8_t broadcast[6] = {255,255,255,255,255,255};
  if (wpaKey(&w, -1, WPA_ALG_CCMP, broadcast, 1, 0, NULL, 0,
             newKey, 16, KEY_FLAG_GROUP_RX)) return 1;
  size_t groupLength = wpaFixtureFrame(&w, 1, 1, data, sizeof(data), newFrame);
  if (!groupLength || ccmpDecrypt(&w, newFrame, groupLength, plain) != sizeof(data) ||
      !w.previousPairwise.valid || w.previousPairwise.rxPn[16] != 21) return 1;
  size_t newLength = wpaFixtureFrame(&w, 4, 1, data, sizeof(data), newFrame);
  if (!newLength) return 1;
  newFrame[newLength - 12] ^= 1;
  if (ccmpDecrypt(&w, newFrame, newLength, plain) || !w.previousPairwise.valid ||
      w.previousPairwise.rxPn[16] != 21 || w.rxPn[4][16]) return 1;
  newFrame[newLength - 12] ^= 1;
  if (!newLength || ccmpDecrypt(&w, newFrame, newLength, plain) != sizeof(data) ||
      memcmp(plain, data, sizeof(data)) || w.rxPn[4][16] != 1 || w.previousPairwise.valid ||
      ccmpDecrypt(&w, oldFrame, oldLength, plain)) return 1;
  const uint8_t *erased = (const uint8_t *)&w.previousPairwise;
  for (size_t i = 0; i < sizeof(w.previousPairwise); i++) if (erased[i]) return 1;
  const uint64_t times[] = {999,10999,11000,UINT64_MAX};
  for (unsigned i = 0; i < COUNT(times); i++) {
    w = installed; w.previousPairwise.installedAt = 1000;
    if (previousPairwiseAlive(&w, times[i]) != (i == 1)) return 1;
    if (i != 1)
      for (size_t j = 0; j < sizeof(w.previousPairwise); j++) if (erased[j]) return 1;
  }
  w = installed; w.previousPairwise.installedAt = UINT64_MAX;
  if (ccmpDecrypt(&w, oldFrame, oldLength, plain) || w.previousPairwise.valid) return 1;
  const uint8_t thirdKey[16] = {3};
  w = installed; w.previousPairwise.installedAt = UINT64_MAX;
  if (!wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
              thirdKey, 16, KEY_FLAG_PAIRWISE_RX_TX) ||
      memcmp(w.keys[4], newKey, 16)) return 1;
  for (size_t i = 0; i < sizeof(w.previousPairwise); i++) if (erased[i]) return 1;
  uint64_t expiredAt = monotonicMs();
  if (expiredAt == UINT64_MAX || expiredAt < 10000) return 1;
  w = installed; w.previousPairwise.installedAt = expiredAt - 10000;
  if (!wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
              oldKey, 16, KEY_FLAG_PAIRWISE_RX_TX) ||
      memcmp(w.keys[4], newKey, 16)) return 1;
  for (size_t i = 0; i < sizeof(w.previousPairwise); i++) if (erased[i]) return 1;
  w = installed;
  wpaState(&w, WPA_DISCONNECTED);
  for (size_t i = 0; i < sizeof(w.previousPairwise); i++) if (erased[i]) return 1;
  puts("PASS: bounded pairwise RX overlap, independent replay counters, bad MIC, rollback and erasure");
  return 0;
}

static int pairwiseHandshakeSelftest(struct WpaSession *w, const uint8_t pmk[32]) {
  // Exercise the production policy installed by startWpa, without an override.
  struct WpaSession old = *w;
  unsigned installs = w->keyInstalls;
  uint8_t message[155] = {2,3}, payload[163] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
  uint8_t frame[4096], decoded[4096], aad[24], nonce[13], tag[8], mic[16];
  WPA_PUT_BE16(message + 2, 95); message[4] = 2;
  WPA_PUT_BE16(message + 5, 0x008a); WPA_PUT_BE16(message + 7, 16);
  message[16] = 5; memset(message + 17, 0x51, 32);
  memcpy(payload + 8, message, 99);
  size_t length = wpaFixtureFrame(&old, 4, 1, payload, 107, frame);
  if (!length || receiveWpa(w, frame, length, decoded) || w->state != WPA_4WAY_HANDSHAKE ||
      w->keyInstalls != installs || !w->pendingLength || w->txPn != 1) return 1;
  size_t reply = w->pendingLength - 80;
  size_t a = ccmpHeader(w->pending + 40, 24, 1, aad, nonce);
  memcpy(tag, w->pending + w->pendingLength - 8, 8);
  if (!a || ccm(false, old.keys[4], nonce, aad, a, w->pending + 72, reply, decoded, tag)) return 1;
  struct wpa_ptk next = {0};
  if (reply < 107 || wpa_pmk_to_ptk(pmk, 32, "Pairwise key expansion", w->own, w->ap->bssid,
      decoded + 25, message + 17, &next, WPA_KEY_MGMT_PSK, WPA_CIPHER_CCMP, NULL, 0, 0)) return 1;
  memcpy(mic, decoded + 89, 16); memset(decoded + 89, 0, 16);
  if (wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
      2, decoded + 8, reply - 8, decoded + 89) || memcmp(mic, decoded + 89, 16)) return 1;
  w->pendingLength = 0;
  uint8_t keyData[48] = {0};
  memcpy(keyData, w->ap->rsn, 22);
  const uint8_t gtkHeader[] = {0xdd,22,0,15,172,1,2,0};
  memcpy(keyData + 22, gtkHeader, sizeof(gtkHeader));
  memcpy(keyData + 30, w->keys[2], 16); keyData[46] = 0xdd;
  WPA_PUT_BE16(message + 2, 151); WPA_PUT_BE16(message + 5, 0x13ca);
  WPA_PUT_BE16(message + 97, 56); message[16] = 6; message[65] = 12;
  if (aes_wrap(next.kek, next.kek_len, 6, keyData, message + 99) ||
      wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                        2, message, sizeof(message), message + 81)) return 1;
  memcpy(payload + 8, message, sizeof(message));
  length = wpaFixtureFrame(&old, 4, 2, payload, sizeof(payload), frame);
  if (!length || receiveWpa(w, frame, length, decoded) || w->state != WPA_COMPLETED ||
      w->keyInstalls != installs + 1 || memcmp(w->keys[4], next.tk, 16) ||
      !w->previousPairwise.valid || w->previousPairwise.rxPn[16] != 2 || w->txPn ||
      w->pendingLength != 187 || w->rxPn[2][16] != 12) {
    fprintf(stderr, "FAIL: rekey M3 state=%d installs=%u pending=%zu oldpn=%llu gtkpn=%llu\n",
      w->state, w->keyInstalls, w->pendingLength,
      (unsigned long long)w->previousPairwise.rxPn[16], (unsigned long long)w->rxPn[2][16]);
    return 1;
  }
  // M4 was queued under the old key before the install callback switched TX.
  a = ccmpHeader(w->pending + 40, 24, 2, aad, nonce);
  memcpy(tag, w->pending + w->pendingLength - 8, 8);
  if (!a || ccm(false, old.keys[4], nonce, aad, a, w->pending + 72, 107, decoded, tag) ||
      WPA_GET_BE16(decoded + 13) != 0x030a || decoded[24] != 6) return 1;
  memcpy(mic, decoded + 89, 16); memset(decoded + 89, 0, 16);
  if (wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
      2, decoded + 8, 99, decoded + 89) || memcmp(mic, decoded + 89, 16)) return 1;
  w->pendingLength = 0;
  length = wpaFixtureFrame(&old, 4, 3, payload, sizeof(payload), frame);
  if (!length || receiveWpa(w, frame, length, decoded) || w->state != WPA_COMPLETED ||
      w->keyInstalls != installs + 1 || w->previousPairwise.rxPn[16] != 3 ||
      w->txPn || w->pendingLength) return 1; // Same EAPOL counter is a replay.
  message[16] = 7; memset(message + 81, 0, 16);
  if (wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                        2, message, sizeof(message), message + 81)) return 1;
  memcpy(payload + 8, message, sizeof(message));
  length = wpaFixtureFrame(&old, 4, 4, payload, sizeof(payload), frame);
  if (!length || receiveWpa(w, frame, length, decoded) || w->state != WPA_COMPLETED ||
      w->keyInstalls != installs + 1 || w->previousPairwise.rxPn[16] != 4 ||
      w->txPn != 1 || !w->pendingLength) {
    fprintf(stderr, "FAIL: rekey M3 retry state=%d installs=%u pending=%zu txpn=%llu oldpn=%llu\n",
      w->state, w->keyInstalls, w->pendingLength,
      (unsigned long long)w->txPn, (unsigned long long)w->previousPairwise.rxPn[16]);
    return 1;
  }
  if (w->pendingLength != 187) return 1;
  a = ccmpHeader(w->pending + 40, 24, 1, aad, nonce);
  memcpy(tag, w->pending + w->pendingLength - 8, 8);
  if (!a || ccm(false, next.tk, nonce, aad, a, w->pending + 72, 107, decoded, tag) ||
      WPA_GET_BE16(decoded + 13) != 0x030a || decoded[24] != 7) return 1;
  memcpy(mic, decoded + 89, 16); memset(decoded + 89, 0, 16);
  if (wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
      2, decoded + 8, 99, decoded + 89) || memcmp(mic, decoded + 89, 16)) return 1;
  w->pendingLength = 0;
  const uint8_t data[12] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
  length = wpaFixtureFrame(w, 4, 1, data, sizeof(data), frame);
  if (!length || receiveWpa(w, frame, length, decoded) != sizeof(data) ||
      memcmp(decoded, data, sizeof(data)) || w->previousPairwise.valid ||
      receiveWpa(w, frame, length, decoded)) return 1;
  length = wpaFixtureFrame(&old, 4, 5, data, sizeof(data), frame);
  if (!length || receiveWpa(w, frame, length, decoded)) return 1;
  if (w->pairwiseInstalls != old.pairwiseInstalls + 1) return 1;
  w->keySet[4] = false;
  if (requestPairwiseRekey(w) != LIBUSB_ERROR_ACCESS) return 1;
  w->keySet[4] = true; w->pendingLength = 1;
  if (requestPairwiseRekey(w) != LIBUSB_ERROR_ACCESS || w->pendingLength != 1) return 1;
  w->pendingLength = 0; w->state = WPA_GROUP_HANDSHAKE;
  if (requestPairwiseRekey(w) != LIBUSB_ERROR_ACCESS || w->txPn != 1) return 1;
  w->state = WPA_COMPLETED;
  if (requestPairwiseRekey(w) || w->pendingLength != 187 || w->txPn != 2 ||
      w->pending[40] != 8 || (WPA_GET_LE32(w->pending + 16) & 127) != 4 ||
      !(WPA_GET_LE32(w->pending + 8) & (1u << 19)) ||
      (WPA_GET_LE32(w->pending + 24) & 0xfff) != 252) return 1;
  uint16_t requestChecksum = 0;
  for (unsigned i = 0; i < 32; i += 2) requestChecksum ^= WPA_GET_LE16(w->pending + i);
  if (requestChecksum) return 1;
  a = ccmpHeader(w->pending + 40, 24, 2, aad, nonce);
  memcpy(tag, w->pending + w->pendingLength - 8, 8);
  if (!a || ccm(false, next.tk, nonce, aad, a, w->pending + 72, 107, decoded, tag) ||
      memcmp(decoded, "\xaa\xaa\x03\0\0\0\x88\x8e", 8) ||
      WPA_GET_BE16(decoded + 13) != 0x0b0a || WPA_GET_BE16(decoded + 15) ||
      WPA_GET_BE16(decoded + 105)) return 1;
  memcpy(mic, decoded + 89, 16); memset(decoded + 89, 0, 16);
  if (wpa_eapol_key_mic(next.kck, next.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
      2, decoded + 8, 99, decoded + 89) || memcmp(mic, decoded + 89, 16)) return 1;
  w->pendingLength = 0;
  puts("PASS: guarded pairwise-only rekey request, encrypted legacy EAPOL and inner MIC");
  forced_memzero(&old, sizeof(old)); forced_memzero(&next, sizeof(next));
  puts("PASS: offline pairwise rekey M1-M4, encrypted replies, M3 retry, new-key traffic and replay rejection");
  return 0;
}

static int wifiPmk(const char *ssid, const char *input, uint8_t pmk[32]) {
  size_t length = strlen(input);
  if (length == 64) return hexstr2bin(input, pmk, 32);
  if (length < 8 || length > 63) return -1;
  return CCKeyDerivationPBKDF(kCCPBKDF2, input, length, (const uint8_t *)ssid,
                             strlen(ssid), kCCPRFHmacAlgSHA1, 4096, pmk, 32);
}

static int wpaSelftest(void) {
  uint8_t pmk[32];
  // Public IEEE PBKDF2 vector, also present in upstream crypto_module_tests.c.
  const uint8_t expected[] = {0xf4,0x2c,0x6f,0xc5,0x2d,0xf0,0xeb,0xef,
    0x9e,0xbb,0x4b,0x90,0xb3,0x8a,0x5f,0x90,0x2e,0x83,0xfe,0x1b,0x13,0x5a,0x70,0xe2,
    0x3a,0xed,0x76,0x2e,0x97,0x10,0xa1,0x2e};
  char hex[66];
  wpa_snprintf_hex(hex, sizeof(hex), expected, sizeof(expected));
  if (wifiPmk("Guest Wi-Fi", hex, pmk) || memcmp(pmk, expected, 32)) return 1;
  hex[64] = '0'; hex[65] = 0;
  if (!wifiPmk("IEEE", hex, pmk)) return 1;
  hex[64] = 0; hex[63] = 'x';
  if (!wifiPmk("IEEE", hex, pmk) || !wifiPmk("IEEE", "short", pmk)) return 1;
  if (wifiPmk("IEEE", "password", pmk) || memcmp(pmk, expected, 32)) return 1;
  puts("PASS: WPA2 passphrase and hexadecimal key input");
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .ssid="IEEE", .ssidLength=4,
    .channel=36, .rates={0x8c,0x98,0xb0}, .rateCount=3, .capability=0x411, .privacy=true,
    .rsn={48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0}, .rsnLength=22};
  uint8_t beaconFrame[512];
  size_t beaconLength = apBeacon(beaconFrame, &ap);
  struct Beacon decodedAp;
  if (!beaconLength || decodeBeacon(beaconFrame, beaconLength + 4, &decodedAp) ||
      memcmp(decodedAp.bssid, ap.bssid, 6) || decodedAp.channel != ap.channel ||
      decodedAp.ssidLength != ap.ssidLength || memcmp(decodedAp.ssid, ap.ssid, ap.ssidLength) ||
      decodedAp.rsnLength != ap.rsnLength || memcmp(decodedAp.rsn, ap.rsn, ap.rsnLength)) return 1;
  const uint8_t own[6] = {2,0,0,0,0,2};
  if (eloop_init()) return 1;
  struct WpaSession w = {0};
  int result = 1;
  if (pairwiseOverlapSelftest()) {
    fputs("FAIL: pairwise receive overlap\n", stderr);
    goto done;
  }
  if (startWpa(&w, &ap, own, pmk, UINT64_MAX) != -1 ||
      w.failure != LIBUSB_ERROR_IO || w.sm) goto done;
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  unsigned fired = 0;
  if (eloop_register_timeout(0, 0, timerFixture, &fired, NULL) ||
      eloop_register_timeout(60, 0, timerFixture, &fired, NULL) ||
      wpaTick(&w) || fired != 1 || wpaTick(&w) || fired != 1 ||
      eloop_cancel_timeout(timerFixture, &fired, NULL) != 1) goto done;
  uint8_t message[155] = {2,3};
  WPA_PUT_BE16(message + 2, 95);
  message[4] = 2;
  WPA_PUT_BE16(message + 5, 0x008a);
  WPA_PUT_BE16(message + 7, 16);
  message[16] = 1;
  for (unsigned i = 0; i < 32; i++) message[17 + i] = i + 1;
  if (wpa_sm_rx_eapol(w.sm, ap.bssid, message, 99, FRAME_NOT_ENCRYPTED) < 0 ||
      w.sends != 1 || w.pendingLength < 171 || w.keyInstalls ||
      !(WPA_GET_BE16(w.pending + 77) & WPA_KEY_INFO_MIC)) goto done;
  struct wpa_ptk ptk = {0};
  if (wpa_pmk_to_ptk(pmk, 32, "Pairwise key expansion", own, ap.bssid,
                     w.pending + 89, message + 17, &ptk, WPA_KEY_MGMT_PSK,
                     WPA_CIPHER_CCMP, NULL, 0, 0)) goto done;
  w.pendingLength = 0;
  uint8_t plain[48] = {0};
  memcpy(plain, ap.rsn, 22);
  const uint8_t gtkHeader[] = {0xdd,22,0,15,172,1,1,0};
  memcpy(plain + 22, gtkHeader, sizeof(gtkHeader));
  for (unsigned i = 0; i < 16; i++) plain[30 + i] = 0xa0 + i;
  plain[46] = 0xdd; // RSN padding to the AES-wrap block boundary.
  if (aes_wrap(ptk.kek, ptk.kek_len, 6, plain, message + 99)) goto done;
  WPA_PUT_BE16(message + 2, sizeof(message) - 4);
  WPA_PUT_BE16(message + 5, 0x13ca);
  WPA_PUT_BE16(message + 97, 56);
  message[16] = 2;
  if (wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                        2, message, sizeof(message), message + 81)) goto done;
  message[81] ^= 1;
  (void)wpa_sm_rx_eapol(w.sm, ap.bssid, message, sizeof(message), FRAME_NOT_ENCRYPTED);
  if (w.keyInstalls || w.state == WPA_COMPLETED || w.sends != 1) goto done;
  message[81] ^= 1;
  (void)wpa_sm_rx_eapol(w.sm, ap.bssid, message, sizeof(message), FRAME_NOT_ENCRYPTED);
  if (w.state != WPA_COMPLETED || w.sends != 2 || w.keyInstalls != 2 ||
      w.pending[41] != 1 || // Initial M4 was queued before the first PTK install.
      !w.keySet[4] || !w.keySet[1] || memcmp(w.keys[4], ptk.tk, 16) ||
      memcmp(w.keys[1], plain + 30, 16)) goto done;
  w.pendingLength = 0;
  (void)wpa_sm_rx_eapol(w.sm, ap.bssid, message, sizeof(message), FRAME_NOT_ENCRYPTED);
  if (w.keyInstalls != 2 || w.state != WPA_COMPLETED) goto done;
  unsigned sent = w.sends;
  w.pendingLength = 0;
  message[16] = 1;
  memset(message + 81, 0, 16);
  if (wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                        2, message, sizeof(message), message + 81)) goto done;
  (void)wpa_sm_rx_eapol(w.sm, ap.bssid, message, sizeof(message), FRAME_NOT_ENCRYPTED);
  if (w.keyInstalls != 2 || w.sends != sent || w.state != WPA_COMPLETED) goto done;

  // A real group-key exchange, including its outer CCMP frame, through the
  // exact receive dispatcher shared by handshake, DHCP and application loops.
  uint8_t group[131] = {2,3}, groupPlain[24] = {0xdd,22,0,15,172,1,2,0};
  WPA_PUT_BE16(group + 2, sizeof(group) - 4);
  group[4] = 2; WPA_PUT_BE16(group + 5, 0x1382); WPA_PUT_BE16(group + 7, 16);
  group[16] = 3; group[65] = 9; WPA_PUT_BE16(group + 97, 32);
  for (unsigned i = 0; i < 16; i++) groupPlain[8 + i] = 0xb0 + i;
  if (aes_wrap(ptk.kek, ptk.kek_len, 3, groupPlain, group + 99) ||
      wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                       2, group, sizeof(group), group + 81)) goto done;
  uint8_t payload[139] = {0xaa,0xaa,3,0,0,0,0x88,0x8e}, frame[4096], decoded[4096];
  memcpy(payload + 8, group, sizeof(group));
  w.txPn = 17;
  size_t frameLength = wpaFixtureFrame(&w, 4, 1, payload, sizeof(payload), frame);
  if (!frameLength) goto done;
  frame[frameLength - 12] ^= 1; // Corrupt outer CCMP tag: no PN/key advance.
  if (receiveWpa(&w, frame, frameLength, decoded) || w.keyInstalls != 2 || w.rxPn[4][16]) goto done;
  payload[8 + 81] ^= 1; // Authenticated radio frame, invalid inner EAPOL MIC.
  frameLength = wpaFixtureFrame(&w, 4, 1, payload, sizeof(payload), frame);
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) ||
      w.keyInstalls != 2 || w.sends != sent || w.rxPn[4][16] != 1) goto done;
  payload[8 + 81] ^= 1;
  frameLength = wpaFixtureFrame(&w, 4, 2, payload, sizeof(payload), frame);
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) ||
      w.state != WPA_COMPLETED || w.keyInstalls != 3 || w.sends != sent + 1 ||
      !w.keySet[2] || memcmp(w.keys[2], groupPlain + 8, 16) ||
      w.txPn != 18 || w.rxPn[4][16] != 2 ||
      eloop_is_timeout_registered(wpaHandshakeTimeout, &w, NULL)) goto done;
  for (unsigned i = 0; i < 17; i++) if (w.rxPn[2][i] != 9) goto done;
  // Group ACK is encrypted under the existing PTK and carries a valid MIC.
  uint8_t aad[24], nonce[13], tag[8];
  size_t a = ccmpHeader(w.pending + 40, 24, 18, aad, nonce);
  size_t replyLength = w.pendingLength - 80;
  memcpy(tag, w.pending + w.pendingLength - 8, 8);
  if (w.pendingLength != 187 || w.pending[41] != 0x41 || !a ||
      ccm(false, ptk.tk, nonce, aad, a, w.pending + 72, replyLength, decoded, tag) ||
      memcmp(decoded, payload, 8) || WPA_GET_BE16(decoded + 13) != 0x0302 ||
      decoded[24] != 3) goto done;
  uint8_t mic[16]; memcpy(mic, decoded + 89, 16); memset(decoded + 89, 0, 16);
  if (wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                       2, decoded + 8, replyLength - 8, decoded + 89) ||
      memcmp(mic, decoded + 89, 16)) goto done;
  w.pendingLength = 0;
  if (receiveWpa(&w, frame, frameLength, decoded) || w.sends != sent + 1 ||
      w.keyInstalls != 3 || w.txPn != 18) goto done; // Outer replay.
  frameLength = wpaFixtureFrame(&w, 4, 3, payload, sizeof(payload), frame);
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) ||
      w.sends != sent + 1 || w.keyInstalls != 3 || w.txPn != 18) goto done; // EAPOL replay.
  // New GTK works; installing/replaying it again must not reset its RX PN.
  uint8_t data[12] = {0xaa,0xaa,3,0,0,0,8,0,1,2,3,4};
  frameLength = wpaFixtureFrame(&w, 2, 10, data, sizeof(data), frame);
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) != sizeof(data) ||
      memcmp(decoded, data, sizeof(data)) || w.rxPn[2][16] != 10) goto done;
  for (unsigned rate = 0; rate < 256; rate++) {
    struct WpaSession sample = w;
    struct Msdu parts[MAX_RX_MSDUS];
    frameLength = wpaFixtureFrame(&sample, 2, 11, data, sizeof(data), frame);
    struct RxRecord rx = {.frame=frame, .length=frameLength, .rate=rate};
    size_t length = receiveWpa(&sample, frame, frameLength, decoded);
    if (length != sizeof(data) ||
        splitReceivedData(&sample, &rx, decoded, length, parts) != (rate < 128)) goto done;
    for (unsigned i = 0; i < 128; i++)
      if (sample.rxDataRates[i] != (i == rate)) goto done;
    length = receiveWpa(&sample, frame, frameLength, decoded);
    if (length || splitReceivedData(&sample, &rx, decoded, length, parts)) goto done;
    for (unsigned i = 0; i < 128; i++)
      if (sample.rxDataRates[i] != (i == rate)) goto done;
    rx.rate = 12; rx.bad = true;
    if (splitReceivedData(&sample, &rx, data, sizeof(data), parts)) goto done;
    rx.bad = false; rx.c2h = true;
    if (splitReceivedData(&sample, &rx, data, sizeof(data), parts)) goto done;
    frameLength = wpaFixtureFrame(&sample, 2, 12, data, sizeof(data), frame);
    frame[32] ^= 1; rx.c2h = false;
    length = receiveWpa(&sample, frame, frameLength, decoded);
    if (length || splitReceivedData(&sample, &rx, decoded, length, parts)) goto done;
  }
  puts("PASS: authenticated RX rate histogram, all rate bounds, replay/MIC/bad/C2H exclusion");
  const uint8_t destinations[][6] = {{1,0,0x5e,0,0,0xfb}, {0x33,0x33,0,0,0,1}, {2,0,0,0,0,99}};
  for (unsigned i = 0; i < COUNT(destinations); i++) {
    frameLength = wpaFixtureFrame(&w, 2, 11 + i, data, sizeof(data), frame);
    if (!frameLength) goto done;
    memcpy(frame + 4, destinations[i], 6);
    a = ccmpHeader(frame, 24, 11 + i, aad, nonce);
    if (!a || ccm(true, w.keys[2], nonce, aad, a, data, sizeof(data),
                  frame + 32, frame + 32 + sizeof(data)) ||
        receiveWpa(&w, frame, frameLength, decoded) != (i < 2 ? sizeof(data) : 0) ||
        w.rxPn[2][16] != (i < 2 ? 11 + i : 12)) goto done;
  }
  group[16] = 4; memset(group + 81, 0, 16);
  if (wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_PSK, RSN_HASH_SHA1,
                       2, group, sizeof(group), group + 81)) goto done;
  memcpy(payload + 8, group, sizeof(group));
  frameLength = wpaFixtureFrame(&w, 4, 4, payload, sizeof(payload), frame);
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) ||
      w.keyInstalls != 3 || w.rxPn[2][16] != 12 || w.txPn != 19 || w.sends != sent + 2) goto done;
  // Even a later key-install callback cannot change the queued ciphertext.
  uint8_t replacement[16] = {1};
  if (wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
              replacement, 16, KEY_FLAG_PAIRWISE_RX_TX)) goto done;
  a = ccmpHeader(w.pending + 40, 24, 19, aad, nonce);
  memcpy(tag, w.pending + w.pendingLength - 8, 8);
  if (!a || ccm(false, ptk.tk, nonce, aad, a, w.pending + 72, replyLength, decoded, tag) ||
      !ccm(false, replacement, nonce, aad, a, w.pending + 72, replyLength, decoded, tag)) goto done;
  w.pendingLength = 0;
  if (pairwiseHandshakeSelftest(&w, pmk)) {
    fputs("FAIL: pairwise rekey handshake\n", stderr); goto done;
  }
  if (w.pairwiseInstalls != 3) goto done; // Initial, manual replacement, new PTK; no GTK/duplicate counts.
  // Explicitly deny rekey to retain coverage of upstream's reconnect fallback.
  if (wpa_sm_set_param(w.sm, WPA_PARAM_DENY_PTK0_REKEY, 1)) goto done;
  uint8_t rekey[107] = {0xaa,0xaa,3,0,0,0,0x88,0x8e,2,3};
  WPA_PUT_BE16(rekey + 10, 95);
  rekey[12] = 2;
  WPA_PUT_BE16(rekey + 13, 0x008a);
  WPA_PUT_BE16(rekey + 15, 16);
  rekey[24] = 9;
  memset(rekey + 25, 0x73, 32);
  frameLength = wpaFixtureFrame(&w, 4, 2, rekey, sizeof(rekey), frame);
  if (!frameLength) goto done;
  frame[frameLength - 12] ^= 1;
  if (receiveWpa(&w, frame, frameLength, decoded) || w.state != WPA_COMPLETED ||
      w.failure || w.rxPn[4][16] != 1 || w.pendingLength) goto done;
  frame[frameLength - 12] ^= 1;
  if (!frameLength || receiveWpa(&w, frame, frameLength, decoded) ||
      w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST ||
      w.pendingLength || w.txPn ||
      !reconnectAgain(w.failure, true, 5, 0, false, false, true) ||
      reconnectAgain(w.failure, false, 5, 0, false, false, true)) {
    fputs("FAIL: pairwise rekey reconnect cause or cleanup gate\n", stderr);
    goto done;
  }
  for (unsigned slot = 0; slot < COUNT(w.keys); slot++) {
    if (w.keySet[slot]) goto done;
    for (unsigned i = 0; i < 16; i++) if (w.keys[slot][i]) goto done;
    for (unsigned i = 0; i < 17; i++) if (w.rxPn[slot][i]) goto done;
  }
  puts("PASS: AP pairwise rekey requests cleanup-gated reconnect and erases session keys");
  w.failure = LIBUSB_ERROR_IO;
  wpaReconnect(&w);
  if (w.failure != LIBUSB_ERROR_IO) goto done;
  w.failure = 0;
  wpaReconnect(&w);
  if (w.failure) goto done; // A late callback must not revive a terminal session.
  const int terminal[] = {LIBUSB_ERROR_ACCESS, LIBUSB_ERROR_IO,
                         SESSION_CLEANUP_FAILED, LIBUSB_ERROR_INTERRUPTED};
  for (unsigned i = 0; i < COUNT(terminal); i++) {
    struct WpaSession failed = {.state=WPA_COMPLETED, .keySet={[4]=true},
                               .failure=terminal[i]};
    wpaReconnect(&failed);
    if (failed.state != WPA_DISCONNECTED || failed.keySet[4] ||
        failed.failure != terminal[i] ||
        reconnectAgain(failed.failure, true, 0, 0, false, true, true)) goto done;
  }
  stopWpa(&w);
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  wpaState(&w, WPA_4WAY_HANDSHAKE);
  if (!eloop_is_timeout_registered(wpaHandshakeTimeout, &w, NULL) ||
      ccmpEncrypt(&w, ap.bssid, data, sizeof(data), -1, frame)) goto done;
  wpaState(&w, WPA_COMPLETED);
  if (eloop_is_timeout_registered(wpaHandshakeTimeout, &w, NULL) ||
      eloop_register_timeout(0, 0, wpaHandshakeTimeout, &w, NULL) ||
      !wpaTick(&w) || w.state != WPA_DISCONNECTED) goto done;
  if (w.failure != LIBUSB_ERROR_TIMEOUT) {
    fputs("FAIL: handshake timeout lost its retryable cause\n", stderr);
    goto done;
  }
  if (eloop_register_timeout(60, 0, wpaHandshakeTimeout, &w, NULL)) goto done;
  // Exercise the same receive entry used during WPA, DHCP and IP forwarding.
  for (unsigned kind = 0; kind < 4; kind++) {
    for (unsigned phase = 0; phase < 3; phase++) {
      stopWpa(&w);
      if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
      if (w.failure) goto done;
      enum wpa_states state = phase == 0 ? WPA_ASSOCIATED :
        phase == 1 ? WPA_4WAY_HANDSHAKE : WPA_COMPLETED;
      wpaState(&w, state);
      memset(w.keys, 0xa5, sizeof(w.keys)); memset(w.keySet, 1, sizeof(w.keySet));
      memset(w.pending, 0xa5, sizeof(w.pending)); w.pendingLength = 100;
      w.txPn = 12; w.rxPn[4][16] = 10;
      uint8_t disconnect[30] = {0}; // Management header, reason, appended FCS.
      disconnect[0] = kind & 1 ? 0xa0 : 0xc0;
      if (kind & 2) memset(disconnect + 4, 255, 6);
      else memcpy(disconnect + 4, own, 6);
      memcpy(disconnect + 10, ap.bssid, 6); memcpy(disconnect + 16, ap.bssid, 6);
      WPA_PUT_LE16(disconnect + 24, 3);
      for (size_t n = 0; n < sizeof(disconnect); n++)
        if (receiveWpa(&w, disconnect, n, decoded) || w.state != state) goto done;
      const unsigned invalidOffsets[] = {0,4,10,16,22};
      for (unsigned i = 0; i < COUNT(invalidOffsets); i++) {
        disconnect[invalidOffsets[i]] ^= 1;
        if (receiveWpa(&w, disconnect, sizeof(disconnect), decoded) || w.state != state) goto done;
        disconnect[invalidOffsets[i]] ^= 1;
      }
      const uint8_t invalidFlags[] = {1,2,4,0x40,0x80};
      for (unsigned i = 0; i < COUNT(invalidFlags); i++) {
        disconnect[1] = invalidFlags[i];
        if (receiveWpa(&w, disconnect, sizeof(disconnect), decoded) || w.state != state) goto done;
      }
      disconnect[1] = 8; // A retransmitted, unfragmented management frame is valid.
      // Retain a valid old-key packet to prove post-disconnect data is ignored.
      frameLength = wpaFixtureFrame(&w, 4, 11, data, sizeof(data), frame);
      if (!frameLength) goto done;
      if (receiveWpa(&w, disconnect, sizeof(disconnect), decoded) ||
          w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST) {
        fputs("FAIL: addressed AP disconnect ignored by shared receive path\n", stderr);
        goto done;
      }
      if (w.pendingLength || w.txPn || w.rxPn[4][16] ||
          eloop_is_timeout_registered(wpaHandshakeTimeout, &w, NULL)) goto done;
      for (unsigned i = 0; i < sizeof(w.keys); i++) if (((uint8_t *)w.keys)[i]) goto done;
      for (unsigned i = 0; i < COUNT(w.keySet); i++) if (w.keySet[i]) goto done;
      for (unsigned i = 0; i < sizeof(w.pending); i++) if (w.pending[i]) goto done;
      wpaState(&w, WPA_COMPLETED); // Late callbacks cannot reopen a terminal session.
      if (!wpaKey(&w, -1, WPA_ALG_CCMP, ap.bssid, 0, 1, NULL, 0,
                  replacement, 16, KEY_FLAG_PAIRWISE_RX_TX) || w.keySet[4]) goto done;
      if (receiveWpa(&w, frame, frameLength, decoded) || w.state != WPA_DISCONNECTED ||
          w.rxPn[4][16] || ccmpEncrypt(&w, ap.bssid, data, sizeof(data), -1, frame) ||
          !wpaQueue(&w, ap.bssid, 0x888e, message, 99)) goto done;
      // A fresh plaintext M1 must not resurrect a disconnected session.
      memset(frame, 0, 256); frame[0] = 8; frame[1] = 2;
      memcpy(frame + 4, own, 6); memcpy(frame + 10, ap.bssid, 6); memcpy(frame + 16, ap.bssid, 6);
      memcpy(frame + 24, "\xaa\xaa\x03\0\0\0\x88\x8e", 8);
      memset(message, 0, sizeof(message)); message[0] = 2; message[1] = 3; message[4] = 2;
      WPA_PUT_BE16(message + 2, 95); WPA_PUT_BE16(message + 5, 0x008a);
      WPA_PUT_BE16(message + 7, 16); message[16] = 1;
      memcpy(frame + 32, message, 99);
      if (receiveWpa(&w, frame, 135, decoded) || w.state != WPA_DISCONNECTED ||
          w.received || w.sends || w.pendingLength) goto done;
    }
  }
  stopWpa(&w);
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  wpaState(&w, WPA_COMPLETED);
  wpaReconnect(&w); // No installed PTK: do not classify an incomplete session as rekey.
  if (w.state != WPA_DISCONNECTED || w.failure) {
    fputs("FAIL: keyless reconnect callback was treated as established-session loss\n", stderr);
    goto done;
  }
  stopWpa(&w);
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  w.lastLinkMs = monotonicMs() - 15000;
  if (!wpaTick(&w) || w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST) {
    fputs("FAIL: silent AP receive timeout not enforced by the shared tick\n", stderr);
    goto done;
  }
  const uint64_t expiredTimes[] = {16000,999,UINT64_MAX};
  for (unsigned i = 0; i < COUNT(expiredTimes); i++) {
    stopWpa(&w);
    if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
    w.lastLinkMs = 1000;
    wpaState(&w, WPA_COMPLETED);
    memset(w.keys, 0xa5, sizeof(w.keys)); memset(w.keySet, 1, sizeof(w.keySet));
    memset(w.pending, 0xa5, sizeof(w.pending)); w.pendingLength = 100;
    w.txPn = 12; w.rxPn[4][16] = 10;
    if (!wpaLinkAlive(&w, 15999) || wpaLinkAlive(&w, expiredTimes[i]) ||
        w.state != WPA_DISCONNECTED || w.failure != (i ? LIBUSB_ERROR_IO : SESSION_LINK_LOST) ||
        w.pendingLength || w.txPn || w.rxPn[4][16]) goto done;
    for (unsigned j = 0; j < sizeof(w.keys); j++) if (((uint8_t *)w.keys)[j]) goto done;
    for (unsigned j = 0; j < COUNT(w.keySet); j++) if (w.keySet[j]) goto done;
    for (unsigned j = 0; j < sizeof(w.pending); j++) if (w.pending[j]) goto done;
    wpaState(&w, WPA_COMPLETED);
    if (w.state != WPA_DISCONNECTED || wpaLinkAlive(&w, 1001) ||
        ccmpEncrypt(&w, ap.bssid, data, sizeof(data), -1, frame)) goto done;
  }
  stopWpa(&w);
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  uint8_t liveBeacon[49] = {0x80};
  memset(liveBeacon + 4, 255, 6);
  memcpy(liveBeacon + 10, ap.bssid, 6); memcpy(liveBeacon + 16, ap.bssid, 6);
  WPA_PUT_LE16(liveBeacon + 32, 100); WPA_PUT_LE16(liveBeacon + 34, 0x411);
  liveBeacon[37] = 4; memcpy(liveBeacon + 38, "IEEE", 4);
  liveBeacon[42] = 3; liveBeacon[43] = 1; liveBeacon[44] = 36;
  WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
  struct Beacon signalAp = ap;
  signalAp.htFirmware = true;
  struct WpaSession signalW = w;
  signalW.ap = &signalAp;
  struct RxRecord signalBeacon = {.frame=liveBeacon, .length=sizeof(liveBeacon),
    .hasSignal=true, .signalDbm=-60};
  if (receiveManaged(&signalW, &signalBeacon, decoded) || !signalW.rssiValid ||
      signalW.rssiAverage != 40u << 10) goto done;
  signalBeacon.signalDbm = -20;
  const unsigned signalBadOffsets[] = {10,16,45};
  for (unsigned i = 0; i < COUNT(signalBadOffsets); i++) {
    liveBeacon[signalBadOffsets[i]] ^= 1;
    if (receiveManaged(&signalW, &signalBeacon, decoded) ||
        signalW.rssiAverage != 40u << 10) goto done;
    liveBeacon[signalBadOffsets[i]] ^= 1;
  }
  wpaState(&w, WPA_COMPLETED); w.lastLinkMs = monotonicMs();
  // CSA integration on receiveWpa: unprotected CSA Action and beacon IE 37 set pending switch
  // without disconnecting; cross-band target is ignored; unprotected BlockAck still works.
  {
    uint8_t csaAct[40] = {0xd0};
    memcpy(csaAct + 4, own, 6); memcpy(csaAct + 10, ap.bssid, 6); memcpy(csaAct + 16, ap.bssid, 6);
    csaAct[24] = 0; csaAct[25] = 4; csaAct[26] = 37; csaAct[27] = 3;
    csaAct[28] = 0; csaAct[29] = 40; csaAct[30] = 2;
    WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    struct WpaSession csaW = w;
    if (receiveWpa(&csaW, csaAct, 35, decoded) || !csaW.csa.pending || csaW.csa.targetChannel != 40 ||
        csaW.state != WPA_COMPLETED) goto done;
    // Forged DA or bad FCS must not schedule CSA.
    csaW.csa.pending = false;
    csaAct[4] = 9; WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    receiveWpa(&csaW, csaAct, 35, decoded);
    if (csaW.csa.pending) goto done;
    // Cross-band CSA target (36 -> 6) and DFS target without --dfs-client (36 -> 52) rejected.
    csaAct[4] = own[0]; csaAct[29] = 6; WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    receiveWpa(&csaW, csaAct, 35, decoded);
    if (csaW.csa.pending) goto done;
    csaAct[29] = 52; WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    receiveWpa(&csaW, csaAct, 35, decoded);
    if (csaW.csa.pending) goto done;
    // Unprotected CSA Action dropped when PMF is active.
    csaAct[29] = 40; WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    csaW.pmfActive = true; csaW.keySet[4] = true;
    receiveWpa(&csaW, csaAct, 35, decoded);
    if (csaW.csa.pending) goto done;
    csaW.pmfActive = false; csaW.keySet[4] = w.keySet[4];
    // DFS target accepted when --dfs-client is opted in.
    dfsClientOptIn = true;
    csaAct[29] = 52; WPA_PUT_LE32(csaAct + 31, (uint32_t)crc32(0, csaAct, 31));
    receiveWpa(&csaW, csaAct, 35, decoded);
    dfsClientOptIn = false;
    if (!csaW.csa.pending || csaW.csa.targetChannel != 52) goto done;
    csaW.csa.pending = false;
    // Beacon carrying IE 37 sets CSA without tripping channel-change disconnect.
    uint8_t csaBeacon[64] = {0x80};
    memcpy(csaBeacon + 4, (const uint8_t[6]){255,255,255,255,255,255}, 6);
    memcpy(csaBeacon + 10, ap.bssid, 6); memcpy(csaBeacon + 16, ap.bssid, 6);
    WPA_PUT_LE16(csaBeacon + 32, 100); WPA_PUT_LE16(csaBeacon + 34, 0x411);
    csaBeacon[36] = 0; csaBeacon[37] = 4; memcpy(csaBeacon + 38, "IEEE", 4);
    csaBeacon[42] = 3; csaBeacon[43] = 1; csaBeacon[44] = 36;
    csaBeacon[45] = 37; csaBeacon[46] = 3; csaBeacon[47] = 1; csaBeacon[48] = 44; csaBeacon[49] = 2;
    WPA_PUT_LE32(csaBeacon + 50, (uint32_t)crc32(0, csaBeacon, 50));
    if (receiveWpa(&csaW, csaBeacon, 54, decoded) || !csaW.csa.pending ||
        csaW.csa.targetChannel != 44 || csaW.state != WPA_COMPLETED) goto done;
    // ProbeResp carrying Extended CSA IE 60 updates pending switch without touching linkBeacons.
    uint8_t csaProbe[64] = {0x50};
    memcpy(csaProbe + 4, own, 6); memcpy(csaProbe + 10, ap.bssid, 6); memcpy(csaProbe + 16, ap.bssid, 6);
    csaProbe[36] = 60; csaProbe[37] = 4; csaProbe[38] = 1; csaProbe[39] = 115;
    csaProbe[40] = 48; csaProbe[41] = 0;
    WPA_PUT_LE32(csaProbe + 42, (uint32_t)crc32(0, csaProbe, 42));
    unsigned beforeBeacons = csaW.linkBeacons;
    if (receiveWpa(&csaW, csaProbe, 46, decoded) || !csaW.csa.pending ||
        csaW.csa.targetChannel != 48 || csaW.csa.mode != 1 || csaW.linkBeacons != beforeBeacons) goto done;
  }
  uint64_t stale = monotonicMs() - 1000;
  w.lastLinkMs = stale;
  if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
      w.linkBeacons != 1 || w.lastLinkMs <= stale || !wpaLinkAlive(&w, stale + 15000)) goto done;
  w.lastLinkMs = stale;
  const unsigned badBeaconOffsets[] = {0,1,4,10,16,22,37,38,44};
  for (unsigned i = 0; i < COUNT(badBeaconOffsets); i++) {
    liveBeacon[badBeaconOffsets[i]] ^= 1;
    WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
    if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
        w.linkBeacons != 1 || w.lastLinkMs != stale) goto done;
    liveBeacon[badBeaconOffsets[i]] ^= 1;
  }
  WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
  liveBeacon[45] ^= 1;
  if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
      w.linkBeacons != 1 || w.lastLinkMs != stale) goto done;
  liveBeacon[45] ^= 1;
  const uint8_t badBeaconFlags[] = {2,4,0x40,0x80};
  for (unsigned i = 0; i < COUNT(badBeaconFlags); i++) {
    liveBeacon[1] = badBeaconFlags[i];
    WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
    if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
        w.linkBeacons != 1 || w.lastLinkMs != stale) goto done;
  }
  liveBeacon[1] = 0;
  WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
  for (size_t n = 0; n < sizeof(liveBeacon); n++)
    if (receiveWpa(&w, liveBeacon, n, decoded) ||
        w.linkBeacons != 1 || w.lastLinkMs != stale) goto done;
  uint8_t noChannel[46], hidden[45] = {0};
  memcpy(noChannel, liveBeacon, 42);
  WPA_PUT_LE32(noChannel + 42, (uint32_t)crc32(0, noChannel, 42));
  memcpy(hidden, liveBeacon, 36); hidden[38] = 3; hidden[39] = 1; hidden[40] = 36;
  WPA_PUT_LE32(hidden + 41, (uint32_t)crc32(0, hidden, 41));
  if (receiveWpa(&w, noChannel, sizeof(noChannel), decoded) || w.linkBeacons != 2 ||
      receiveWpa(&w, hidden, sizeof(hidden), decoded) || w.linkBeacons != 3) goto done;
  memset(liveBeacon + 38, 0, 4);
  WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
  if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) || w.linkBeacons != 4) goto done;
  memcpy(liveBeacon + 38, "IEEE", 4);
  WPA_PUT_LE32(liveBeacon + 45, (uint32_t)crc32(0, liveBeacon, 45));
  for (unsigned n = 0; n < 256; n++) {
    uint8_t ht[303] = {0};
    memcpy(ht, liveBeacon, 42); ht[42] = 61; ht[43] = (uint8_t)n;
    if (n) ht[44] = 36;
    WPA_PUT_LE32(ht + 44 + n, (uint32_t)crc32(0, ht, 44 + n));
    w.lastLinkMs = stale;
    unsigned before = w.linkBeacons;
    if (receiveWpa(&w, ht, 48 + n, decoded) ||
        w.linkBeacons != before + (n == 22) || (n != 22 && w.lastLinkMs != stale)) {
      fputs("FAIL: malformed HT Operation refreshed AP liveness\n", stderr);
      goto done;
    }
  }
  w.lastLinkMs = stale;
  memset(frame, 0, 135); frame[0] = 8; frame[1] = 2;
  memcpy(frame + 4, own, 6); memcpy(frame + 10, ap.bssid, 6); memcpy(frame + 16, ap.bssid, 6);
  memcpy(frame + 24, "\xaa\xaa\x03\0\0\0\x88\x8e", 8);
  memcpy(frame + 32, message, 99); // Plaintext M1 is processed, but cannot refresh liveness.
  if (receiveWpa(&w, frame, 135, decoded) || w.received != 1 || w.lastLinkMs != stale) goto done;
  wpaState(&w, WPA_COMPLETED);
  memcpy(w.keys[4], replacement, 16); w.keySet[4] = true;
  frameLength = wpaFixtureFrame(&w, 4, 1, data, sizeof(data), frame);
  if (!frameLength) goto done;
  frame[frameLength - 5] ^= 1; // Invalid MIC must not keep the link alive.
  if (receiveWpa(&w, frame, frameLength, decoded) || w.lastLinkMs != stale) goto done;
  frame[frameLength - 5] ^= 1;
  if (receiveWpa(&w, frame, frameLength, decoded) != sizeof(data) || w.lastLinkMs <= stale) goto done;
  w.lastLinkMs = stale;
  if (receiveWpa(&w, frame, frameLength, decoded) || w.lastLinkMs != stale) goto done;
  w.lastLinkMs = monotonicMs() - 15000;
  if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
      w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST || w.linkBeacons != 5 ||
      receiveWpa(&w, frame, frameLength, decoded)) goto done;
  puts("PASS: AP RX deadline, boundary/clock faults, terminal cleanup, beacon CRC/identity and authenticated freshness");
  stopWpa(&w);
  if (startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
  ap.qosEnabled = true;
  if (receiveWpa(&w, liveBeacon, sizeof(liveBeacon), decoded) ||
      w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST) goto done;
  ap.qosEnabled = false;
  puts("PASS: negotiated QoS session stops when AP removes WMM parameters");
  for (unsigned change = 0; change < 15; change++) {
    stopWpa(&w);
    uint8_t qosBeacon[151] = {0};
    size_t beaconSize = change < 3 ? 75 : 127;
    const uint8_t params[] = {221,24,0,0x50,0xf2,2,1,1,0,0,
                             3,0xa4,0,0,0x27,0xa4,0,0,0x42,0x43,94,0,0x62,0x32,47,0};
    memcpy(qosBeacon, liveBeacon, 45); memcpy(qosBeacon + 45, params, sizeof(params));
    ap.channel = qosBeacon[44] = 1; ap.capability = change == 1 ? 0x411 : 0x11;
    ap.rates[0] = 0x82; // Keep the fixture valid when switching its band to 2.4 GHz.
    ap.hasWmm = false; ap.qosEnabled = true;
    ap.htEnabled = change >= 3;
    ap.htShortGi = change == 10;
    ap.htCapabilities = ap.htShortGi ? 0x20 : 0;
    ap.ht40 = change >= 11;
    if (ap.ht40) {
      ap.channel = qosBeacon[44] = 36; ap.rates[0] = 0x8c; ap.htCapabilities = 2;
    }
    if (ap.htEnabled) {
      qosBeacon[71] = 45; qosBeacon[72] = 26; qosBeacon[76] = 255;
      qosBeacon[73] = ap.htCapabilities;
      qosBeacon[99] = 61; qosBeacon[100] = 22; qosBeacon[101] = ap.channel;
      qosBeacon[102] = ap.ht40 ? 5 : 0;
      ap.hasHt = ap.hasHtOperation = true; ap.htMcs[0] = 255;
      memcpy(ap.htOperation, qosBeacon + 101, 22);
    }
    if (decodeWmm(params + 2, 24, &ap) || startWpa(&w, &ap, own, pmk, monotonicMs())) goto done;
    WPA_PUT_LE16(qosBeacon + 34, ap.capability);
    WPA_PUT_LE32(qosBeacon + beaconSize - 4, (uint32_t)crc32(0, qosBeacon, beaconSize - 4));
    if (receiveWpa(&w, qosBeacon, beaconSize, decoded) ||
        w.state == WPA_DISCONNECTED || w.linkBeacons != 1) goto done;
    unsigned kept = 1;
    if (ap.htEnabled) {
      for (unsigned mode = 32; mode--;) { // Ends at 0; each beacon updates the RTS decision.
        qosBeacon[103] = mode;
        WPA_PUT_LE32(qosBeacon + beaconSize - 4,
                    (uint32_t)crc32(0, qosBeacon, beaconSize - 4));
        if (receiveWpa(&w, qosBeacon, beaconSize, decoded) || w.activeProtection != (mode & 3) ||
            w.state == WPA_DISCONNECTED || w.linkBeacons != ++kept) goto done;
      }
    }
    if (change == 3) qosBeacon[76] = 127; // AP no longer receives MCS7.
    else if (change == 4) qosBeacon[104] = 1; // Reserved for HT20: tolerated.
    else if (change == 5) qosBeacon[102] = 5; // The AP's 40 MHz side does not matter to HT20.
    else if (change == 6) qosBeacon[100] = 21; // Malformed HT Operation length.
    else if (change == 7) {
      memcpy(qosBeacon + 123, qosBeacon + 99, 24); // Duplicate HT Operation.
      beaconSize += 24;
    } else if (change == 8) qosBeacon[101] = 36; // HT primary conflicts with DS.
    else if (change == 9) qosBeacon[101] = qosBeacon[44] = 36; // AP moved channel.
    else if (change == 10) qosBeacon[73] = 0; // AP withdraws short-GI RX support.
    else if (change == 11) qosBeacon[73] = 0; // AP withdraws HT40 capability.
    else if (change == 12) qosBeacon[102] = 1; // AP withdraws 40 MHz operation.
    else if (change == 13) qosBeacon[102] = 7; // Secondary channel changed below.
    else if (change == 14) qosBeacon[101] = qosBeacon[44] = 44; // AP moved to another HT40 primary.
    else if (change == 2) qosBeacon[55] ^= 1; // Valid BE AIFSN update sets edcaDirty.
    else WPA_PUT_LE16(qosBeacon + 34, ap.capability ^ 0x400);
    WPA_PUT_LE32(qosBeacon + beaconSize - 4, (uint32_t)crc32(0, qosBeacon, beaconSize - 4));
    if (change < 3 || change == 4 || change == 5) {
      if (receiveWpa(&w, qosBeacon, beaconSize, decoded) ||
          w.state == WPA_DISCONNECTED || w.linkBeacons != kept + 1) goto done;
      if (change < 3 && !w.edcaDirty) goto done;
      if (change > 3 && w.edcaDirty) goto done;
      // Confirm invalid WMM/ACM/missing-WMM still disconnects.
      if (change == 2) {
        qosBeacon[59] |= 0x10; qosBeacon[63] |= 0x10; qosBeacon[67] |= 0x10; // BK, VI, VO.
        WPA_PUT_LE32(qosBeacon + beaconSize - 4, (uint32_t)crc32(0, qosBeacon, beaconSize - 4));
        if (receiveWpa(&w, qosBeacon, beaconSize, decoded) ||
            w.state == WPA_DISCONNECTED || w.linkBeacons != kept + 2) goto done;
        qosBeacon[55] |= 0x10; // ACM=1 on BE must disconnect.
        WPA_PUT_LE32(qosBeacon + beaconSize - 4, (uint32_t)crc32(0, qosBeacon, beaconSize - 4));
        if (receiveWpa(&w, qosBeacon, beaconSize, decoded) ||
            w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST) goto done;
      }
    } else if (receiveWpa(&w, qosBeacon, beaconSize, decoded) ||
        w.state != WPA_DISCONNECTED || w.failure != SESSION_LINK_LOST || w.linkBeacons != kept) goto done;
  }
  ap.qosEnabled = ap.htEnabled = ap.htShortGi = ap.ht40 = false;
  puts("PASS: WMM/slot/HT protection updates stay live and set RTS; ACM/missing WMM/channel/HT40/malformed HT stop session");
  result = 0;
done:
  if (result) fprintf(stderr, "FAIL: WPA fixture state=%d sent=%u installed=%u\n",
                      w.state, w.sends, w.keyInstalls);
  stopWpa(&w);
  if (eloop_is_timeout_registered(wpaHandshakeTimeout, &w, NULL)) result = 1;
  pmksaCacheClear();
  oweClearPending();
  tdClear();
  forced_memzero(pmk, sizeof(pmk));
  forced_memzero(&secCfg, sizeof(secCfg));
  eloop_destroy();
  if (!result) puts("PASS: WPA2 handshake, GTK rekey, MIC/replay/PN, timers and terminal AP disconnect handling");
  return result;
}

static int decodeEfuse(const uint8_t *physical, size_t size, uint8_t logical[512]) {
  memset(logical, 0xff, 512);
  size_t pos = 0;
  while (pos < size) {
    uint8_t header = physical[pos++];
    if (header == 0xff) return 0;
    unsigned block = header >> 4, words = header & 15;
    if ((header & 31) == 15) {
      if (pos == size) return -1;
      uint8_t extended = physical[pos++];
      if (extended == 0xff) return 0;
      block = ((extended & 0xf0) >> 1) | ((header >> 5) & 7);
      words = extended & 15;
    }
    for (unsigned word = 0; word < 4; word++) {
      if (words & (1u << word)) continue;
      unsigned dest = block * 8 + word * 2;
      if (pos + 2 > size || dest + 2 > 512) return -1;
      memcpy(logical + dest, physical + pos, 2);
      pos += 2;
    }
  }
  return 0;
}

static int injectionExchange(libusb_device_handle *usb, const uint8_t *frame, size_t length,
                              unsigned channel, unsigned width, unsigned rate, uint8_t token);
static int beaconUpload(libusb_device_handle *usb, const struct Beacon *ap);
static int beaconStart(libusb_device_handle *usb, const struct Beacon *ap);

static int kvrPmfSelftest(void) {
  struct Beacon ap = {.bssid={0x02,0xaa,0xbb,0xcc,0xdd,0xee}, .channel=36};
  const uint8_t own[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
  struct WpaSession w = {.ap=&ap, .state=WPA_COMPLETED, .pmfActive=true, .lastLinkMs=monotonicMs()};
  struct WpaSession apTx = {.ap=&ap, .pmfActive=true};
  memcpy(w.own, own, 6);
  memset(w.keys[4], 0x42, 16); w.keySet[4] = true;
  memset(apTx.keys[4], 0x42, 16); apTx.keySet[4] = true;
  uint8_t nrBody[16] = {52, WLAN_EID_NEIGHBOR_REPORT, 13};
  nrBody[13] = 81; nrBody[14] = 6; nrBody[15] = 7;
  uint8_t btmBody[20] = {7, WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED, 0, 0, 10,
                         WLAN_EID_NEIGHBOR_REPORT, 13};
  btmBody[17] = 115; btmBody[18] = 36; btmBody[19] = 9;
  uint8_t nrFrame[128], btmFrame[128], enc[4096], wire[4096], plain[4096];
  size_t nrLen = kvrTestBuildFrame(nrFrame, sizeof(nrFrame), own, ap.bssid,
                                   WLAN_ACTION_RADIO_MEASUREMENT,
                                   WLAN_RRM_NEIGHBOR_REPORT_RESPONSE, nrBody, sizeof(nrBody));
  size_t btmLen = kvrTestBuildFrame(btmFrame, sizeof(btmFrame), own, ap.bssid,
                                    WLAN_ACTION_WNM, WNM_BSS_TRANS_MGMT_REQ, btmBody, sizeof(btmBody));
  if (!nrLen || !btmLen) return 1;
  bool savedJson = jsonOutput;
  int pfd[2] = {-1, -1}, savedOut = -1, rc = 1;
  char captured[1024] = {0};
  ssize_t got = 0;
  fflush(stdout);
  if (pipe(pfd) || (savedOut = dup(STDOUT_FILENO)) < 0 || dup2(pfd[1], STDOUT_FILENO) < 0)
    goto done;
  (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
  jsonOutput = true;
  // Unprotected Cat 5/10 frames on a PMF link must be dropped without emitting JSON.
  (void)receiveWpa(&w, nrFrame, nrLen, plain);
  (void)receiveWpa(&w, btmFrame, btmLen, plain);
  fflush(stdout);
  got = read(pfd[0], captured, sizeof(captured) - 1);
  if (got > 0) goto done;
  // CCMP-protected Cat 5/10 frames on a PMF link must decrypt and emit JSON.
  size_t en = ccmpMgmtEncrypt(&apTx, nrFrame, nrLen - 4, enc, 18);
  if (!en) goto done;
  memcpy(wire, enc + 40, en - 40);
  WPA_PUT_LE32(wire + en - 40, (uint32_t)crc32(0, wire, (uInt)(en - 40)));
  (void)receiveWpa(&w, wire, en - 40 + 4, plain);
  en = ccmpMgmtEncrypt(&apTx, btmFrame, btmLen - 4, enc, 18);
  if (!en) goto done;
  memcpy(wire, enc + 40, en - 40);
  WPA_PUT_LE32(wire + en - 40, (uint32_t)crc32(0, wire, (uInt)(en - 40)));
  (void)receiveWpa(&w, wire, en - 40 + 4, plain);
  fflush(stdout);
  got = read(pfd[0], captured, sizeof(captured) - 1);
  if (got <= 0) goto done;
  captured[got] = 0;
  if (!strstr(captured, "\"type\":\"neighbor\"") ||
      !strstr(captured, "\"channel\":6") ||
      !strstr(captured, "\"inconsistent\":false") ||
      !strstr(captured, "\"type\":\"btm_request\"") ||
      !strstr(captured, "\"dialog_token\":7") ||
      !strstr(captured, "\"channel\":36"))
    goto done;
  rc = 0;
done:
  fflush(stdout);
  if (savedOut >= 0) { (void)dup2(savedOut, STDOUT_FILENO); close(savedOut); }
  if (pfd[0] >= 0) close(pfd[0]);
  if (pfd[1] >= 0) close(pfd[1]);
  jsonOutput = savedJson;
  forced_memzero(&w, sizeof(w));
  forced_memzero(&apTx, sizeof(apTx));
  if (!rc) puts("PASS: receiveWpa drops spoofed unprotected 11k/11v and parses CCMP-protected frames on PMF links");
  if (rc) return rc;
  // Verify active 11k Req, 11v Query, and 11v Resp wrap with CCMP when PMF is active,
  // and remain plaintext with valid descriptor when PMF is off.
  struct WpaSession sta = {.ap=&ap, .pmfActive=true};
  struct WpaSession apRx = {.ap=&ap, .pmfActive=true};
  memcpy(sta.own, own, 6); memcpy(apRx.own, ap.bssid, 6);
  memset(sta.keys[4], 0x42, 16); sta.keySet[4] = true;
  memset(apRx.keys[4], 0x42, 16); apRx.keySet[4] = true;
  // Swap addresses in apRx's check helper by decrypting with a matching session view.
  struct WpaSession peerDec = {.ap=&ap, .pmfActive=true};
  struct Beacon staAsPeer = {.bssid={0x02,0x11,0x22,0x33,0x44,0x55}, .channel=36};
  peerDec.ap = &staAsPeer; memcpy(peerDec.own, ap.bssid, 6);
  memset(peerDec.keys[4], 0x42, 16); peerDec.keySet[4] = true;
  const uint8_t target[6] = {0x02,0x22,0x33,0x44,0x55,0x66};
  uint8_t rawActs[3][64];
  size_t rawLens[3] = {
    kvrBuildNeighborReq(rawActs[0], sizeof(rawActs[0]), own, ap.bssid, 5, (const uint8_t *)"Lab", 3),
    kvrBuildBtmQuery(rawActs[1], sizeof(rawActs[1]), own, ap.bssid, 6, 1),
    kvrBuildBtmResponse(rawActs[2], sizeof(rawActs[2]), own, ap.bssid, 7, WNM_BSS_TM_ACCEPT, 0, target)
  };
  for (unsigned i = 0; i < 3; i++) {
    if (!rawLens[i]) return 1;
    size_t txLen = kvrPrepareMgmtTx(&sta, rawActs[i], rawLens[i], enc);
    if (txLen != 40 + rawLens[i] + 16 || !(enc[41] & 0x40)) return 1;
    const uint8_t *wf = enc + 40;
    const uint8_t *iv = wf + 24;
    if (iv[2] || iv[3] != 0x20) return 1;
    uint64_t pn = iv[0] | ((uint64_t)iv[1] << 8);
    for (unsigned j = 2; j < 6; j++) pn |= (uint64_t)iv[j + 2] << (8 * j);
    uint8_t aad[22], nonce[13], tag[8];
    size_t bodyLen = rawLens[i] - 24;
    if (!ccmpMgmtHeader(wf, 24, pn, aad, nonce)) return 1;
    memcpy(tag, wf + 24 + 8 + bodyLen, 8);
    if (ccm(false, sta.keys[4], nonce, aad, sizeof(aad), iv + 8, bodyLen, plain, tag) ||
        memcmp(plain, rawActs[i] + 24, bodyLen))
      return 1;
  }
  sta.pmfActive = false;
  size_t ptLen = kvrPrepareMgmtTx(&sta, rawActs[0], rawLens[0], enc);
  if (ptLen != 40 + rawLens[0] || (enc[41] & 0x40) ||
      memcmp(enc + 40, rawActs[0], rawLens[0])) return 1;
  forced_memzero(&sta, sizeof(sta));
  forced_memzero(&apRx, sizeof(apRx));
  forced_memzero(&peerDec, sizeof(peerDec));
  puts("PASS: active 11k Req / 11v Query / 11v Resp CCMP-protected under PMF and plaintext otherwise");
  return 0;
}

#define T2U_PHY_TUNE_INTEGRATION
#include "t2u_phy_tune.h"

static int securitySelftest(void);
static int tkipSelftest(void);
static int monTxSelftest(void);
static int labFileSelftest(void);
static int responderSelftest(void);
static int programChannelTxPower(libusb_device_handle *usb, const uint8_t efuse[512],
                                 unsigned channel, unsigned width, int secondaryDir);

static int labOverrideSelftest(void) {
  bool savedForceDfs = forceDfsTx, savedInjectAny = injectAnyAddr, savedDfsClient = dfsClientOptIn;
  struct PhyTuneConfig savedTune = phyTuneCfg;
  int failLine = 0;
#define LAB_CHECK(cond) do { if (!(cond)) { failLine = __LINE__; goto done; } } while (0)
  forceDfsTx = false; injectAnyAddr = false; dfsClientOptIn = false;
  phyTuneCfg.hasTxPowerCap = false; phyTuneCfg.hasTxPowerOverride = false;
  phyTuneCfg.txPowerOverrideDbm = 0;

  static const unsigned dfsCh[] = {52, 100, 144};
  uint8_t pe[512];
  memset(pe, 0, sizeof(pe));
  for (unsigned g = 0; g < 10; g++) pe[0x22 + g] = 40; // ch 144 uses group 9 (0x2b).
  pe[0x2a] = 40; pe[0x2b] = 40;

  // Default DFS policy: denied for managed/AP/STA TX, power lookup and raw injection.
  for (unsigned i = 0; i < COUNT(dfsCh); i++) {
    unsigned ch = dfsCh[i];
    LAB_CHECK(!managedChannel(ch) && !apChannel(ch) && !stationTxChannel(ch));
    LAB_CHECK(!repeaterChannelAllowed(ch) && !validInjectionRate(ch, 20, 4));
    LAB_CHECK(txPower(pe, ch, POWER_OFDM) == -1 && txPower(pe, ch, POWER_HT20) == -1);
    uint8_t mpdu[30] = {0x88}, buf[4096];
    LAB_CHECK(injectionFrame(buf, mpdu, sizeof(mpdu), ch, 20, 4, 0) == 0);
  }

  // With --force-dfs-tx: all three become TX-allowed, power uses conservative DFS caps.
  forceDfsTx = true;
  for (unsigned i = 0; i < COUNT(dfsCh); i++) {
    unsigned ch = dfsCh[i];
    LAB_CHECK(managedChannel(ch) && apChannel(ch) && stationTxChannel(ch));
    LAB_CHECK(repeaterChannelAllowed(ch) && validInjectionRate(ch, 20, 4));
    LAB_CHECK(!validInjectionRate(ch, 20, 0)); // CCK still invalid on 5 GHz DFS.
    int p = txPower(pe, ch, POWER_OFDM);
    LAB_CHECK(p >= 0 && p <= 20);
    struct Beacon profile = {.channel=(uint8_t)ch, .ht40=false, .vht80=false};
    LAB_CHECK(ratePower(&profile, 4, p) >= p && ratePower(&profile, 4, p) <= 30);
  }
  LAB_CHECK(!managedChannel(68) && !managedChannel(96) && !managedChannel(14) && !managedChannel(66));
  pe[0x24] = 0xff; // Corrupt factory PG base still fails safely on DFS (no invalid index sent).
  LAB_CHECK(txPower(pe, 52, POWER_OFDM) == -1);
  LAB_CHECK(programChannelTxPower(NULL, pe, 52, 20, 0) == LIBUSB_ERROR_NOT_SUPPORTED);
  pe[0x24] = 40;
  forceDfsTx = false;
  for (unsigned i = 0; i < COUNT(dfsCh); i++) {
    LAB_CHECK(!managedChannel(dfsCh[i]) && !apChannel(dfsCh[i]) && !stationTxChannel(dfsCh[i]));
    LAB_CHECK(txPower(pe, dfsCh[i], POWER_OFDM) == -1);
  }

  // Power override: default regional/country/cap caps apply; override bypasses them.
  struct Beacon powerAp = {.channel=36, .hasCountryMaxPower=true, .countryMaxPowerDbm=14,
                           .hasPowerConstraint=true, .powerConstraintDb=3};
  phyTuneCfg.hasTxPowerCap = true; phyTuneCfg.txPowerCapDbm = 8;
  LAB_CHECK(ratePower(&powerAp, 4, 20) == 16); // min(30, (14-3)*2=22, 8*2=16)
  LAB_CHECK(!phyTuneCfg.hasTxPowerOverride && !phyTuneParseTxPowerOverride("-1", &phyTuneCfg.txPowerOverrideDbm) &&
            !phyTuneCfg.hasTxPowerOverride);
  uint8_t ovr = 0;
  LAB_CHECK(!phyTuneParseTxPowerOverride("64", &ovr) && !phyTuneParseTxPowerOverride("abc", &ovr) &&
            !phyTuneParseTxPowerOverride("", &ovr) && !phyTuneParseTxPowerOverride("20.5", &ovr));
  LAB_CHECK(phyTuneParseTxPowerOverride("25", &ovr) && ovr == 25);
  phyTuneCfg.hasTxPowerOverride = true; phyTuneCfg.txPowerOverrideDbm = ovr;
  LAB_CHECK(ratePower(&powerAp, 4, 20) == 50 && ratePower(&powerAp, 44, 20) == 50 &&
            ratePower(&powerAp, 0, 20) == 50);
  LAB_CHECK(txPower(pe, 52, POWER_CCK) == -1 && txPower(pe, 14, POWER_OFDM) == -1);
  phyTuneCfg.txPowerOverrideDbm = 32; // 64 half-dBm units clamped to hardware 63.
  LAB_CHECK(ratePower(&powerAp, 4, 20) == 63);
  phyTuneCfg.txPowerOverrideDbm = 63;
  LAB_CHECK(ratePower(&powerAp, 44, 20) == 63);
  phyTuneCfg.hasTxPowerOverride = false;
  LAB_CHECK(ratePower(&powerAp, 4, 20) == 16); // Default cap behavior restored.

  // TXAGC index vs half-dBm offset: cap applies to half-dBm output power regardless of base != pgBase.
  LAB_CHECK(ratePower(&powerAp, 4, 8) == 4);   // base 8 (offset -12), cap 8 dBm (16) -> 16 - 12 = 4.
  LAB_CHECK(ratePower(&powerAp, 4, 42) == 38); // base 42 (offset +22), cap 8 dBm (16) -> 16 + 22 = 38.
  phyTuneCfg.hasTxPowerCap = false;
  LAB_CHECK(ratePower(&powerAp, 4, 8) == 10);  // country 14 - 3 = 11 dBm (22) -> 22 - 12 = 10.
  LAB_CHECK(ratePower(&powerAp, 4, 42) == 44); // country 14 - 3 = 11 dBm (22) -> 22 + 22 = 44.
  // DFS base capped at 20 preserves raw index cap (offset=0).
  struct Beacon dfsAp = {.channel=52};
  LAB_CHECK(txPowerBaseOffset(52, 20) == 0 && ratePower(&dfsAp, 4, 20) == 30);
  LAB_CHECK(txPowerBaseOffset(52, 8) == -12);

  // --inject-any-addr: injectionFrame still validates rate/length; flag only skips address filters.
  injectAnyAddr = true;
  uint8_t spoof[30] = {0x80};
  memset(spoof + 4, 0xff, 6); memset(spoof + 10, 0xaa, 6); memset(spoof + 16, 0xbb, 6);
  uint8_t outBuf[4096];
  LAB_CHECK(injectionFrame(outBuf, spoof, sizeof(spoof), 1, 20, 4, 0) != 0);
  LAB_CHECK(memcmp(outBuf + 50, spoof + 10, 6) == 0); // Addr2/TA preserved byte-for-byte.
  injectAnyAddr = false;

done:
  forceDfsTx = savedForceDfs; injectAnyAddr = savedInjectAny; dfsClientOptIn = savedDfsClient;
  phyTuneCfg = savedTune;
#undef LAB_CHECK
  if (failLine) { fprintf(stderr, "FAIL: labOverrideSelftest line %d\n", failLine); return 1; }
  puts("PASS: lab override flags (--force-dfs-tx, --tx-power-override, --inject-any-addr) and default reset");
  return 0;
}

#define T2U_PASSPOINT_SELFTEST
#include "t2u_passpoint.h"
#undef T2U_PASSPOINT_SELFTEST

static int selftest(void) {
  if (csaSelftest() || phyTuneSelftest() || labOverrideSelftest() || passpointSelftest()) return 1;
  // Verify DFS 40/80 capture geometry and DFS TX power policy.
  unsigned dc, ds;
  if (!capturePlanEx(52, 80, 0, &dc, &ds) || dc != 58 || ds != 0xa4 ||
      !capturePlanEx(100, 80, 0, &dc, &ds) || dc != 106 ||
      !capturePlanEx(116, 80, 0, &dc, &ds) || dc != 122 ||
      !capturePlanEx(132, 80, 0, &dc, &ds) || dc != 138) return 1;
  {
    uint8_t pe[512] = {0};
    for (unsigned g = 0; g < 10; g++) pe[0x22 + g] = 40;
    pe[0x30] = 0x10; // HT20 diff nibble = +1, OFDM diff nibble = 0
    int p52 = dfsTxPowerSafe(pe, 52, POWER_OFDM), p64 = dfsTxPowerSafe(pe, 64, POWER_HT40);
    if (p52 < 0 || p52 > 20 || p64 < 0 || p64 > 20 || dfsTxPowerSafe(pe, 36, POWER_OFDM) != -1 ||
        dfsTxPowerSafe(pe, 52, POWER_CCK) != -1) return 1;
    pe[0x24] = 0xff; // group 2 (ch 52) invalid factory value
    if (dfsTxPowerSafe(pe, 52, POWER_OFDM) != -1 || dfsTxPowerSafe(pe, 52, POWER_VHT80) != -1) return 1;
    pe[0x24] = 40;
    // Verify VHT80 checks both 40 MHz halves and DFS ratePower stays <= rtw8821a_txpwr_lmt mins.
    pe[0x25] = 0xff;
    if (dfsTxPowerSafe(pe, 52, POWER_VHT80) != -1) return 1;
    pe[0x25] = 24;
    pe[0x24] = 24; // Worst-case low factory base -> dfsTxPowerSafe returns 20 (10 dBm).
    static const struct { uint8_t ch, min20, min40, min80; } dfsLimits[] = {
      {52,30,30,20},{56,30,30,20},{60,30,24,20},{64,26,24,20},
      {100,28,24,20},{104,28,24,20},{108,30,30,20},{112,30,30,20},
      {116,30,30,20},{120,30,30,20},{124,30,30,20},{128,30,30,20},
      {132,28,30,20},{136,28,30,20},{140,26,24,20},{144,26,24,20},
    };
    for (unsigned i = 0; i < COUNT(dfsLimits); i++) {
      uint8_t ch = dfsLimits[i].ch;
      struct Beacon p20 = {.channel=ch};
      struct Beacon p40 = {.channel=ch, .ht40=true};
      struct Beacon p80 = {.channel=ch, .ht40=true, .vht=true, .vht80=true};
      int bOfdm = dfsTxPowerSafe(pe, ch, POWER_OFDM), bHt20 = dfsTxPowerSafe(pe, ch, POWER_HT20);
      int bHt40 = dfsTxPowerSafe(pe, ch, POWER_HT40), bVht80 = dfsTxPowerSafe(pe, ch, POWER_VHT80);
      if (bOfdm < 0 || bHt20 < 0 || bHt40 < 0 || bVht80 < 0) return 1;
      for (unsigned r = 4; r <= 19; r++) {
        if (ratePower(&p20, r, r < 12 ? bOfdm : bHt20) > dfsLimits[i].min20) return 1;
        if (ratePower(&p40, r, r < 12 ? bOfdm : bHt40) > (r < 12 ? dfsLimits[i].min20 : dfsLimits[i].min40)) return 1;
      }
      for (unsigned r = 44; r <= 53; r++)
        if (ratePower(&p80, r, bVht80) > dfsLimits[i].min80) return 1;
    }
    if (dfsClientOptIn) return 1; // must be off by default
    dfsClientOptIn = true;
    if (!stationTxChannel(52) || !stationTxChannel(144) || stationTxChannel(144 + 4) ||
        stationTxChannel(68) || stationTxChannel(96) || !stationTxChannel(36)) { dfsClientOptIn = false; return 1; }
    uint8_t rc[8];
    if (!firmwareRaCommandDfs(100, 20, 0, false, true, rc) || firmwareRaCommand(100, 20, 0, false, rc)) {
      dfsClientOptIn = false; return 1;
    }
    dfsClientOptIn = false;
    if (stationTxChannel(52)) return 1;
  }
  struct ApSession emptyAp = {0};
  if (startApSession(NULL, NULL, NULL) != LIBUSB_ERROR_INVALID_PARAM ||
      associateApSession(&emptyAp, NULL, NULL, 0) != LIBUSB_ERROR_INVALID_PARAM) return 1;
  uint8_t emptyEapol[4096];
  if (apEapolFrame(&emptyAp, emptyEapol) || receiveApEapol(&emptyAp, NULL, 0)) return 1;
  if (apEncrypt(&emptyAp, NULL, NULL, NULL, 0, emptyEapol) ||
      apDecrypt(&emptyAp, NULL, 0, emptyEapol)) return 1;
  if (apLocalReply(&emptyAp, 0, 0, NULL, 0, emptyEapol)) return 1;
  if (apDhcpReply(&emptyAp, NULL, NULL, 0, emptyEapol, NULL, 0) ||
      apDhcpSent(NULL, 0) != -1) return 1;
  if (beaconUpload(NULL, NULL) != LIBUSB_ERROR_INVALID_PARAM) return 1;
  if (beaconStart(NULL, NULL) != LIBUSB_ERROR_INVALID_PARAM) return 1;
  uint8_t rawFrame[4057] = {0xd0}, rawBuffer[4096];
  const uint8_t rawOwn[6] = {2,0,0,0,0,1}, rawPeer[6] = {2,0,0,0,0,2};
  memcpy(rawFrame + 4, rawPeer, 6); memcpy(rawFrame + 10, rawOwn, 6);
  WPA_PUT_LE16(rawFrame + 22, 0xabc3);
  for (unsigned rate = 0; rate <= 54; rate++) {
    for (unsigned band = 0; band < 2; band++) {
      unsigned channel = band ? 36 : 1;
      size_t size = injectionFrame(rawBuffer, rawFrame, 30, channel, 20, rate, 4);
      bool valid = (!band && rate <= 19) || (band && ((rate >= 4 && rate <= 19) || (rate >= 44 && rate <= 53)));
      if (!!size != valid) return 1;
      if (!valid) continue;
      uint16_t checksum = 0;
      for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(rawBuffer + i);
      unsigned expectedRateId = rate < 4 ? 8u : rate < 12 ? 7u : rate < 44 ? (band ? 5u : 3u) : 10u;
      if (size != 70 || checksum || memcmp(rawBuffer + 40, rawFrame, 30) ||
          ((WPA_GET_LE32(rawBuffer + 4) >> 16) & 31) != expectedRateId ||
          WPA_GET_LE32(rawBuffer + 16) != rate || WPA_GET_LE32(rawBuffer + 32) ||
          WPA_GET_LE32(rawBuffer + 36) != 0xabc000 ||
          !(WPA_GET_LE32(rawBuffer + 8) & (1u << 19))) return 1;
    }
  }
  for (size_t size = 0; size <= sizeof(rawFrame); size++)
    if (!!injectionFrame(rawBuffer, rawFrame, size, 1, 20, 0, 4) !=
        (size >= 10 && size <= 4056)) return 1;
  // Arbitrary addresses (including broadcast/multicast and custom SA), control frames, no-token and 40/80 MHz widths.
  if (injectionFrame(rawBuffer, rawFrame, 30, 52, 20, 4, 4) ||
      injectionFrame(rawBuffer, rawFrame, 30, 1, 80, 12, 4) ||
      injectionFrame(rawBuffer, rawFrame, 30, 36, 20, 4, 5)) return 1;
  if (injectionFrame(rawBuffer, rawFrame, 30, 1, 40, 12, 4) != 70 ||
      ((WPA_GET_LE32(rawBuffer + 4) >> 16) & 31) != 1 ||
      WPA_GET_LE32(rawBuffer + 20) != (1u << 5)) return 1;
  if (!injectionFrame(rawBuffer, rawFrame, 30, 1, 20, 0, 0) ||
      (WPA_GET_LE32(rawBuffer + 8) & (1u << 19))) return 1;
  uint8_t broadcastRaw[30] = {0x80};
  memset(broadcastRaw + 4, 0xff, 6);
  memcpy(broadcastRaw + 10, rawPeer, 6);
  if (injectionFrame(rawBuffer, broadcastRaw, sizeof(broadcastRaw), 1, 20, 0, 0) != 70 ||
      !(WPA_GET_LE32(rawBuffer) & (1u << 24))) return 1;
  uint8_t controlRaw[10] = {0xd4};
  memcpy(controlRaw + 4, rawPeer, 6);
  if (injectionFrame(rawBuffer, controlRaw, sizeof(controlRaw), 36, 20, 4, 0) != 50 ||
      WPA_GET_LE32(rawBuffer + 36) != 0) return 1;
  if (injectionFrame(rawBuffer, rawFrame, 30, 36, 40, 12, 0) != 70 ||
      WPA_GET_LE32(rawBuffer + 20) != (1u << 5)) return 1;
  if (injectionFrame(rawBuffer, rawFrame, 30, 36, 80, 44, 0) != 70 ||
      WPA_GET_LE32(rawBuffer + 20) != (2u << 5)) return 1;
  if (injectionExchange(NULL, rawFrame, 9, 1, 20, 0, 4) != LIBUSB_ERROR_INVALID_PARAM) return 1;
  puts("PASS: raw TX frame preservation, arbitrary addresses/control/HT/VHT rates, optional report token and bounds");
  const struct Beacon target = {.ssid="target", .ssidLength=6, .channel=36,
                                .bssid={2,0,0,0,0,1}};
  const char *names[] = {NULL,"target","targe","targetx","Target","other"};
  const unsigned targetChannels[] = {0,1,36};
  const uint8_t otherBssid[6] = {2,0,0,0,0,2};
  const uint8_t *addresses[] = {NULL,target.bssid,otherBssid};
  for (unsigned n = 0; n < COUNT(names); n++)
    for (unsigned c = 0; c < COUNT(targetChannels); c++)
      for (unsigned b = 0; b < COUNT(addresses); b++)
        if (matchesTarget(&target, names[n], targetChannels[c], addresses[b]) !=
            (n < 2 && c != 1 && b < 2)) return 1;
  puts("PASS: exact SSID/channel/BSSID conjunction and unselected scan behavior");
  uint8_t capabilities[600] = {0x80};
  struct Beacon advertised;
  if (decodeBeacon(capabilities, 42, &advertised) || advertised.hasHt || advertised.hasVht) return 1;
  capabilities[38] = 45; capabilities[39] = 26;
  WPA_PUT_LE16(capabilities + 40, 0x1234);
  for (unsigned i = 0; i < 16; i++) capabilities[43 + i] = i + 1;
  capabilities[66] = 191; capabilities[67] = 12;
  WPA_PUT_LE32(capabilities + 68, 0x12345678);
  WPA_PUT_LE16(capabilities + 72, 0xfffe);
  WPA_PUT_LE16(capabilities + 76, 0xfffd);
  if (decodeBeacon(capabilities, 84, &advertised) || !advertised.hasHt || !advertised.hasVht ||
      advertised.htCapabilities != 0x1234 || advertised.vhtCapabilities != 0x12345678 ||
      advertised.vhtRxMap != 0xfffe || advertised.vhtTxMap != 0xfffd ||
      memcmp(advertised.htMcs, capabilities + 43, 16)) return 1;
  for (unsigned length = 0; length < 256; length++) {
    capabilities[39] = length;
    if (length != 26 && !decodeBeacon(capabilities, 44 + length, &advertised)) return 1;
    capabilities[39] = 26; capabilities[67] = length;
    if (length != 12 && !decodeBeacon(capabilities, 72 + length, &advertised)) return 1;
  }
  capabilities[67] = 12;
  for (unsigned size = 39; size < 84; size++) {
    // Empty-SSID-only and HT-only boundaries are valid; all other cuts truncate.
    if (size != 42 && size != 70 && !decodeBeacon(capabilities, size, &advertised)) return 1;
  }
  memcpy(capabilities + 80, capabilities + 38, 28);
  if (!decodeBeacon(capabilities, 112, &advertised)) return 1;
  memcpy(capabilities + 80, capabilities + 66, 14);
  if (!decodeBeacon(capabilities, 98, &advertised)) return 1;
  puts("PASS: advertised HT/VHT layouts, absent, truncated, invalid-length and duplicate IEs");
  uint8_t operation[600] = {0x80};
  operation[38] = 61; operation[39] = 22; operation[40] = 36;
  for (unsigned i = 1; i < 22; i++) operation[40 + i] = i * 7;
  if (decodeBeacon(operation, 42, &advertised) || advertised.hasHtOperation ||
      decodeBeacon(operation, 66, &advertised) || !advertised.hasHtOperation ||
      advertised.channel != 36 || memcmp(advertised.htOperation, operation + 40, 22)) return 1;
  for (unsigned length = 0; length < 256; length++) {
    operation[39] = length;
    if (length != 22 && !decodeBeacon(operation, 44 + length, &advertised)) return 1;
  }
  operation[39] = 22;
  for (unsigned size = 43; size < 66; size++)
    if (!decodeBeacon(operation, size, &advertised)) return 1;
  operation[40] = 0;
  if (!decodeBeacon(operation, 66, &advertised)) return 1;
  operation[40] = 36;
  memcpy(operation + 62, operation + 38, 24);
  if (!decodeBeacon(operation, 90, &advertised)) return 1;
  operation[62] = 3; operation[63] = 1; operation[64] = 36;
  if (decodeBeacon(operation, 69, &advertised) || !advertised.hasHtOperation) return 1;
  operation[64] = 1;
  if (!decodeBeacon(operation, 69, &advertised)) return 1;
  memmove(operation + 41, operation + 38, 24);
  operation[38] = 3; operation[39] = 1; operation[40] = 1;
  if (!decodeBeacon(operation, 69, &advertised)) return 1;
  operation[40] = 36;
  if (decodeBeacon(operation, 69, &advertised) || !advertised.hasHtOperation) return 1;
  puts("PASS: HT Operation raw fields, exact lengths, truncation, duplicate and DS-channel conflicts");
  uint8_t wmmBeacon[600] = {0x80};
  const uint8_t wmm[] = {221,24,0,0x50,0xf2,2,1,1,0x83,0,
                        3,0xa4,0,0, 0x27,0xa4,0,0,
                        0x42,0x43,94,0, 0x62,0x32,47,0};
  memcpy(wmmBeacon + 38, wmm, sizeof(wmm));
  if (decodeBeacon(wmmBeacon, 42, &advertised) || advertised.hasWmm) return 1;
  for (unsigned rotation = 0; rotation < 4; rotation++) {
    for (unsigned ac = 0; ac < 4; ac++)
      memcpy(wmmBeacon + 48 + ac * 4, wmm + 10 + ((ac + rotation) % 4) * 4, 4);
    if (decodeBeacon(wmmBeacon, 68, &advertised) || !advertised.hasWmm ||
        advertised.wmmQosInfo != 0x83 || memcmp(advertised.wmmAc, wmm + 10, 16)) return 1;
  }
  memcpy(wmmBeacon + 38, wmm, sizeof(wmm));
  for (unsigned length = 5; length < 256; length++) {
    wmmBeacon[39] = length;
    if (length != 24 && !decodeBeacon(wmmBeacon, 44 + length, &advertised)) return 1;
  }
  wmmBeacon[39] = 24;
  for (unsigned size = 43; size < 68; size++)
    if (!decodeBeacon(wmmBeacon, size, &advertised)) return 1;
  for (unsigned version = 0; version < 256; version++) {
    wmmBeacon[45] = version;
    if (version != 1 && !decodeBeacon(wmmBeacon, 68, &advertised)) return 1;
  }
  wmmBeacon[45] = 1;
  for (unsigned ac = 0; ac < 4; ac++) {
    for (unsigned value = 0; value < 256; value++) {
      wmmBeacon[48 + ac * 4] = (wmm[10 + ac * 4] & 0xf0) | (value & 15);
      wmmBeacon[49 + ac * 4] = wmm[11 + ac * 4];
      if ((decodeBeacon(wmmBeacon, 68, &advertised) == 0) != ((value & 15) >= 2)) return 1;
      wmmBeacon[48 + ac * 4] = wmm[10 + ac * 4];
      wmmBeacon[49 + ac * 4] = value;
      bool valid = (value & 15) && (value & 15) <= (value >> 4);
      if ((decodeBeacon(wmmBeacon, 68, &advertised) == 0) != valid) return 1;
    }
    memcpy(wmmBeacon + 38, wmm, sizeof(wmm));
    wmmBeacon[48 + ac * 4] = (wmm[10 + ac * 4] & 0x9f) | (((ac + 1) % 4) << 5);
    if (!decodeBeacon(wmmBeacon, 68, &advertised)) return 1;
    memcpy(wmmBeacon + 38, wmm, sizeof(wmm));
  }
  memcpy(wmmBeacon + 64, wmm, sizeof(wmm));
  if (!decodeBeacon(wmmBeacon, 94, &advertised)) return 1;
  wmmBeacon[44] = 0; // Information subtype is not an EDCA parameter set.
  if (decodeBeacon(wmmBeacon, 68, &advertised) || advertised.hasWmm) return 1;
  wmmBeacon[44] = 1; wmmBeacon[43] = 3; // Unrelated vendor type.
  if (decodeBeacon(wmmBeacon, 68, &advertised) || advertised.hasWmm) return 1;
  puts("PASS: WMM AC mapping, lengths, versions, truncation, duplicates and contention bounds");
  uint8_t assoc[100] = {0x10};
  memcpy(assoc + 30, wmm, sizeof(wmm));
  struct Beacon qosAp = {.channel=36};
  uint32_t edca[4];
  if (!associationWmm(assoc, 60, &qosAp) || !edcaValues(&qosAp, edca) ||
      edca[0] != 0x0000a42b || edca[1] != 0x0000a44f ||
      edca[2] != 0x005e4322 || edca[3] != 0x002f3222) return 1;
  for (unsigned size = 0; size < 60; size++) {
    struct Beacon prior = qosAp;
    if (associationWmm(assoc, size, &qosAp) || memcmp(&prior, &qosAp, sizeof(prior))) return 1;
  }
  memcpy(assoc + 56, wmm, sizeof(wmm));
  if (associationWmm(assoc, 86, &qosAp)) return 1;
  qosAp.channel = 1; qosAp.capability = 0x400;
  if (associationWmm(assoc, 60, &qosAp)) return 1;
  WPA_PUT_LE16(assoc + 24, 0x400);
  if (!associationWmm(assoc, 60, &qosAp)) return 1;
  if (!edcaValues(&qosAp, edca) || edca[0] != 0xa425 || edca[1] != 0xa449) return 1;
  qosAp.capability = 0;
  if (associationWmm(assoc, 60, &qosAp)) return 1;
  WPA_PUT_LE16(assoc + 24, 0);
  if (!associationWmm(assoc, 60, &qosAp)) return 1;
  if (!edcaValues(&qosAp, edca) || edca[0] != 0xa446) return 1;
  qosAp.wmmAc[0][0] = 12;
  if (!edcaValues(&qosAp, edca) || (edca[0] & 255) != 250) return 1;
  qosAp.wmmAc[0][0] = 13;
  if (edcaValues(&qosAp, edca)) return 1;
  qosAp.wmmAc[0][0] = 0x13;
  if (edcaValues(&qosAp, edca)) return 1;
  qosAp.wmmAc[0][0] = 3;
  for (unsigned ac = 1; ac < 4; ac++) {
    uint8_t saved = qosAp.wmmAc[ac][0];
    qosAp.wmmAc[ac][0] |= 0x10;
    if (!edcaValues(&qosAp, edca)) return 1; // Unused category: must not refuse the AP.
    qosAp.wmmAc[ac][0] = saved;
  }
  WPA_PUT_LE16(qosAp.wmmAc[0] + 2, 0x7ff);
  if (!edcaValues(&qosAp, edca) || edca[0] != 0x07ffa446) return 1;
  WPA_PUT_LE16(qosAp.wmmAc[0] + 2, 0x800);
  if (edcaValues(&qosAp, edca)) return 1;
  qosAp.hasWmm = false;
  if (edcaValues(&qosAp, edca)) return 1;
  puts("PASS: WMM association bounds/atomicity, EDCA band/slot conversion, ACM and register limits");
  uint8_t htAssoc[200] = {0x10};
  memcpy(htAssoc + 30, wmm, sizeof(wmm));
  htAssoc[56] = 45; htAssoc[57] = 26; htAssoc[61] = 255;
  htAssoc[84] = 61; htAssoc[85] = 22; htAssoc[86] = 36;
  struct Beacon htAp = {.channel=36};
  htTest = true;
  if (!associationWmm(htAssoc, 112, &htAp) || !htTarget(&htAp, false)) return 1;
  for (unsigned size = 0; size < 112; size++) {
    struct Beacon prior = htAp;
    if (associationWmm(htAssoc, size, &htAp) || memcmp(&prior, &htAp, sizeof(prior))) return 1;
  }
  for (unsigned flags = 0; flags < 256; flags++) { // Protection changes how we send, not whether we join.
    htAssoc[88] = flags;
    if (!associationWmm(htAssoc, 112, &htAp) || htAp.htOperation[2] != flags) return 1;
  }
  htAssoc[88] = 0;
  for (unsigned i = 93; i < 102; i++) { // Basic HT-MCS bits above 1SS are accepted (bytes 7..15).
    htAssoc[i] = 1;
    if (!associationWmm(htAssoc, 112, &htAp)) return 1;
    htAssoc[i] = 0;
  }
  for (unsigned i = 102; i < 108; i++) { // Reserved Basic HT-MCS bytes 16..21 must be zero.
    htAssoc[i] = 1;
    if (associationWmm(htAssoc, 112, &htAp)) return 1;
    htAssoc[i] = 0;
  }
  htAssoc[86] = 1;
  if (associationWmm(htAssoc, 112, &htAp)) return 1;
  htAssoc[86] = 36; htAssoc[61] = 127;
  if (associationWmm(htAssoc, 112, &htAp)) return 1;
  htAssoc[61] = 255;
  memcpy(htAssoc + 108, htAssoc + 56, 28);
  if (associationWmm(htAssoc, 140, &htAp)) return 1;
  htSgiTest = true;
  struct Beacon beforeSgi = htAp;
  if (associationWmm(htAssoc, 112, &htAp) || memcmp(&beforeSgi, &htAp, sizeof(htAp))) return 1;
  htAssoc[58] = 0x20;
  if (!associationWmm(htAssoc, 112, &htAp)) return 1;
  htSgiTest = false;
  htAp.ht40 = true;
  htAssoc[58] = 2; htAssoc[87] = 5;
  if (!associationWmm(htAssoc, 112, &htAp)) return 1;
  for (unsigned channel = 1; channel < 256; channel++) {
    htAp.channel = htAssoc[86] = channel;
    for (unsigned flags = 0; flags < 256; flags++) {
      htAssoc[87] = flags;
      struct Beacon before = htAp;
      bool allowed = false;
      if (band24(channel)) {
        allowed = (channel <= 9 && (flags & 7) == 5) || (channel >= 5 && (flags & 7) == 7);
      } else {
        unsigned side = channel == 36 || channel == 44 || channel == 149 || channel == 157 ? 5 :
          channel == 40 || channel == 48 || channel == 153 || channel == 161 ? 7 : 0;
        allowed = side && (flags & 7) == side;
      }
      if (associationWmm(htAssoc, 112, &htAp) != allowed ||
          (!allowed && memcmp(&before, &htAp, sizeof(htAp)))) return 1;
    }
  }
  htAp.channel = htAssoc[86] = 36; htAssoc[87] = 5;
  for (unsigned mode = 0; mode < 4; mode++) {
    htAssoc[88] = mode;
    if (!associationWmm(htAssoc, 112, &htAp)) return 1;
  }
  htAssoc[88] = 0;
  htAssoc[108] = 191; htAssoc[109] = 12; WPA_PUT_LE16(htAssoc + 114, 0xffea); // One stream: MCS0..9.
  htAssoc[122] = 192; htAssoc[123] = 5; memcpy(htAssoc + 124, (uint8_t[5]){1,42,0,0xfc,0xff}, 5);
  const struct { uint8_t channel, side, width, center, rx, basic, best; } offers[] = {
    // HT Operation byte 1, VHT Operation width/center, receive and basic maps; expected best width.
    {36,5,1,42,0xea,0xfc,80}, {40,7,1,42,0xea,0xfe,80}, {44,5,1,42,0xe8,0xfc,80}, {48,7,1,42,0xe9,0xfc,80},
    {149,5,1,155,0xea,0xfc,80}, {161,7,1,155,0xea,0xfc,80}, {161,7,1,42,0xea,0xfc,41},
    {44,5,0,0,0xea,0xfc,41}, {44,5,1,155,0xea,0xfc,41}, {44,5,2,50,0xea,0xfc,41}, // 41: VHT40.
    {44,5,1,42,0xeb,0xfc,40}, {44,5,1,42,0xea,0xff,40}, {44,0,1,42,0xea,0xfc,20},
    // Real-world Basic VHT-MCS+NSS sets: 1SS field 0 (0xff00/0xfff0) keeps VHT80; only 1SS = 3 refuses.
    {44,5,1,42,0xea,0x00,80}, {44,5,1,42,0xea,0xf0,80}};
  for (unsigned i = 0; i < COUNT(offers); i++) {
    struct Beacon vhtAp = {.channel=offers[i].channel, .ht40=true, .vht=true, .vht80=true};
    htAssoc[86] = offers[i].channel; htAssoc[87] = offers[i].side; htAssoc[114] = offers[i].rx;
    htAssoc[124] = offers[i].width; htAssoc[125] = offers[i].center; htAssoc[127] = offers[i].basic;
    struct Beacon offered = vhtAp;
    if (associationWmm(htAssoc, 133, &vhtAp) != (offers[i].best == 80) ||
        decodeWmm(wmm + 2, 24, &offered) || decodeHt(45, htAssoc + 58, 26, &offered) ||
        decodeHt(61, htAssoc + 86, 22, &offered) || decodeHt(191, htAssoc + 110, 12, &offered) ||
        decodeHt(192, htAssoc + 124, 5, &offered)) return 1;
    fallbackWidth(&offered);
    if (!htTarget(&offered, false) || apWidth(&offered) != (offers[i].best & ~1u) ||
        offered.vht != (offers[i].best == 80 || offers[i].best == 41)) return 1;
  }
  htAssoc[86] = 36; htAssoc[87] = 5; htAssoc[114] = 0xea;
  memcpy(htAssoc + 124, (uint8_t[5]){1,42,0,0xfc,0xff}, 5);
  for (unsigned size = 0; size <= 133; size++) { // Whole elements only; without both VHT ones the session is HT40.
    struct Beacon vhtAp = {.channel=36, .ht40=true, .vht=true, .vht80=true};
    bool whole = size == 112 || size == 126 || size == 133;
    if (associationWmm(htAssoc, size, &vhtAp) != whole ||
        (whole && (!vhtAp.ht40 || vhtAp.vht != (size == 133) || vhtAp.vht80 != vhtAp.vht))) return 1;
  }
  if (!decodeHt(192, htAssoc + 124, 4, &(struct Beacon){0}) || !decodeHt(191, htAssoc + 110, 11, &(struct Beacon){0}) ||
      !decodeHt(192, htAssoc + 124, 5, &(struct Beacon){.hasVhtOperation=true})) return 1;
  puts("PASS: VHT operation/MCS map checks, 80 to 40 to 20 MHz fallback and HT40 when the response drops VHT");
  htAssoc[58] = 0;
  if (associationWmm(htAssoc, 112, &htAp)) return 1;
  htAssoc[58] = 0x62; htSgiTest = true;
  if (!associationWmm(htAssoc, 112, &htAp)) return 1; // HT40 short GI needs the AP's SGI40 bit.
  htAssoc[58] = 2;
  if (associationWmm(htAssoc, 112, &htAp)) return 1;
  htAssoc[58] = 0x62;
  htSgiTest = false;
  htTest = false;
  puts("PASS: HT association complete profile, truncation, protection/basic MCS, channel and duplicate guards");
  for (unsigned elapsed = 0; elapsed <= 2100; elapsed++) {
    unsigned expected = elapsed >= 2000 ? 0 : elapsed > 1900 ? 2000 - elapsed : 100;
    if (managementWait(123, 123 + elapsed) != expected) return 1;
  }
  if (managementWait(123, 122) || managementWait(123, UINT64_MAX)) return 1;
  // Exercise the actual CCX decoder and descriptor mutation for every token/status.
  struct Beacon rateAp = {.htFirmware=true};
  struct WpaSession signalSession = {.ap=&rateAp, .state=WPA_COMPLETED};
  struct RxRecord signalRx = {.hasSignal=true, .signalDbm=-60};
  uint8_t signalCommand[8] = {0};
  if (firmwareRssiCommand(&signalSession, 1000, signalCommand)) return 1;
  observePeerSignal(&signalSession, &signalRx, true, 1000);
  if (!signalSession.rssiValid || signalSession.rssiAverage != 40u * 1024 ||
      !firmwareRssiCommand(&signalSession, 1000, signalCommand) ||
      memcmp(signalCommand, (uint8_t[8]){0x42,0,0,40}, 8)) return 1;
  signalRx.signalDbm = -44;
  observePeerSignal(&signalSession, &signalRx, true, 1100);
  if (signalSession.rssiAverage != 41u * 1024) return 1;
  struct WpaSession signalBefore = signalSession;
  observePeerSignal(&signalSession, &signalRx, false, 1200);
  signalRx.bad = true; observePeerSignal(&signalSession, &signalRx, true, 1200);
  signalRx.bad = false; signalRx.c2h = true; observePeerSignal(&signalSession, &signalRx, true, 1200);
  signalRx.c2h = false; signalRx.hasSignal = false; observePeerSignal(&signalSession, &signalRx, true, 1200);
  signalRx.hasSignal = true; observePeerSignal(&signalSession, &signalRx, true, UINT64_MAX);
  observePeerSignal(&signalSession, &signalRx, true, 1099);
  if (memcmp(&signalSession, &signalBefore, sizeof(signalSession))) return 1;
  if (firmwareRssiCommand(&signalSession, 1099, signalCommand) ||
      firmwareRssiCommand(&signalSession, UINT64_MAX, signalCommand) ||
      firmwareRssiCommand(&signalSession, 3101, signalCommand)) return 1;
  signalSession.rssiReports = 1; signalSession.rssiReportedAt = 1000;
  if (firmwareRssiCommand(&signalSession, 2999, signalCommand) ||
      !firmwareRssiCommand(&signalSession, 3000, signalCommand)) return 1;
  signalSession.state = WPA_4WAY_HANDSHAKE;
  if (firmwareRssiCommand(&signalSession, 3000, signalCommand)) return 1;
  signalSession.state = WPA_COMPLETED; rateAp.htFirmware = false;
  observePeerSignal(&signalSession, &signalRx, true, 2000);
  if (signalSession.rssiSampledAt != 1100 ||
      firmwareRssiCommand(&signalSession, 3000, signalCommand)) return 1;
  rateAp.htFirmware = true;
  for (int dbm = -128; dbm <= 127; dbm++) {
    struct WpaSession sample = {.ap=&rateAp, .state=WPA_COMPLETED};
    signalRx.signalDbm = dbm;
    observePeerSignal(&sample, &signalRx, true, 100);
    if (sample.rssiValid != (dbm >= -110 && dbm < 20)) return 1;
    if (sample.rssiValid && (sample.rssiAverage < 1024 || sample.rssiAverage > 96u * 1024)) return 1;
  }
  signalRx.signalDbm = -70;
  observePeerSignal(&signalSession, &signalRx, true, 4000);
  if (signalSession.rssiAverage != 30u * 1024) return 1; // Reset stale average.
  puts("PASS: station RSSI averaging, accepted-frame/PHY guards, freshness and rate limit");
  struct WpaSession rateSession = {.ap=&rateAp};
  uint8_t rateFrame[10] = {0x0c,0,0,0,0,0,0,0,2,0};
  struct RxRecord rateRx = {.frame=rateFrame, .length=6, .c2h=true};
  for (unsigned value = 0; value < 256; value++) {
    rateFrame[2] = value;
    observeFirmwareRate(&rateSession, &rateRx);
    if (rateSession.firmwareRateReports != value + 1 ||
        rateSession.firmwareRate != (value & 127) ||
        rateSession.firmwareSgi != (value >> 7) ||
        rateSession.firmwareBandwidth != -1) return 1;
  }
  for (size_t length = 0; length <= sizeof(rateFrame); length++) {
    rateRx.length = length;
    unsigned before = rateSession.firmwareRateReports;
    observeFirmwareRate(&rateSession, &rateRx);
    if (rateSession.firmwareRateReports != before + (length >= 6) ||
        (length >= 6 && rateSession.firmwareBandwidth != (length >= 9 ? 2 : -1))) return 1;
  }
  struct WpaSession rateBefore = rateSession;
  rateFrame[3] = 1; observeFirmwareRate(&rateSession, &rateRx);
  rateFrame[3] = 0; rateFrame[0] = 3; observeFirmwareRate(&rateSession, &rateRx);
  rateFrame[0] = 0x0c; rateRx.c2h = false; observeFirmwareRate(&rateSession, &rateRx);
  rateRx.c2h = true; rateRx.bad = true; observeFirmwareRate(&rateSession, &rateRx);
  rateRx.bad = false; rateAp.htFirmware = false; observeFirmwareRate(&rateSession, &rateRx);
  if (memcmp(&rateBefore, &rateSession, sizeof(rateSession))) return 1;
  puts("PASS: firmware rate report bounds, station filter, raw rate/SGI and optional bandwidth");
  uint8_t reportFrame[9] = {3}, reportBuffer[70];
  struct RxRecord reportRx = {.frame=reportFrame, .length=9, .c2h=true};
  for (unsigned token = 0; token < 256; token++) {
    memset(reportBuffer, 0xa5, sizeof(reportBuffer));
    txDescriptor(reportBuffer, 30, 36, 0x12);
    bool validToken = token && !(token & 3);
    uint8_t original[70];
    memcpy(original, reportBuffer, sizeof(original));
    if (requestTxReport(reportBuffer, sizeof(reportBuffer), token) != validToken) return 1;
    if (!validToken) {
      if (memcmp(original, reportBuffer, sizeof(original))) return 1;
      continue;
    }
    uint16_t checksum = 0;
    for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(reportBuffer + i);
    if (checksum || WPA_GET_LE32(reportBuffer + 8) != (1u << 19) ||
        WPA_GET_LE32(reportBuffer + 24) != token ||
        memcmp(original + 40, reportBuffer + 40, 30)) return 1;
    for (unsigned status = 0; status < 256; status++) {
      reportFrame[2] = status;
      reportFrame[8] = token | 3; // Reserved low bits are not part of the sequence.
      if (decodeTxReport(&reportRx, token) != ((status & 0xc0) ? -1 : 1)) return 1;
      reportFrame[8] = (uint8_t)(token + 4);
      if (decodeTxReport(&reportRx, token)) return 1;
    }
  }
  for (unsigned length = 0; length < 9; length++) {
    reportRx.length = length;
    if (decodeTxReport(&reportRx, 4) != (length ? -2 : 0)) return 1;
  }
  reportRx.length = 9;
  reportRx.c2h = false;
  if (decodeTxReport(&reportRx, 4)) return 1;
  reportRx.c2h = true; reportFrame[0] = 4;
  if (decodeTxReport(&reportRx, 4)) return 1;
  for (unsigned length = 0; length < sizeof(reportBuffer); length++) {
    txDescriptor(reportBuffer, 30, 36, 0x12);
    if (requestTxReport(reportBuffer, length, 4)) return 1;
  }
  txDescriptor(reportBuffer, 30, 36, 0x12);
  WPA_PUT_LE32(reportBuffer + 8, 0xfff7ffffu);
  WPA_PUT_LE32(reportBuffer + 24, 0xffffffffu);
  if (!requestTxReport(reportBuffer, sizeof(reportBuffer), 4) ||
      WPA_GET_LE32(reportBuffer + 8) != 0xffffffffu ||
      WPA_GET_LE32(reportBuffer + 24) != 0xfffff004u) return 1;
  uint16_t reportChecksum = 0;
  for (unsigned i = 0; i < 32; i += 2) reportChecksum ^= WPA_GET_LE16(reportBuffer + i);
  if (reportChecksum) return 1;
  reportBuffer[2] = 39;
  if (requestTxReport(reportBuffer, sizeof(reportBuffer), 4)) return 1;
  puts("PASS: CCX TX report token/status bounds, unrelated events and descriptor checksum");
  struct Beacon reportAp = {.txReports=true};
  struct WpaSession reports = {.ap=&reportAp, .txReportCount=63,
                              .txReportPending=UINT64_MAX - 1};
  reportRx = (struct RxRecord){.frame=reportFrame, .length=9, .c2h=true};
  reportFrame[0] = 3; reportFrame[2] = 0; reportFrame[8] = 4;
  reportAp.txReports = false;
  observeTxReport(&reports, &reportRx);
  if (reports.txAcked || reports.txReportPending != UINT64_MAX - 1) return 1;
  reportAp.txReports = true;
  for (unsigned length = 0; length < 9; length++) {
    reportRx.length = length;
    observeTxReport(&reports, &reportRx);
    if (reports.txAcked || reports.txReportPending != UINT64_MAX - 1) return 1;
  }
  if (reports.txReportMalformed != 8) return 1;
  reportRx.length = 9;
  reportFrame[8] = 0; observeTxReport(&reports, &reportRx);
  reportFrame[8] = 4; reportRx.c2h = false; observeTxReport(&reports, &reportRx);
  reportRx.c2h = true; reportFrame[0] = 4; observeTxReport(&reports, &reportRx);
  if (reports.txAcked || reports.txReportPending != UINT64_MAX - 1) return 1;
  reportFrame[0] = 3;
  unsigned acked = 0, noAck = 0;
  for (unsigned index = 63; index; index--) {
    reportFrame[8] = (index << 2) | 3;
    reportFrame[2] = index & 1 ? 0 : 0xc0;
    if (index & 1) acked++; else noAck++;
    observeTxReport(&reports, &reportRx);
    observeTxReport(&reports, &reportRx); // Duplicate must not change either count.
    if (reports.txAcked != acked || reports.txNoAck != noAck ||
        reports.txReportPending != ((UINT64_C(1) << index) - 2)) return 1;
  }
  if (reports.txReportPending || reports.txAcked != 32 || reports.txNoAck != 31) return 1;
  // Verify TX report sequence wrap past 63 preserves rateWatermark ordering.
  struct Beacon wrapAp = {.htAdaptive=true, .htEnabled=true, .txReports=true};
  struct WpaSession wrap = {.ap=&wrapAp, .state=WPA_COMPLETED, .txReportCount=64, .rateWatermark=63};
  wrap.txReportSeq[1] = 64; wrap.txReportPending = UINT64_C(1) << 1;
  reportFrame[0] = 3; reportFrame[2] = 0; reportFrame[8] = 4;
  observeTxReport(&wrap, &reportRx);
  if (wrap.txReportPending || wrap.txAcked != 1 || wrap.rateAcks != 1) return 1;
  puts("PASS: HT TX report correlation, reverse order, duplicates, unknown/malformed events, wrap >63 and all tokens");
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
  tunnel.control = pair[0];
  if (tunnelRelease(true)) return 1;
  char byte;
  if (recv(pair[1], &byte, 1, MSG_DONTWAIT) != -1 || errno != EAGAIN) return 1;
  for (unsigned i = 0; i < 2; i++) {
    tunnel.fd = open("/dev/null", O_RDONLY);
    int old = tunnel.fd;
    tunnel.requested = true;
    strcpy(tunnel.name, "fixture");
    if (old < 0 || send(pair[1], "C", 1, 0) != 1 || tunnelRelease(true) ||
        tunnel.control != pair[0] || tunnel.fd != -1 || tunnel.requested || tunnel.name[0] ||
        fcntl(old, F_GETFD) != -1 || errno != EBADF ||
        recv(pair[1], &byte, 1, 0) != 1 || byte != 'D') return 1;
  }
  if (send(pair[1], "C", 1, 0) != 1 || tunnelClose() || tunnel.control != -1 ||
      recv(pair[1], &byte, 1, 0) != 0) return 1;
  close(pair[1]);
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
  tunnel.control = pair[0]; tunnel.requested = true;
  tunnel.fd = open("/dev/null", O_RDONLY);
  int old = tunnel.fd;
  if (old < 0 || send(pair[1], "E", 1, 0) != 1 || tunnelRelease(true) != -1 ||
      !tunnel.requested || tunnel.fd != -1 || fcntl(old, F_GETFD) != -1 || errno != EBADF ||
      recv(pair[1], &byte, 1, 0) != 1 || byte != 'D') return 1;
  close(pair[0]); close(pair[1]); tunnel.control = -1; tunnel.requested = false;
  puts("PASS: parent idle reset, two drop acknowledgments, FD closure, EOF and failed-cleanup gate");
  for (unsigned mode = 2; mode <= 4; mode++) {
    const unsigned windows[] = {0,1,30,3600};
    for (unsigned j = 0; j < COUNT(windows); j++) {
      for (unsigned phase = 0; phase <= 2; phase++) {
        uint64_t limit = phase < 2 ? 6000 : mode == 3 ? (uint64_t)windows[j] * 1000 :
          mode == 4 ? 20000 : 6000;
        if (ipWindowExpired(phase, 0, mode, windows[j]) ||
            (limit && (ipWindowExpired(phase, limit - 1, mode, windows[j]) ||
                       !ipWindowExpired(phase, limit, mode, windows[j]))) ||
            ipWindowExpired(phase, UINT64_C(86400000), mode, windows[j]) != (limit != 0)) return 1;
      }
    }
  }
  puts("PASS: bounded IP setup/test windows and maintained-session deadline exemption");
  const int outcomes[] = {0,SESSION_LINK_LOST,LIBUSB_ERROR_TIMEOUT,LIBUSB_ERROR_NOT_FOUND,
    LIBUSB_ERROR_ACCESS,LIBUSB_ERROR_IO,LIBUSB_ERROR_NO_DEVICE,LIBUSB_ERROR_NOT_SUPPORTED,
    SESSION_CLEANUP_FAILED,LIBUSB_ERROR_INTERRUPTED,SESSION_LEASE_LOST};
  for (unsigned i = 0; i < COUNT(outcomes); i++) {
    if (afterCancellation(outcomes[i], false) != outcomes[i] ||
        afterCancellation(outcomes[i], true) !=
          (outcomes[i] == 0 ? LIBUSB_ERROR_INTERRUPTED : outcomes[i])) return 1;
    if (afterCleanup(outcomes[i], 0) != outcomes[i] ||
        afterCleanup(outcomes[i], LIBUSB_ERROR_NO_DEVICE) !=
          (outcomes[i] == 0 ? LIBUSB_ERROR_NO_DEVICE : outcomes[i])) return 1;
    const int failures[] = {LIBUSB_ERROR_IO, LIBUSB_ERROR_TIMEOUT, LIBUSB_ERROR_ACCESS,
                           LIBUSB_ERROR_NOT_FOUND, SESSION_CLEANUP_FAILED};
    for (unsigned j = 0; j < COUNT(failures); j++) {
      int result = afterCleanup(outcomes[i], failures[j]);
      if (result != SESSION_CLEANUP_FAILED ||
          afterCleanup(result, LIBUSB_ERROR_NO_DEVICE) != SESSION_CLEANUP_FAILED ||
          reconnectAgain(result, true, 1, 0, false, true, false) ||
          reconnectAgain(result, true, 1, 0, false, true, true)) return 1;
    }
    for (unsigned hotplug = 0; hotplug < 2; hotplug++) {
      bool removed = hotplug && outcomes[i] == LIBUSB_ERROR_NO_DEVICE;
      if (reconnectAgain(outcomes[i], true, 1, 0, false, hotplug, false) != (i < 4 || removed) ||
          reconnectAgain(outcomes[i], false, 1, 0, false, hotplug, false) != removed ||
          reconnectAgain(outcomes[i], true, 4, 0, false, hotplug, false) ||
          reconnectAgain(outcomes[i], true, 2, 2, false, hotplug, false) ||
          reconnectAgain(outcomes[i], true, 1, 0, true, hotplug, false) ||
          reconnectAgain(outcomes[i], true, UINT_MAX, UINT_MAX, false, hotplug, true) !=
            (i < 4 || removed || outcomes[i] == SESSION_LEASE_LOST) ||
          reconnectAgain(outcomes[i], false, UINT_MAX, 0, false, hotplug, true) != removed ||
          reconnectAgain(outcomes[i], true, 1, 0, true, hotplug, true)) return 1;
    }
  }
  puts("PASS: reconnect retry whitelist, cleanup gate, attempt/success bounds and cancellation");
  const unsigned backoffBase[] = {1000, 1000, 2000, 4000, 8000, 16000, 16000, 16000};
  for (unsigned i = 0; i < COUNT(backoffBase); i++) {
    unsigned base = backoffBase[i];
    if (reconnectBackoffMs(i, 0) != base ||
        reconnectBackoffMs(i, UINT64_MAX) < base || reconnectBackoffMs(i, UINT64_MAX) > base + base / 4 ||
        reconnectBackoffMs(i, 123456789) < base || reconnectBackoffMs(i, 123456789) > base + base / 4 ||
        reconnectBackoffMs(i, 250) != reconnectBackoffMs(i, 250)) return 1;
  }
  if (!reconnectAgain(SESSION_LINK_LOST, true, 1000, 1000, false, false, true) ||
      reconnectAgain(SESSION_LINK_LOST, true, 1000, 1000, false, false, false) ||
      !reconnectAgain(SESSION_LEASE_LOST, true, 1000, 1000, false, false, true) ||
      reconnectAgain(SESSION_LEASE_LOST, true, 1000, 1000, false, false, false) ||
      reconnectAgain(LIBUSB_ERROR_ACCESS, true, 1, 0, false, true, true) ||
      reconnectAgain(SESSION_LINK_LOST, false, 1, 0, false, true, true) ||
      !reconnectAgain(LIBUSB_ERROR_NO_DEVICE, false, 1000, 1000, false, true, true) ||
      !reconnectAgain(0, true, 1, 0, false, false, true) ||
      reconnectAgain(0, true, 1, 0, true, false, true)) return 1;
  puts("PASS: bounded reconnect backoff (1-16s plus <=25% jitter) and maintained-session retry truth table");
  uint8_t logical[512];
  // Factory-map decoder: sparse words, extended offsets, later overrides.
  const uint8_t valid[] = {0x2e, 0x12, 0x34, 0x0f, 0x4e, 0x57, 0x23,
                           0x2e, 0x56, 0x78, 0xff};
  const uint8_t shortWord[] = {0x2e, 0x12};
  const uint8_t shortHeader[] = {0x0f};
  const uint8_t overflow[] = {0xef, 0xfe, 0, 0};
  if (decodeEfuse(valid, sizeof(valid), logical) != 0 ||
      logical[16] != 0x56 || logical[17] != 0x78 || logical[18] != 0xff ||
      logical[256] != 0x57 || logical[257] != 0x23 ||
      decodeEfuse(shortWord, sizeof(shortWord), logical) == 0 ||
      decodeEfuse(shortHeader, sizeof(shortHeader), logical) == 0 ||
      decodeEfuse(overflow, sizeof(overflow), logical) == 0) {
    fputs("FAIL: factory-map decoder\n", stderr);
    return 1;
  }
  puts("PASS: factory-map decoding and malformed-input rejection");
  struct TableState s = {.matched = true};
  tableEntry(&s, 0x8000020c, 2); tableEntry(&s, 0x40000000, 2);
  if (tableEntry(&s, 0xc78, 2)) return 1;
  tableEntry(&s, 0x90000200, 2); tableEntry(&s, 0x40000000, 2);
  if (!tableEntry(&s, 0xc78, 2)) return 1;
  tableEntry(&s, 0xa0000000, 2);
  if (tableEntry(&s, 0xc78, 2)) return 1;
  tableEntry(&s, 0xb0000000, 2);
  if (!tableEntry(&s, 0xc78, 2) || positiveCondition(0x81000200, 2) ||
      positiveCondition(0x80000400, 2)) return 1;
  uint8_t board[512];
  memset(board, 0xff, sizeof(board));
  if (externalAmplifiers(board)) return 1; // Unprogrammed bytes mean none.
  board[0xbc] = 1; board[0xbf] = 8;
  amplifiers = externalAmplifiers(board);
  bool external = positiveCondition(0x8000020c, 2) && !positiveCondition(0x9000040c, 2) &&
                  !positiveCondition(0x80000201, 2);
  amplifiers = 0;
  if (!external) return 1;
  uint8_t record[128] = {0};
  record[0] = 48; record[2] = 4; record[3] = 1; // 32 PHY bytes, one shift byte
  uint8_t *frame = record + 57;
  frame[0] = 0x80; frame[34] = 0x10;
  frame[36] = 0; frame[37] = 3; memcpy(frame + 38, "AP1", 3);
  frame[41] = 3; frame[42] = 1; frame[43] = 6;
  struct RxRecord rx;
  struct Beacon beacon;
  if (decodeRx(record, 112, &rx) || rx.consumed != 112 || rx.length != 48 ||
      decodeBeacon(rx.frame, rx.length, &beacon) || beacon.channel != 6 ||
      beacon.ssidLength != 3 || !beacon.privacy || memcmp(beacon.ssid, "AP1", 3) ||
      decodeRx(record, 104, &rx) == 0 || decodeRx(record, 23, &rx) == 0) return 1;
  frame[37] = 33;
  if (decodeBeacon(frame, 48, &beacon) == 0) return 1;
  const uint8_t rsn[] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
  struct wpa_ie_data security;
  if (wpa_parse_wpa_ie_rsn(rsn, sizeof(rsn), &security) ||
      security.pairwise_cipher != WPA_CIPHER_CCMP || security.key_mgmt != WPA_KEY_MGMT_PSK ||
      wpa_parse_wpa_ie_rsn(rsn, sizeof(rsn) - 1, &security) == 0) return 1;
  uint8_t advertisement[128] = {0x80};
  advertisement[36] = 0; advertisement[37] = 3;
  memcpy(advertisement + 38, "AP1", 3);
  advertisement[41] = 1; advertisement[42] = 2;
  advertisement[43] = 0x82; advertisement[44] = 0x84;
  memcpy(advertisement + 45, rsn, sizeof(rsn));
  size_t end = 45 + sizeof(rsn);
  if (decodeBeacon(advertisement, end + 4, &beacon) ||
      beacon.rateCount != 2 || beacon.rates[1] != 0x84 ||
      beacon.rsnLength != sizeof(rsn) || memcmp(beacon.rsn, rsn, sizeof(rsn))) return 1;
  memcpy(advertisement + end, rsn, sizeof(rsn));
  if (!decodeBeacon(advertisement, end + sizeof(rsn) + 4, &beacon)) return 1;
  advertisement[46] = 255;
  if (!decodeBeacon(advertisement, end + 4, &beacon)) return 1;
  advertisement[46] = 2; advertisement[22] = 1; // Non-zero fragment number must be rejected.
  if (!decodeBeacon(advertisement, end + 4, &beacon)) return 1;
  advertisement[22] = 0;
  const struct IqPair stable[] = {{512,-5}, {511,-4}, {800,700}};
  const struct IqPair unstable[] = {{512,0}, {515,0}, {518,0}};
  struct IqPair average;
  if (!iqComplete(0xe71f, false) || iqComplete(0xf71f, false) ||
      iqComplete(0xe31f, false) || iqComplete(0xef1f, true)) {
    fputs("FAIL: IQ ready/failure status decoding\n", stderr);
    return 1;
  }
  if (signed11(0x7ff) != -1 || signed11(0x400) != -1024 ||
      signed11(0x200) != 512 || !averageIq(stable, 3, &average) ||
      average.x != 511 || average.y != -4 || averageIq(unstable, 3, &average)) return 1;
  if (vdfPhase(0, 0) || vdfPhase(0, 10) != 0x66 || vdfPhase(10, 0) != 0x3f9b) return 1; // rtw8821a tx_dt.
  puts("PASS: RSN/rate parsing, duplicate/truncated IE rejection and IQ convergence");
  memset(logical, 0xff, sizeof(logical));
  logical[0x10] = 42; logical[0x16] = 44; logical[0x1b] = 0xfe;
  logical[0x22] = 46; logical[0x30] = 3;
  if (txPower(logical, 1, POWER_CCK) != 30 || txPower(logical, 1, POWER_OFDM) != 34 ||
      txPower(logical, 36, POWER_OFDM) != 43 || txPower(logical, 36, POWER_CCK) != -1 ||
      txPower(logical, 100, POWER_OFDM) != -1) return 1;
  logical[0x1b] = 0xff;
  if (txPower(logical, 1, POWER_OFDM) != 35) {
    fputs("FAIL: signed -1 factory power adjustment rejected\n", stderr);
    return 1;
  }
  logical[0x10] = 0xff;
  if (txPower(logical, 1, POWER_CCK) != -1) return 1;
  uint8_t powerMap[512] = {0};
  const int signedNibble[] = {0,1,2,3,4,5,6,7,-8,-7,-6,-5,-4,-3,-2,-1};
  const int offsets[4][2] = {{-12,0},{-8,-6},{-6,-4},{-6,-4}};
  for (unsigned band = 0; band < 2; band++) {
    unsigned channel = band ? 36 : 1;
    for (unsigned base = 0; base < 256; base++) {
      powerMap[0x10] = powerMap[band ? 0x22 : 0x16] = base;
      for (unsigned adjustment = 0; adjustment < 256; adjustment++) {
        powerMap[band ? 0x30 : 0x1b] = adjustment;
        for (unsigned rate = 0; rate < 4; rate++) {
          int diff = rate == POWER_CCK || rate == POWER_HT40 ? 0 : signedNibble[
            rate == POWER_HT20 ? adjustment / 16 : adjustment % 16];
          int expected = (int)base + diff + offsets[rate][band];
          if (base > 63 || expected < 0 || expected > 63 || (!rate && band)) expected = -1;
          if (txPower(powerMap, channel, rate) != expected) {
            fputs("FAIL: rate-specific factory TX power range/nibble\n", stderr);
            return 1;
          }
        }
      }
    }
  }
  for (unsigned g = 0; g < 5; g++) powerMap[0x10 + g] = powerMap[0x16 + g] = 40;
  powerMap[0x22] = 40; powerMap[0x23] = 41;
  powerMap[0x1b] = 0x8f; powerMap[0x30] = 0x7e;
  if (txPower(powerMap, 40, POWER_HT40) != 36 || txPower(powerMap, 44, POWER_HT40) != 37 ||
      txPower(powerMap, 48, POWER_HT40) != 37) return 1;
  if (txPower(powerMap, 1, POWER_HT20) != 26 || txPower(powerMap, 1, POWER_OFDM) != 31 ||
      txPower(powerMap, 36, POWER_HT20) != 43 || txPower(powerMap, 36, POWER_OFDM) != 32 ||
      txPower(powerMap, 1, (enum PowerRate)-1) != -1 ||
      txPower(powerMap, 36, POWER_HT40) != 36 ||
      txPower(powerMap, 1, POWER_HT40) != 34 ||
      txPower(powerMap, 36, (enum PowerRate)5) != -1) return 1;
  powerMap[0x22] = 40; powerMap[0x23] = 45; // rtw88: average base 42, minus 1 or plus 2, for channel 42.
  for (unsigned channel = 36; channel <= 48; channel += 4) {
    powerMap[0x36] = 0xf0;
    if (txPower(powerMap, channel, POWER_VHT80) != 42 - 1 - 4) return 1;
    powerMap[0x36] = 0x2f;
    if (txPower(powerMap, channel, POWER_VHT80) != 42 + 2 - 4) return 1;
  }
  powerMap[0x36] = 0x10; powerMap[0x2c] = 50; powerMap[0x2d] = 53; powerMap[0x2e] = 40; // Groups 10-12.
  for (unsigned channel = 149; channel <= 161; channel += 4)
    if (txPower(powerMap, channel, POWER_VHT80) != 51 + 1 - 4) return 1;
  powerMap[0x23] = 64;
  if (txPower(powerMap, 36, POWER_VHT80) != -1 || txPower(powerMap, 1, POWER_VHT80) != -1) return 1;
  powerMap[0x23] = 41;
  for (unsigned channel = 0; channel < 256; channel++)
    if ((managedChannel(channel) != (txPower(powerMap, channel, POWER_HT20) != -1)) ||
        ((managedChannel(channel) && channel != 165) != (txPower(powerMap, channel, POWER_HT40) != -1))) return 1;
  // 2.4 GHz HT40 ratePower: min(limit_20M[primary], limit_40M[center]) per phy.c:2320-2333.
  const struct Beacon two40Mid = {.channel=6, .ht40=true, .htOperation={6,5}};
  const struct Beacon two40Edge = {.channel=13, .ht40=true, .htOperation={13,7}};
  const struct Beacon two40High = {.channel=8, .ht40=true, .htOperation={8,5}};
  if (ratePower(&two40Mid, 12, 20) != 32 || ratePower(&two40Edge, 12, 20) != 22 ||
      ratePower(&two40High, 12, 20) != 24) return 1;
  if (txPower(powerMap, 6, POWER_HT20) == -1 || txPower(powerMap, 6, POWER_CCK) == -1 ||
      txPower(powerMap, 11, POWER_OFDM) == -1 || txPower(powerMap, 44, POWER_HT20) == -1 ||
      txPower(powerMap, 48, POWER_OFDM) == -1 || txPower(powerMap, 14, POWER_HT20) != -1 ||
      txPower(powerMap, 52, POWER_HT20) != -1 || txPower(powerMap, 144, POWER_HT20) != -1) return 1;
  const struct Beacon five = {.channel=44}, two = {.channel=6}, twoEdge = {.channel=1}, two13 = {.channel=13};
  if (ratePower(&five, 4, 14) != 24 || ratePower(&five, 11, 14) != 20 ||
      ratePower(&five, 16, 18) != 28 || ratePower(&five, 17, 18) != 26 ||
      ratePower(&five, 19, 18) != 22 || ratePower(&five, 12, 60) != 63 ||
      ratePower(&two, 0, 20) != 28 || ratePower(&two, 4, 20) != 32 ||
      ratePower(&two, 11, 20) != 28 || ratePower(&two, 12, 20) != 32 ||
      ratePower(&two, 19, 20) != 26 || ratePower(&twoEdge, 4, 20) != 30 ||
      ratePower(&twoEdge, 12, 20) != 26 || ratePower(&two13, 0, 20) != 26 ||
      ratePower(&two13, 4, 20) != 24 || ratePower(&two13, 12, 20) != 24) return 1;
  if (!captureChannel(14) || managedChannel(14) || !apChannel(149) || !apChannel(165) || apChannel(52)) return 1;
  for (unsigned channel = 36; channel <= 161; channel += channel == 48 ? 101 : 4) {
    // An index of 20 stands for 10 dBm, so results read as half dBm: 13 dBm at center 38, else 15.
    // The VHT80 limits are 11 dBm at center 42 and 14 dBm at center 155.
    const struct Beacon wide = {.channel=channel, .ht40=true};
    int cap = channel < 44 ? 26 : 30, cap80 = channel < 149 ? 22 : 28;
    if (ratePower(&wide, 4, 20) != 30 || ratePower(&wide, 12, 20) != cap ||
        ratePower(&wide, 17, 20) != (cap < 28 ? cap : 28) ||
        ratePower(&wide, 18, 20) != 26 || ratePower(&wide, 19, 20) != 24) return 1;
    // VHT MCS0..9: the reference per-rate table, under the HT limit at 40 MHz and the 80 MHz limits.
    static const uint8_t pg[] = {36,36,34,32,30,28,26,24,22,20};
    const struct Beacon wider = {.channel=channel, .ht40=true, .vht=true, .vht80=true};
    for (unsigned mcs = 0; mcs < 10; mcs++)
      if (ratePower(&wide, 44 + mcs, 20) != (pg[mcs] < cap ? pg[mcs] : cap) ||
          ratePower(&wider, 44 + mcs, 20) != (pg[mcs] < cap80 ? pg[mcs] : cap80)) return 1;
  }
  struct Beacon basic = {.channel=1, .rates={0x82,0x84,0x8b,0x96,12,24,48,108}, .rateCount=8};
  if (responseRates(&basic) != 0xf) return 1; // CCK-only basic rates require CCK responses.
  basic.rates[5] = 0x98;
  if (responseRates(&basic) != 0x15f) return 1;
  basic.channel = 36;
  if (responseRates(&basic) != 0x150) return 1;
  // Distinct values per EFUSE group verify rtw_get_channel_group() mapping at every boundary.
  uint8_t groupMap[512];
  memset(groupMap, 0xff, sizeof(groupMap));
  for (unsigned g = 0; g < 5; g++) {
    groupMap[0x10 + g] = 32 + g;
    groupMap[0x16 + g] = 38 + g;
  }
  groupMap[0x1b] = 0; groupMap[0x30] = 0;
  groupMap[0x22] = 40; groupMap[0x23] = 45;
  groupMap[0x2c] = 50; groupMap[0x2d] = 51; groupMap[0x2e] = 52;
  const struct { unsigned ch, g; } chGroups[] = {
    {1,0},{2,0},{3,1},{5,1},{6,2},{8,2},{9,3},{11,3},{12,4},{13,4},{36,0},{40,0},{44,1},{48,1},
    {149,10},{153,10},{157,11},{161,11},{165,12}
  };
  for (unsigned i = 0; i < COUNT(chGroups); i++) {
    unsigned ch = chGroups[i].ch, g = chGroups[i].g;
    if (ch <= 13) {
      if (txPower(groupMap, ch, POWER_CCK) != (int)(20 + g) ||
          txPower(groupMap, ch, POWER_OFDM) != (int)(30 + g) ||
          txPower(groupMap, ch, POWER_HT20) != (int)(32 + g)) return 1;
      groupMap[0x16 + g] = 0xff;
      if (txPower(groupMap, ch, POWER_OFDM) != -1) return 1;
      groupMap[0x16 + g] = 38 + g;
    } else {
      int base = g > 1 ? 40 + (int)g : g ? 45 : 40;
      if (txPower(groupMap, ch, POWER_OFDM) != base - 6 ||
          txPower(groupMap, ch, POWER_HT20) != base - 4) return 1;
      groupMap[0x22 + g] = 0xff;
      if (txPower(groupMap, ch, POWER_HT20) != -1) return 1;
      groupMap[0x22 + g] = base;
    }
  }
  puts("PASS: CCK/OFDM/HT20/HT40 factory power, exhaustive signed nibbles/base bounds and channel scope");
  struct Beacon wideAp = {.bssid={2,0,0,0,0,9}, .channel=161, .capability=1, .privacy=true, .rates={0x8c,0x98,0xb0}, .rateCount=3,
    .rsnLength=sizeof(rsn), .hasSignal=true, .signalDbm=-70, .hasHt=true, .hasHtOperation=true, .hasVht=true, .hasVhtOperation=true,
    .htCapabilities=2, .htMcs={255}, .htOperation={161,7}, .vhtRxMap=0xffea, .vhtOperation={1,155,0,0xfc,0xff}};
  memcpy(wideAp.rsn, rsn, sizeof(rsn));
  if (decodeWmm(wmm + 2, 24, &wideAp)) return 1;
  struct Beacon lowAp = wideAp; // The same AP on 2.4 GHz: HT20 only.
  lowAp.channel = lowAp.htOperation[0] = 11; lowAp.htOperation[1] = 0; lowAp.rates[0] = 0x82; lowAp.rateCount = 1;
  // Ladder: VHT80 needs -78 dBm, 40 MHz -82 dBm; each failure drops one step (80 -> 40 -> HT20 -> legacy).
  const struct { int signal; unsigned failures, width; int score; bool firmware, vht; } choices[] = {
    {-70,0,80,-49,true,true}, {-78,0,80,-57,true,true}, {-79,0,40,-61,true,false},
    {-82,0,40,-64,true,false}, {-83,0,20,-68,true,false}, {-70,1,40,-62,true,true},
    {-70,2,20,-75,true,false}, {-70,3,20,-95,false,false}, {-70,4,0,INT_MIN,false,false}};
  for (unsigned i = 0; i < COUNT(choices); i++) {
    struct Beacon ap = wideAp; ap.signalDbm = choices[i].signal;
    int score = autoScore(&ap, choices[i].failures);
    if (score != choices[i].score || (score != INT_MIN && (apWidth(&ap) != choices[i].width ||
        ap.vht != choices[i].vht || ap.vht80 != (choices[i].width == 80) ||
        ap.htFirmware != choices[i].firmware))) return 1;
  }
  struct Beacon ap40 = wideAp, dfsAp = wideAp, openAp = wideAp, legacyAp = wideAp;
  ap40.hasVht = false; dfsAp.channel = dfsAp.htOperation[0] = 100; openAp.rsnLength = 0; legacyAp.hasWmm = false;
  if (autoScore(&ap40, 0) != -52 || apWidth(&ap40) != 40 || autoScore(&dfsAp, 0) != INT_MIN ||
      autoScore(&openAp, 0) != INT_MIN || autoScore(&legacyAp, 0) != -65 || legacyAp.htFirmware || legacyAp.ht40 ||
      autoScore(&lowAp, 0) != -70 || !lowAp.htFirmware || lowAp.ht40) return 1;
  // Each failed setup counts against the chosen AP; three quick retries, none after a good or canceled session.
  if (autoFallback(LIBUSB_ERROR_TIMEOUT, true, 1000)) return 1; // Nothing was chosen: no AP heard.
  memcpy(autoChosen, wideAp.bssid, 6);
  const int setupErrors[] = {LIBUSB_ERROR_TIMEOUT, LIBUSB_ERROR_ACCESS, LIBUSB_ERROR_NOT_SUPPORTED, LIBUSB_ERROR_TIMEOUT};
  for (unsigned i = 0; i < COUNT(setupErrors); i++)
    if (autoFallback(setupErrors[i], true, 1000) != (i < 3) || *autoFailures(wideAp.bssid) != i + 1) return 1;
  if (*autoFailures(lowAp.bssid) != 4 || *autoFailures((uint8_t[6]){2,0,0,0,0,10})) return 1;
  if (autoFallback(LIBUSB_ERROR_IO, true, 1000) || autoFallback(SESSION_CLEANUP_FAILED, true, 1000) ||
      autoFallback(LIBUSB_ERROR_NO_DEVICE, false, 1000) || *autoFailures(wideAp.bssid) != 4) return 1;
  sessionReadyAt = 1000;
  if (autoFallback(SESSION_LINK_LOST, true, 60999) || *autoFailures(wideAp.bssid) != 5 || // Lost within a minute.
      autoFallback(SESSION_LINK_LOST, true, 61000) || *autoFailures(wideAp.bssid) || autoRetries) return 1;
  // Read-only autoFailureCount() must never overwrite slot 15 when all 16 entries are full.
  for (unsigned i = 0; i < COUNT(autoFailed); i++) {
    uint8_t m[6] = {2, 0, 0, 0, 1, (uint8_t)(i + 1)};
    *autoFailures(m) = i + 1;
  }
  uint8_t slot15Mac[6] = {2, 0, 0, 0, 1, 16};
  uint8_t extraMac[6] = {2, 0, 0, 0, 1, 99};
  if (autoFailureCount(extraMac) != 0 || autoFailureCount(slot15Mac) != 16) return 1;
  memset(autoFailed, 0, sizeof(autoFailed));
  sessionReadyAt = 0; memset(autoChosen, 0, sizeof(autoChosen));
  puts("PASS: connect ranking by band, width and signal, DFS/open AP refusal, HT20/legacy/other-AP fallback and bounded retries");
  struct Beacon ap = {.bssid={2,0,0,0,0,1}, .ssid="AP1", .ssidLength=3,
    .channel=1, .rates={0x82,0x84,0x8b,0x96,12,18,24,36,48,72,96,108}, .rateCount=12,
    .capability=0x431, .privacy=true, .rsnLength=sizeof(rsn)};
  memcpy(ap.rsn, rsn, sizeof(rsn));
  const uint8_t own[] = {2,0,0,0,0,2};
  uint8_t txFrame[512];
  size_t txLength = managementFrame(txFrame, &ap, own, 0xb0);
  uint16_t checksum = 0;
  for (unsigned i = 0; i < 32; i += 2) checksum ^= WPA_GET_LE16(txFrame + i);
  if (txLength != 70 || checksum || txFrame[40] != 0xb0 ||
      WPA_GET_LE16(txFrame + 66) != 1 || memcmp(txFrame + 50, own, 6)) return 1;
  struct ieee802_11_elems requestElements;
  uint8_t apReply[512]; uint16_t apStatus;
  if (apManagementRequest(&ap, txFrame + 40, txLength - 40, &requestElements) != 1 ||
      apManagementReply(apReply, &ap, own, false, 0, 0) != 70 ||
      managementResponse(apReply + 40, 34, own, ap.bssid, false, &apStatus) != 1) return 1;
  if (!supportedTarget(&ap) || managementFrame(txFrame, &ap, own, 0) != 111 ||
      txFrame[68] != 0 || txFrame[73] != 1 || txFrame[83] != 50 ||
      memcmp(txFrame + 89, rsn, sizeof(rsn))) return 1;
  qosTest = true;
  if (managementFrame(txFrame, &ap, own, 0)) return 1;
  ap.hasWmm = true;
  const uint8_t expectedWmm[] = {221,7,0,0x50,0xf2,2,0,1,0};
  if (managementFrame(txFrame, &ap, own, 0) != 120 ||
      memcmp(txFrame + 111, expectedWmm, sizeof(expectedWmm))) return 1;
  htTest = true;
  if (managementFrame(txFrame, &ap, own, 0)) return 1;
  ap.hasHt = ap.hasHtOperation = true;
  ap.htMcs[0] = 255; ap.htOperation[0] = 1;
  const uint8_t expectedHt[28] = {45,26,0x2c,1,31,255,0,0,0,0,0,0,0,0,0,72,0,1}; // 1SS RX STBC.
  if (managementFrame(txFrame, &ap, own, 0) != 148 ||
      memcmp(txFrame + 120, expectedHt, sizeof(expectedHt))) return 1;
  htSgiTest = true;
  if (managementFrame(txFrame, &ap, own, 0)) return 1;
  ap.htCapabilities = 0x20;
  if (managementFrame(txFrame, &ap, own, 0) != 148 ||
      memcmp(txFrame + 120, expectedHt, sizeof(expectedHt)) ||
      WPA_GET_LE32(txFrame + 20)) return 1;
  htSgiTest = false;
  struct Beacon beforeWide = ap;
  ap.ht40 = true; ap.channel = ap.htOperation[0] = 36;
  ap.htCapabilities = 2; ap.htOperation[1] = 5;
  memcpy(ap.rates, (uint8_t[8]){0x8c,18,0x98,36,0xb0,72,96,108}, 8); ap.rateCount = 8;
  const uint8_t expectedHt40[28] = {45,26,0x6e,1,31,255,0,0,0,0,0,0,0,0,0,150,0,1};
  if (managementFrame(txFrame, &ap, own, 0) != 142 ||
      memcmp(txFrame + 114, expectedHt40, sizeof(expectedHt40))) return 1;
  ap.vht = ap.hasVht = ap.hasVhtOperation = true; ap.vhtRxMap = 0xffea;
  memcpy(ap.vhtOperation, (uint8_t[5]){1,42,0,0xfc,0xff}, 5);
  uint8_t expectedVht[] = {191,12,0,1,0x80,1,0xfe,0xff,0x86,1,0xfe,0xff,0x86,1, 127,8,0,0,0,0,0,0,0,0x40, 199,1,1}; // 1SS RX STBC.
  if (managementFrame(txFrame, &ap, own, 0) != 142 + 27 || memcmp(txFrame + 142, expectedVht, 27)) return 1;
  ap.vht80 = true; expectedVht[2] = 0x20; // SGI80.
  if (managementFrame(txFrame, &ap, own, 0) != 142 + 14 || memcmp(txFrame + 142, expectedVht, 14)) return 1;
  ap = beforeWide;
  htTest = false; qosTest = false;
  ap.rsn[20] = WPA_CAPABILITY_MFPR;
  if (!supportedTarget(&ap) || !managementFrame(txFrame, &ap, own, 0)) return 1;
  secCfg.pmfMode = PMF_OFF;
  if (supportedTarget(&ap) || managementFrame(txFrame, &ap, own, 0)) { secCfg.pmfMode = PMF_OPTIONAL; return 1; }
  secCfg.pmfMode = PMF_OPTIONAL;
  uint8_t reply[40] = {0xb0};
  memcpy(reply + 4, own, 6); memcpy(reply + 10, ap.bssid, 6); memcpy(reply + 16, ap.bssid, 6);
  WPA_PUT_LE16(reply + 26, 2);
  uint16_t value = 0;
  if (managementResponse(reply, 34, own, ap.bssid, false, &value) != 1 ||
      managementResponse(reply, 33, own, ap.bssid, false, &value) != -1) return 1;
  reply[28] = 13;
  if (managementResponse(reply, 34, own, ap.bssid, false, &value) != -1 || value != 13) return 1;
  reply[0] = 0x10; reply[26] = 0; WPA_PUT_LE16(reply + 28, 0xc02a);
  if (managementResponse(reply, 34, own, ap.bssid, true, &value) != 1 || value != 42) return 1;
  reply[4] ^= 1;
  if (managementResponse(reply, 34, own, ap.bssid, true, &value)) return 1;
  puts("PASS: bounded TX power, management descriptors and addressed response validation");
  // Deterministic untrusted-descriptor exercise; sanitizer builds check every read.
  uint32_t seed = 1;
  for (unsigned n = 0; n < 10000; n++) {
    for (unsigned i = 0; i < sizeof(record); i++) {
      seed = seed * 1664525u + 1013904223u;
      record[i] = seed >> 24;
    }
    size_t length = n % (sizeof(record) + 1);
    if (decodeRx(record, length, &rx) == 0) {
      if (!rx.consumed || rx.consumed > length || rx.frame < record ||
          rx.frame + rx.length > record + length) return 1;
      (void)decodeBeacon(rx.frame, rx.length, &beacon);
    }
    (void)decodeBeacon(record, length, &beacon);
  }
  puts("PASS: conditional radio tables, RX descriptor bounds and beacon IE bounds");
  return phyDmSelftest() || hwAccelSelftest() || ipv6Selftest() || modesSelftest() || monitorSelftest() || monTxSelftest() || securitySelftest() || tkipSelftest() || ccmpSelftest() || psDefragSelftest() || throughputSelftest() || nd6Selftest() || dhcpSelftest() || leaseSelftest() || ipSelftest() || benchSelftest() || blockAckSelftest() || txBlockAckSelftest() || wpaSelftest() || kvrSelftest() || kvrPmfSelftest() || ftSelftest() || sidecarSelftest() || tdlsAnqpSelftest() || repeaterSelftest() || meshSelftest() || wpsDppSelftest() || labSelftest() || labFileSelftest() || responderSelftest() || (wpa3EntSelftest() ? 0 : 1);
}

static bool removed; // Set by rxFailure; cleared by any register success or a reopen.
// macOS can fail requests to a departing adapter with IO or OTHER. A stall or
// timeout may be a hung adapter that is still attached, so it stays a failure.
static bool removalError(int result) {
  return removed && result != LIBUSB_ERROR_TIMEOUT && result != LIBUSB_ERROR_PIPE;
}

static int readReg(libusb_device_handle *usb, uint16_t address,
                   unsigned length, uint32_t *value) {
  unsigned char data[4] = {0};
  if (length != 1 && length != 2 && length != 4) return LIBUSB_ERROR_INVALID_PARAM;
  int result = libusb_control_transfer(usb, 0xc0, 5, address, 0,
                                       data, (uint16_t)length, 1000);
  if (result != (int)length) {
    fprintf(stderr, "register 0x%04x: %s (%d/%u bytes)\n", address,
            result < 0 ? libusb_error_name(result) : "short transfer", result, length);
    return removalError(result) ? LIBUSB_ERROR_NO_DEVICE : result < 0 ? result : LIBUSB_ERROR_IO;
  }
  removed = false;
  *value = (uint32_t)data[0] | (uint32_t)data[1] << 8 |
           (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
  return 0;
}

static int writeReg(libusb_device_handle *usb, uint16_t address,
                    unsigned length, uint32_t value) {
  if (length != 1 && length != 2 && length != 4) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned char data[4] = {value, value >> 8, value >> 16, value >> 24};
  int result = libusb_control_transfer(usb, 0x40, 5, address, 0,
                                       data, (uint16_t)length, 1000);
  if (result == (int)length) { removed = false; return 0; }
  fprintf(stderr, "write 0x%04x: %s (%d/%u bytes)\n", address,
          result < 0 ? libusb_error_name(result) : "short transfer", result, length);
  return removalError(result) ? LIBUSB_ERROR_NO_DEVICE : result < 0 ? result : LIBUSB_ERROR_IO;
}

static int updateReg(libusb_device_handle *usb, uint16_t address, unsigned length,
                     uint32_t mask, uint32_t value) {
  uint32_t old;
  int result = readReg(usb, address, length, &old);
  return result < 0 ? result : writeReg(usb, address, length, (old & ~mask) | (value & mask));
}

static int pollReg(libusb_device_handle *usb, uint16_t address, unsigned length,
                   uint32_t mask, uint32_t expected, unsigned attempts) {
  uint32_t value = 0;
  for (unsigned i = 0; i < attempts; i++) {
    int result = readReg(usb, address, length, &value);
    if (result < 0) return result;
    if ((value & mask) == expected) return 0;
    usleep(1000);
  }
  fprintf(stderr, "timeout 0x%04x: value=0x%08x mask=0x%08x expected=0x%08x\n",
          address, value, mask, expected);
  return LIBUSB_ERROR_TIMEOUT;
}

// Exact USB entries from card_enable_flow_8821a. The chip has one RF path.
// op: W = masked byte write, P = bounded poll, D = microsecond delay.
struct PowerStep { char op; uint16_t address; uint8_t mask, value; };
static int sendFirmwareCommand(libusb_device_handle *usb, unsigned *box, const uint8_t command[8]) {
  if (*box > 3 || monitorOnly) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned current = *box;
  int result = pollReg(usb, 0x1cc, 1, 1u << current, 0, 100);
  if (result == 0) result = writeReg(usb, 0x1f0 + 4 * current, 4, WPA_GET_LE32(command + 4));
  if (result == 0) result = writeReg(usb, 0x1d0 + 4 * current, 4, WPA_GET_LE32(command));
  if (result < 0) return result;
  *box = (current + 1) & 3;
  result = pollReg(usb, 0x1cc, 1, 1u << current, 0, 100);
  if (result == 0) printf("firmware command=0x%02x mailbox consumed; semantic result unverified\n", command[0]);
  return result;
}

static int flushFirmwareRssi(libusb_device_handle *usb, struct WpaSession *w) {
  uint8_t command[8];
  uint64_t now = monotonicMs();
  if (!firmwareRssiCommand(w, now, command)) return 0;
  if (!w->firmwareBox) return LIBUSB_ERROR_INVALID_PARAM;
  int result = sendFirmwareCommand(usb, w->firmwareBox, command);
  if (result == 0) {
    w->rssiReportedAt = now;
    w->rssiReports++;
  } else if (result == LIBUSB_ERROR_TIMEOUT) {
    w->rssiReportedAt = now; // Throttle retries without counting an accepted report.
  }
  return result;
}

static int writeEdca(libusb_device_handle *usb, unsigned channel, uint16_t capability,
                     const uint32_t edca[4]) {
  const uint16_t registers[] = {0x508,0x50c,0x504,0x500}; // BE, BK, VI, VO.
  unsigned slot = channel > 14 || (capability & 0x400) ? 9 : 20;
  uint32_t readback;
  int result = writeReg(usb, 0x51b, 1, slot);
  if (result < 0) return result;
  result = readReg(usb, 0x51b, 1, &readback);
  if (result < 0) return result;
  if (readback != slot) return LIBUSB_ERROR_IO;
  for (unsigned i = 0; i < 4; i++) {
    result = writeReg(usb, registers[i], 4, edca[i]);
    if (result < 0) return result;
    result = readReg(usb, registers[i], 4, &readback);
    if (result < 0) return result;
    if (readback != edca[i]) return LIBUSB_ERROR_IO;
  }
  return 0;
}

static int flushPendingEdca(libusb_device_handle *usb, struct WpaSession *w) {
  if (!w->edcaDirty || !w->ap->qosEnabled || w->state == WPA_DISCONNECTED) return 0;
  struct Beacon active = *w->ap;
  active.capability = w->activeCapability;
  memcpy(active.wmmAc, w->activeWmmAc, sizeof(active.wmmAc));
  uint32_t edca[4];
  if (!edcaValues(&active, edca)) return LIBUSB_ERROR_NOT_SUPPORTED;
  int result = writeEdca(usb, active.channel, active.capability, edca);
  if (result == 0) w->edcaDirty = false;
  return result;
}

static int powerSequence(libusb_device_handle *usb, const struct PowerStep *steps, size_t count) {
  for (size_t i = 0; i < count; i++) {
    const struct PowerStep *s = steps + i;
    int result = 0;
    if (s->op == 'W') result = updateReg(usb, s->address, 1, s->mask, s->value);
    else if (s->op == 'P') result = pollReg(usb, s->address, 1, s->mask, s->value, 100);
    else if (s->op == 'D') usleep(s->address);
    else return LIBUSB_ERROR_INVALID_PARAM;
    if (result < 0) return result;
  }
  return 0;
}

static int powerOn(libusb_device_handle *usb) {
  static const struct PowerStep steps[] = {
    {'W', 0x05, 0x88, 0}, {'W', 0x4a, 1, 0}, {'W', 0x05, 0x18, 0},
    {'W', 0x20, 1, 1}, {'W', 0x67, 0x10, 0}, {'D', 1000, 0, 0},
    {'W', 0x00, 0x20, 0}, {'W', 0x05, 0x1c, 0}, {'P', 0x06, 2, 2},
    {'W', 0x06, 1, 1}, {'W', 0x05, 0x80, 0}, {'W', 0x05, 0x18, 0},
    {'W', 0x05, 1, 1}, {'P', 0x05, 1, 0}, {'W', 0x4f, 1, 1},
    {'W', 0x67, 0x30, 0x30}, {'W', 0x25, 0x40, 0}, {'W', 0x49, 2, 2},
    {'W', 0x63, 2, 2}, {'W', 0x62, 2, 0}, {'W', 0x58, 1, 1},
    {'W', 0x5a, 2, 2}, {'W', 0x2e, 0xff, 0x82}, {'W', 0x10, 0x40, 0x40}
  };
  int result = powerSequence(usb, steps, sizeof(steps) / sizeof(steps[0]));
  if (result < 0) return result;
  result = writeReg(usb, 0x100, 2, 0);
  if (result < 0) return result;
  // DMA, protocol, security and clock; MAC TX/RX and RF remain disabled.
  result = writeReg(usb, 0x100, 2, 0x63f);
  if (result < 0) return result;
  uint32_t cfg;
  result = readReg(usb, 0xf3, 1, &cfg);
  if (result < 0) return result;
  if (cfg & 1) result = updateReg(usb, 0x7c, 1, 0x40, 0x40);
  return result;
}

static int setStatusLed(libusb_device_handle *usb, bool on) {
  // Pinned rtw8821a_led_set: LED config at 0x4e, active-low GPIO8 at 0x60.
  // Preserve the shared antenna-selection bits and unrelated GPIOs.
  int result = on ? updateReg(usb, 0x4e, 1, 0x3f, 0) : 0;
  if (result < 0) return result;
  result = updateReg(usb, 0x60, 4, 0x01010100u, on ? 0x00010000u : 0x00010100u);
  if (result < 0) return result;
  uint32_t gpio, configuration;
  result = readReg(usb, 0x60, 4, &gpio);
  if (result < 0) return result;
  result = readReg(usb, 0x4e, 1, &configuration);
  if (result < 0) return result;
  if (!statusLedMatches(gpio, (uint8_t)configuration, on)) {
    fputs("status LED register readback mismatch\n", stderr);
    return LIBUSB_ERROR_IO;
  }
  printf("status LED=%s: control-register readback verified; not a connection indicator\n", on ? "on" : "off");
  return 0;
}

static int powerOff(libusb_device_handle *usb) {
  // Stop reception, drain TX (normally empty), reset BB, then disable the MCU/RF.
  static const struct PowerStep steps[] = {
    {'W', 0x4ec, 2, 0}, {'W', 0x100, 0xff, 0},
    {'W', 0x522, 0xff, 0xff},
    {'P', 0x5f8, 0xff, 0}, {'P', 0x5f9, 0xff, 0},
    {'P', 0x5fa, 0xff, 0}, {'P', 0x5fb, 0xff, 0},
    {'W', 0x02, 1, 0}, {'D', 2, 0, 0}, {'W', 0x02, 2, 0},
    {'W', 0x100, 0xff, 0}, {'W', 0x101, 0xff, 0},
    {'W', 0x553, 0x20, 0x20},
    {'W', 0x03, 4, 0}, {'W', 0x80, 0xff, 0},
    {'W', 0x1f, 0xff, 0}, {'W', 0x76, 0xff, 0},
    {'W', 0x4f, 1, 0}, {'W', 0x49, 2, 0},
    {'W', 0x06, 1, 1}, {'W', 0x05, 2, 2}, {'P', 0x05, 2, 0},
    {'W', 0x00, 0x20, 0x20}, {'W', 0x20, 1, 0},
    {'W', 0x05, 0x18, 8}, {'W', 0x4a, 1, 1}
  };
  int result = setStatusLed(usb, false); // Still attempt every power-down step on LED failure.
  for (unsigned i = 0; i < COUNT(steps); i++) {
    int cleanup = powerSequence(usb, &steps[i], 1);
    result = afterCleanup(result, cleanup);
  }
  return result;
}

// A session that ended without its power-down (Ctrl-C during AP, a killed
// harness, SIGKILL) can leave the MCU running. powerOff alone does not always
// clear that: the chip can then hold 0x5fa/0x5fb busy indefinitely, so every
// later run would be refused. A USB reset returns the device to its power-on
// state without unplugging it, which is what an idle adapter looks like.
static int recoverAdapter(libusb_device_handle *usb) {
  uint32_t state;
  int read = readReg(usb, 0x80, 4, &state);
  if (read < 0) return read;
  if (!(state & 0x80)) return 0;
  puts("orphaned firmware from an earlier unclean exit; powering it down before reinitializing");
  if (powerOff(usb) == 0 && readReg(usb, 0x80, 4, &state) == 0 && !(state & 0x80)) return 0;
  fputs("power-down could not stop the orphaned MCU; resetting the USB device\n", stderr);
  libusb_release_interface(usb, 0);
  int reset = libusb_reset_device(usb);
  usleep(500000);
  int claimed = libusb_claim_interface(usb, 0);
  for (unsigned attempt = 0; attempt < 5 && claimed == LIBUSB_ERROR_BUSY; attempt++) {
    usleep(200000);
    claimed = libusb_claim_interface(usb, 0);
  }
  if (reset || claimed) {
    fputs("USB reset failed; unplug and replug the adapter\n", stderr);
    return LIBUSB_ERROR_IO;
  }
  if (readReg(usb, 0x80, 4, &state) < 0) return LIBUSB_ERROR_IO;
  if (state & 0x80) {
    if (powerOff(usb) < 0) return LIBUSB_ERROR_IO;
    if (readReg(usb, 0x80, 4, &state) < 0 || (state & 0x80)) {
      fputs("firmware still running after reset; unplug and replug the adapter\n", stderr);
      return LIBUSB_ERROR_BUSY;
    }
  }
  puts("adapter reset to its idle state after an unclean exit");
  return 0;
}

static int cpuEnable(libusb_device_handle *usb, bool enable) {
  int result = updateReg(usb, enable ? 0x1d : 0x03, 1,
                         enable ? 1 : 4, enable ? 1 : 0);
  if (result < 0) return result;
  return updateReg(usb, enable ? 0x03 : 0x1d, 1, enable ? 4 : 1, enable ? 4 : 0);
}

// Every register failure stops initialization; caller always powers down.
#define TRY(call) do { int status = (call); if (status < 0) return status; } while (0)

static int readRf(libusb_device_handle *usb, uint8_t address, uint32_t *value) {
  uint32_t mode;
  TRY(readReg(usb, 0xc00, 4, &mode));
  TRY(updateReg(usb, 0x8b0, 4, 0xff, address));
  usleep(20);
  TRY(readReg(usb, mode & 4 ? 0xd04 : 0xd08, 4, value));
  *value &= 0xfffff;
  return 0;
}

static int writeRf(libusb_device_handle *usb, uint8_t address, uint32_t mask, uint32_t value) {
  if (!mask || (mask & ~0xfffffu)) return LIBUSB_ERROR_INVALID_PARAM;
  if (mask != 0xfffff) {
    uint32_t old;
    TRY(readRf(usb, address, &old));
    value = (old & ~mask) | (value & mask);
  }
  TRY(writeReg(usb, 0xc90, 4, (uint32_t)address << 20 | (value & 0xfffff)));
  usleep(13);
  return 0;
}

// RTL8821A IQ measurement, single path, USB only.
// Unlike the vendor's bitwise-not tests, require ready and clear failure bits.
static int iqShot(libusb_device_handle *usb, bool receive, struct IqPair *pair) {
  for (unsigned attempt = 0; attempt < 10 && !interrupted; attempt++) {
    // rtw8821a.c 2-gain RX IQK loopback: try 0x28161100 first, then fall back to 0x28160d00.
    if (receive && attempt == 5) TRY(writeReg(usb, 0xc8c, 4, 0x28160d00));
    TRY(writeReg(usb, 0xcb8, 4, 0x00100000));
    TRY(writeReg(usb, 0x980, 4, 0xfa000000));
    TRY(writeReg(usb, 0x980, 4, 0xf8000000));
    usleep(10000);
    TRY(writeReg(usb, 0xcb8, 4, 0));
    uint32_t state = 0;
    for (unsigned wait = 0; wait < 20; wait++) {
      TRY(readReg(usb, 0xd00, 4, &state));
      if (state & 0x400) break;
      usleep(1000);
    }
    if (!iqComplete(state, receive)) {
      fprintf(stderr, "calibration %s retry=%u status=%08x (ready=%u rx_fail=%u tx_fail=%u)\n",
              receive ? "RX" : "TX", attempt, state,
              !!(state & 0x400), !!(state & 0x800), !!(state & 0x1000));
      continue;
    }
    uint32_t x, y;
    TRY(writeReg(usb, 0xcb8, 4, receive ? 0x06000000 : 0x02000000));
    TRY(readReg(usb, 0xd00, 4, &x));
    TRY(writeReg(usb, 0xcb8, 4, receive ? 0x08000000 : 0x04000000));
    TRY(readReg(usb, 0xd00, 4, &y));
    *pair = (struct IqPair){signed11(x >> 16), signed11(y >> 16)};
    if (!pair->x) {
      fprintf(stderr, "calibration %s retry=%u zero x (status=%08x x=%08x y=%08x)\n",
              receive ? "RX" : "TX", attempt, state, x, y);
      continue; // An all-zero result is not a usable correction.
    }
    return 0;
  }
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  if (!receive) return LIBUSB_ERROR_NOT_SUPPORTED; // Not a USB fault: autoFallback may try a simpler mode.
  *pair = (struct IqPair){0}; // Not fatal, as in rtw8821a_iqk: averageIq skips this sample.
  return 0;
}

// 80 MHz TX IQ: shots with and without tone bit 28 give the phase step, the third measures with it.
static int iqVdfShot(libusb_device_handle *usb, struct IqPair *pair) {
  struct IqPair phase[2];
  TRY(writeReg(usb, 0xc80, 4, 0x18008c38));
  TRY(writeReg(usb, 0xc84, 4, 0x38008c38));
  TRY(updateReg(usb, 0xce8, 4, 0x80000000, 0));
  TRY(iqShot(usb, false, &phase[0]));
  TRY(updateReg(usb, 0xc80, 4, 0x10000000, 0));
  TRY(updateReg(usb, 0xc84, 4, 0x10000000, 0));
  TRY(updateReg(usb, 0xce8, 4, 0x80000000, 0));
  TRY(iqShot(usb, false, &phase[1]));
  uint32_t step = vdfPhase(phase[0].y, phase[1].y);
  printf("calibration VDF TX=(%d,%d),(%d,%d) phase=%04x\n", phase[0].x, phase[0].y, phase[1].x, phase[1].y, step);
  TRY(writeReg(usb, 0xc80, 4, 0x18008c20));
  TRY(writeReg(usb, 0xc84, 4, 0x38008c20));
  TRY(updateReg(usb, 0xce8, 4, 0x80000000, 0x80000000));
  TRY(updateReg(usb, 0xce8, 4, 0x3fff0000, step << 16));
  return iqShot(usb, false, pair);
}

static int measureIq(libusb_device_handle *usb, unsigned channel, unsigned width,
                      struct IqPair *tx, struct IqPair *rx, bool *rxStable) {
  struct IqPair txSamples[3], rxSamples[3];
  TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0));
  TRY(writeReg(usb, 0x522, 1, 0xff));
  TRY(updateReg(usb, 0x550, 4, 0x808, 0));
  TRY(writeReg(usb, 0x808, 1, 0));
  TRY(updateReg(usb, 0x838, 4, 0xf, 0xc));
  TRY(writeReg(usb, 0xa07, 1, 0xf));
  for (unsigned n = 0; n < 3; n++) {
    if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0));
    TRY(writeReg(usb, 0xc60, 4, 0x77777777));
    TRY(writeReg(usb, 0xc64, 4, 0x77777777));
    TRY(writeReg(usb, 0xc68, 4, 0x19791979));
    TRY(updateReg(usb, 0xc00, 4, 0xf, 4));
    TRY(updateReg(usb, 0xc5c, 4, 0x07000000, 0x07000000));
    TRY(writeRf(usb, 0xef, 0xfffff, 0x80002));
    TRY(writeRf(usb, 0x18, 0xc00, 0xc00));
    TRY(writeRf(usb, 0x30, 0xfffff, 0x20000));
    TRY(writeRf(usb, 0x31, 0xfffff, 0x3f));
    TRY(writeRf(usb, 0x32, 0xfffff, 0xf3fc3));
    TRY(writeRf(usb, 0x65, 0xfffff, 0x931d5));
    TRY(writeRf(usb, 0x8f, 0xfffff, 0x8a001));
    TRY(writeReg(usb, 0x90c, 4, 0x8000));
    TRY(updateReg(usb, 0xc94, 4, 1, 1));
    TRY(writeReg(usb, 0x978, 4, 0x29002000));
    TRY(writeReg(usb, 0x97c, 4, 0xa9002000));
    TRY(writeReg(usb, 0x984, 4, 0x00462910));
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0x80000000));
    TRY(writeReg(usb, 0xc88, 4, amplifiers & 8 ? 0x821403f7 : 0x821403f4));
    TRY(writeReg(usb, 0xc8c, 4, channel > 14 ? 0x68163e96 : 0x28163e96));
    TRY(writeReg(usb, 0xc80, 4, 0x18008c10));
    TRY(writeReg(usb, 0xc84, 4, 0x38008c10));
    TRY(writeReg(usb, 0xcb8, 4, 0x00100000));
    TRY(writeReg(usb, 0x980, 4, 0xfa000000));
    TRY(writeReg(usb, 0x980, 4, 0xf8000000));
    usleep(10000);
    TRY(writeReg(usb, 0xcb8, 4, 0));
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0));
    uint32_t lo;
    TRY(readRf(usb, 0x08, &lo));
    TRY(writeRf(usb, 0x58, 0x7fe00, (lo & 0xffc00) >> 1));
    // LOK is always20MHz; pinned rtw8821a_iqk restores the session width before TX/RX IQK.
    if (width != 20) TRY(writeRf(usb, 0x18, 0xc00, width == 80 ? 0 : 0x400));
    // TX IQ correction uses non-VDF tones for both20/40MHz and VDF shots for80MHz.
    TRY(writeRf(usb, 0xef, 0xfffff, 0x80000));
    TRY(writeRf(usb, 0x30, 0xfffff, 0x20000));
    TRY(writeRf(usb, 0x31, 0xfffff, 0x3f));
    TRY(writeRf(usb, 0x32, 0xfffff, 0xf3fc3));
    TRY(writeRf(usb, 0x65, 0xfffff, 0x931d5));
    TRY(writeRf(usb, 0x8f, 0xfffff, 0x8a001));
    TRY(writeRf(usb, 0xef, 0xfffff, 0));
    TRY(writeReg(usb, 0x90c, 4, 0x8000));
    TRY(updateReg(usb, 0xc94, 4, 1, 1));
    TRY(writeReg(usb, 0x978, 4, 0x29002000));
    TRY(writeReg(usb, 0x97c, 4, 0xa9002000));
    TRY(writeReg(usb, 0x984, 4, 0x0046a910));
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0x80000000));
    TRY(writeReg(usb, 0xc88, 4, amplifiers & 8 ? 0x821403f7 : 0x821403e3));
    TRY(writeReg(usb, 0xc8c, 4, channel > 14 ? 0x40163e96 : 0x00163e96));
    if (width != 80) {
      TRY(writeReg(usb, 0xc80, 4, 0x18008c10));
      TRY(writeReg(usb, 0xc84, 4, 0x38008c10));
    }
    TRY(width == 80 ? iqVdfShot(usb, &txSamples[n]) : iqShot(usb, false, &txSamples[n]));
    // RX IQ correction uses this round's measured TX coefficients.
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0));
    TRY(writeRf(usb, 0xef, 0xfffff, 0x80000));
    TRY(writeRf(usb, 0x30, 0xfffff, 0x30000));
    TRY(writeRf(usb, 0x31, 0xfffff, 0x2f));
    TRY(writeRf(usb, 0x32, 0xfffff, 0xfffbb));
    TRY(writeRf(usb, 0x8f, 0xfffff, 0x88001));
    TRY(writeRf(usb, 0x65, 0xfffff, 0x931d8));
    TRY(writeRf(usb, 0xef, 0xfffff, 0));
    TRY(updateReg(usb, 0x978, 4, 0x03ff8000, ((uint32_t)txSamples[n].x & 0x7ff) << 15));
    TRY(updateReg(usb, 0x978, 4, 0x7ff, (uint32_t)txSamples[n].y & 0x7ff));
    TRY(updateReg(usb, 0x978, 4, 0x80000000, 0x80000000));
    TRY(updateReg(usb, 0x978, 4, 0x80000000, 0));
    TRY(writeReg(usb, 0x90c, 4, 0x8000));
    TRY(writeReg(usb, 0x984, 4, 0x0046a911));
    TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0x80000000));
    TRY(writeReg(usb, 0xc80, 4, 0x38008c10));
    TRY(writeReg(usb, 0xc84, 4, 0x18008c10));
    TRY(writeReg(usb, 0xc88, 4, 0x02140119));
    TRY(writeReg(usb, 0xc8c, 4, 0x28161100)); // rtw8821a.c primary RX loopback gain; iqShot falls back to 0x28160d00.
    TRY(iqShot(usb, true, &rxSamples[n]));
    printf("calibration sample=%u TX=(%d,%d) RX=(%d,%d)\n", n,
           txSamples[n].x, txSamples[n].y, rxSamples[n].x, rxSamples[n].y);
  }
  if (!averageIq(txSamples, 3, tx)) {
    fputs("TX calibration did not converge; refusing transmit\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  *rxStable = averageIq(rxSamples, 4, rx);
  if (!*rxStable) puts("RX calibration did not converge; retaining existing RX correction");
  return 0;
}

static int calibrateRadioImpl(libusb_device_handle *usb, unsigned channel, unsigned width);

static int calibrateRadio(libusb_device_handle *usb, unsigned channel, unsigned width) {
  unsigned center, side, first = channel - (width - 20) / 10; // Lowest 20 MHz part of the center channel.
  if (!managedChannel(first) || !capturePlan(first, width, &center, &side) || center != channel)
    return LIBUSB_ERROR_INVALID_PARAM;
  return calibrateRadioImpl(usb, channel, width);
}

// Same IQ calibration sequence for DFS channel centers (52..64, 100..144 primaries);
// kept separate so calibrateRadio's non-DFS contract and tests stay byte-for-byte unchanged.
static int calibrateRadioDfs(libusb_device_handle *usb, unsigned channel, unsigned width) {
  if (width != 20 && width != 40 && width != 80) return LIBUSB_ERROR_INVALID_PARAM;
  unsigned center, side, first = channel - (width - 20) / 10;
  if (!captureChannel(first) || !capturePlan(first, width, &center, &side) || center != channel)
    return LIBUSB_ERROR_INVALID_PARAM;
  return calibrateRadioImpl(usb, channel, width);
}

static int calibrateChannelRadio(libusb_device_handle *usb, unsigned center, unsigned width) {
  return (center >= 52 && center <= 144) ? calibrateRadioDfs(usb, center, width) :
                                          calibrateRadio(usb, center, width);
}

// Print the lab DFS notice once per transmitting channel when --force-dfs-tx is on.
static void forceDfsTxNotice(unsigned channel) {
  static unsigned noticedChannel;
  if (!forceDfsTx || (channel >= 52 && channel <= 144 && channel % 4 == 0 && noticedChannel == channel))
    return;
  if (channel >= 52 && channel <= 144 && channel % 4 == 0) {
    noticedChannel = channel;
    fprintf(stderr, "force-dfs-tx: transmitting on DFS channel %u without radar detection\n", channel);
  }
}

static int calibrateRadioImpl(libusb_device_handle *usb, unsigned channel, unsigned width) {
  const uint16_t mac[] = {0x520,0x550,0x808,0xa04,0x90c,0xc00,0x838,0x82c};
  const uint16_t afe[] = {0xc5c,0xc60,0xc64,0xc68};
  const uint8_t rf[] = {0x65,0x8f,0,0x18}; // Preserve channel/width even if IQ measurement fails.
  uint32_t macValues[COUNT(mac)], afeValues[COUNT(afe)], rfValues[COUNT(rf)];
  TRY(updateReg(usb, 0x82c, 4, 0x80000000, 0));
  for (unsigned i = 0; i < COUNT(mac); i++) TRY(readReg(usb, mac[i], 4, &macValues[i]));
  for (unsigned i = 0; i < COUNT(afe); i++) TRY(readReg(usb, afe[i], 4, &afeValues[i]));
  for (unsigned i = 0; i < COUNT(rf); i++) TRY(readRf(usb, rf[i], &rfValues[i]));
  struct IqPair tx, rx;
  bool rxStable = false;
  int result = measureIq(usb, channel, width, &tx, &rx, &rxStable);
  // Restore even after failed measurements. Any restore error stops the caller.
#define RESTORE(call) do { result = afterCleanup(result, (call)); } while (0)
  RESTORE(updateReg(usb, 0x82c, 4, 0x80000000, 0));
  RESTORE(writeRf(usb, 0xef, 0xfffff, 0));
  for (unsigned i = 0; i < COUNT(rf); i++) RESTORE(writeRf(usb, rf[i], 0xfffff, rfValues[i]));
  uint32_t restoredChannel;
  int restored = readRf(usb, 0x18, &restoredChannel);
  RESTORE(restored);
  if (restored == 0 && restoredChannel != rfValues[COUNT(rf) - 1])
    RESTORE(LIBUSB_ERROR_IO); // A known-bad restore must override even a retryable measurement error.
  for (unsigned i = 0; i < COUNT(afe); i++) RESTORE(writeReg(usb, afe[i], 4, afeValues[i]));
  RESTORE(updateReg(usb, 0x82c, 4, 0x80000000, 0x80000000));
  const uint16_t resetReg[] = {0xc80,0xc84,0xc88,0xc8c,0xc90,0xc94,0xcc4,0xcc8,0xcb8};
  const uint32_t resetValue[] = {0,0,0,0x3c000000,0x80,0,0x20040000,0x20000000,0};
  for (unsigned i = 0; i < COUNT(resetReg); i++)
    RESTORE(writeReg(usb, resetReg[i], 4, resetValue[i]));
  if (result == 0) {
    RESTORE(updateReg(usb, 0xccc, 4, 0x7ff, (uint32_t)tx.y & 0x7ff));
    RESTORE(updateReg(usb, 0xcd4, 4, 0x7ff, (uint32_t)tx.x & 0x7ff));
    uint32_t x, y;
    RESTORE(readReg(usb, 0xcd4, 4, &x));
    RESTORE(readReg(usb, 0xccc, 4, &y));
    if (result == 0 && (signed11(x) != tx.x || signed11(y) != tx.y)) result = LIBUSB_ERROR_IO;
  }
  RESTORE(updateReg(usb, 0x82c, 4, 0x80000000, 0));
  if (result == 0 && rxStable) {
    uint32_t correction = (((uint32_t)rx.y & 0x7ff) >> 1) << 16 |
                          (((uint32_t)rx.x & 0x7ff) >> 1);
    RESTORE(updateReg(usb, 0xc10, 4, 0x03ff03ff, correction));
    uint32_t actual;
    RESTORE(readReg(usb, 0xc10, 4, &actual));
    if (result == 0 && (actual & 0x03ff03ff) != correction) {
      fputs("RX IQ correction readback mismatch; refusing session\n", stderr);
      result = LIBUSB_ERROR_IO;
    }
    if (result == 0)
      printf("RX IQ correction=(%d,%d) packed=%08x readback verified\n", rx.x, rx.y, correction);
  } else if (result == 0) {
    // rtw8821a_iqk_rx_fill(0x200, 0x0): write unity correction so stale cross-band values never linger.
    RESTORE(updateReg(usb, 0xc10, 4, 0x03ff03ff, 0x00000100));
  }
  for (unsigned i = 0; i < COUNT(mac); i++) RESTORE(writeReg(usb, mac[i], 4, macValues[i]));
#undef RESTORE
  if (result == 0) printf("PASS: TX IQ calibration/readback channel=%u width=%u TX=(%d,%d) RX=%s; state restored\n",
                          channel, width, tx.x, tx.y, rxStable ? "measured" : "unchanged");
  return result;
}

static int loadTable(libusb_device_handle *usb, const uint32_t *table, size_t size,
                     char kind, unsigned cut) {
  if (size % 2) return LIBUSB_ERROR_INVALID_PARAM;
  struct TableState state = {.matched = true};
  unsigned writes = 0;
  for (size_t i = 0; i < size; i += 2) {
    if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
    uint32_t address = table[i], value = table[i + 1];
    if (!tableEntry(&state, address, cut)) continue;
    if (kind == 'R') {
      if (address == 0xffe) usleep(50000);
      else if (address == 0xfe) usleep(100);
      else {
        if (address > 0xff) return LIBUSB_ERROR_INVALID_PARAM;
        TRY(writeRf(usb, address, 0xfffff, value));
        writes++;
      }
    } else if (kind == 'B' && address >= 0xf9 && address <= 0xfe) {
      static const unsigned delay[] = {1, 5, 50, 1000, 5000, 50000};
      usleep(delay[address - 0xf9]);
    } else {
      if (address > UINT16_MAX) return LIBUSB_ERROR_INVALID_PARAM;
      TRY(writeReg(usb, address, kind == 'M' ? 1 : 4, value));
      writes++;
    }
    if (kind == 'R' || kind == 'B') usleep(1);
  }
  printf("table=%c register_writes=%u\n", kind, writes);
  return 0;
}

static int setChannel(libusb_device_handle *usb, unsigned channel, const uint8_t efuse[512]) {
  bool five = channel > 14;
  // Exact 8821A single-antenna band switch. BT combo modules are rejected earlier.
  TRY(updateReg(usb, 0x4c, 4, 0x1800000, 0x1000000));
  TRY(updateReg(usb, 0xcb4, 4, 0x300000ff, (five ? 0x20000000 : 0x10000000) | 0x77));
  TRY(updateReg(usb, 0xcb0, 4, 0xf7f7, five ? 0x5747 : 0x7777));
  TRY(updateReg(usb, 0xcb4, 4, 0x500000, 0));
  TRY(updateReg(usb, 0x454, 1, 0x80, five ? 0x80 : 0));
  if (five) TRY(pollReg(usb, 0x41a, 2, 0x30, 0x30, 10));
  TRY(updateReg(usb, 0x808, 4, 0x30000000, 0x30000000));
  TRY(updateReg(usb, 0xc1c, 4, 0xf00, five ? 0x100 : 0));
  TRY(updateReg(usb, 0x80c, 4, 0xf0, five ? 0 : 0x10));
  TRY(updateReg(usb, 0xa04, 4, 0xf000000, five ? 0xf000000 : 0x1000000));
  TRY(updateReg(usb, 0x440, 4, 0xfffff, five ? 0x150 : 0x15f));
  static const uint32_t swing[] = {0x200, 0x16a, 0x101, 0xb6};
  TRY(updateReg(usb, 0xc1c, 4, 0xffe00000, swing[efuse[five ? 0xc7 : 0xc6] & 3] << 21));
  uint32_t area = channel >= 36 && channel <= 48 ? 0x494 :
                  channel >= 50 && channel <= 64 ? 0x453 :
                  channel >= 100 && channel <= 116 ? 0x452 : channel >= 118 ? 0x412 : 0x96a;
  TRY(updateReg(usb, 0x860, 4, 0x1ffe0000, area << 17));
  uint32_t band = channel >= 36 && channel <= 64 ? 0x101 :
                  channel >= 100 && channel <= 140 ? 0x301 : channel > 140 ? 0x501 : 0;
  TRY(writeRf(usb, 0x18, 0x70300, band << 8));
  TRY(writeRf(usb, 0x18, 0xff, channel));
  TRY(updateReg(usb, 0x668, 2, 0x180, 0));
  TRY(writeReg(usb, 0x483, 1, 0));
  TRY(updateReg(usb, 0x8ac, 4, 0x003003c3, 0x00300200));
  TRY(updateReg(usb, 0x8c4, 4, 0x40000000, 0));
  TRY(updateReg(usb, 0x848, 4, 0x03c00000, 8u << 22));
  TRY(writeRf(usb, 0x18, 0xc00, 0xc00));
  uint32_t actual;
  TRY(readRf(usb, 0x18, &actual));
  if ((actual & 0xff) != channel || (actual & 0xc00) != 0xc00) {
    fprintf(stderr, "RF channel readback mismatch: requested=%u actual=0x%05x\n", channel, actual);
    return LIBUSB_ERROR_IO;
  }
  usleep(10000);
  return 0;
}

// Bulk IN ring. A callback only records completion: synchronous control/OUT calls
// also run libusb events, so it must never parse, transmit or resubmit.
enum { RX_SLOTS = 16, RX_BYTES = 32768 };
static libusb_context *usbContext;
static struct {
  struct libusb_transfer *transfer;
  bool busy;
  uint8_t data[RX_BYTES];
} rxRing[RX_SLOTS]; // Static: a transfer the OS never returns cannot outlive its buffer.
static unsigned rxHead;
static bool rxHeld;
static struct pollfd rxFds[4];
static nfds_t rxFdCount;
static void LIBUSB_CALL rxDone(struct libusb_transfer *t) { *(bool *)t->user_data = false; }

// libusb's Darwin backend reports removal of an in-flight bulk transfer as CANCELLED
// or ERROR, never NO_DEVICE. A dead control pipe distinguishes removal; teardown
// still attempts every step, and removalError keeps this conclusion for them.
// macOS aborts the bulk pipes first, so the control pipe can still answer for a moment.
static unsigned removalGraceMs = 500;
static int rxFailure(libusb_device_handle *usb, int result) {
  uint32_t alive;
  int probe = result == LIBUSB_ERROR_NO_DEVICE ? result : 0;
  removed = true;
  for (unsigned waited = 0; !probe; waited += 20) {
    probe = readReg(usb, 0x100, 4, &alive);
    if (!probe && waited >= removalGraceMs) return result; // Still attached.
    if (!probe) { usleep(20000); removed = true; }
  }
  removed = probe == LIBUSB_ERROR_NO_DEVICE;
  return removed ? LIBUSB_ERROR_NO_DEVICE : result;
}

static int rxSubmit(unsigned i) {
  rxRing[i].busy = true;
  int result = libusb_submit_transfer(rxRing[i].transfer);
  if (result == 0) return 0;
  rxRing[i].busy = false;
  return rxFailure(rxRing[i].transfer->dev_handle, result);
}

// Received data waits. Host TX batches then stop after one packet: each bulk OUT
// can take milliseconds, and the loop returns only one received slot per pass.
static bool rxPending(void) { return !rxRing[(rxHead + rxHeld) % RX_SLOTS].busy; }

// Call before the tunnel, DHCP, deauthentication and power-down steps on every exit.
static int rxStop(void) {
  uint64_t start = monotonicMs();
  for (;;) {
    bool busy = false;
    for (unsigned i = 0; i < RX_SLOTS; i++)
      if (rxRing[i].busy) { busy = true; (void)libusb_cancel_transfer(rxRing[i].transfer); }
    if (!busy) break;
    uint64_t now = monotonicMs();
    if (start == UINT64_MAX || now == UINT64_MAX || now - start >= 1000) {
      fputs("USB receive ring did not stop; no further session in this process\n", stderr);
      return LIBUSB_ERROR_TIMEOUT;
    }
    struct timeval wait = {.tv_usec=50000};
    (void)libusb_handle_events_timeout_completed(usbContext, &wait, NULL);
  }
  for (unsigned i = 0; i < RX_SLOTS; i++) {
    rxRing[i].busy = false; // The loop above already observed every slot idle.
    libusb_free_transfer(rxRing[i].transfer); rxRing[i].transfer = NULL;
    forced_memzero(rxRing[i].data, RX_BYTES);
  }
  rxHead = 0; rxHeld = false; rxFdCount = 0;
  return 0;
}

static int rxStart(libusb_device_handle *usb) {
  for (unsigned i = 0; i < RX_SLOTS; i++) if (rxRing[i].busy) return LIBUSB_ERROR_BUSY;
  const struct libusb_pollfd **fds = libusb_get_pollfds(usbContext);
  if (!fds) return LIBUSB_ERROR_NOT_SUPPORTED;
  rxFdCount = 0;
  while (fds[rxFdCount] && rxFdCount < COUNT(rxFds)) {
    rxFds[rxFdCount] = (struct pollfd){.fd=fds[rxFdCount]->fd, .events=fds[rxFdCount]->events};
    rxFdCount++;
  }
  bool extra = fds[rxFdCount] != NULL;
  libusb_free_pollfds(fds);
  if (extra) return LIBUSB_ERROR_NOT_SUPPORTED;
  rxHead = 0; rxHeld = false;
  int result = 0;
  for (unsigned i = 0; i < RX_SLOTS && !result; i++) {
    rxRing[i].transfer = libusb_alloc_transfer(0);
    if (!rxRing[i].transfer) { result = LIBUSB_ERROR_NO_MEM; break; }
    // No timeout: Darwin cancels per pipe, not per transfer.
    libusb_fill_bulk_transfer(rxRing[i].transfer, usb, 0x84, rxRing[i].data, RX_BYTES,
                              rxDone, &rxRing[i].busy, 0);
    result = rxSubmit(i);
  }
  return result < 0 ? afterCleanup(result, rxStop()) : 0;
}

// Same contract as the synchronous read, but also wakes for up to two host fds.
// The returned slot stays owned by the caller until the next call.
static int rxRead(libusb_device_handle *usb, uint8_t **data, int *received,
                  int hostFd, int controlFd, int timeoutMs) {
  *received = 0;
  if (rxHeld) {
    rxHeld = false;
    int result = rxSubmit(rxHead);
    rxHead = (rxHead + 1) % RX_SLOTS;
    if (result < 0) return result;
  }
  if (rxRing[rxHead].busy) {
    struct pollfd fds[COUNT(rxFds) + 2] = {{.fd=hostFd, .events=POLLIN}, {.fd=controlFd, .events=POLLIN}};
    memcpy(fds + 2, rxFds, rxFdCount * sizeof(*rxFds));
    if (poll(fds, rxFdCount + 2, timeoutMs) < 0 && errno != EINTR) return LIBUSB_ERROR_IO;
  }
  struct timeval none = {0};
  int result = libusb_handle_events_timeout_completed(usbContext, &none, NULL);
  if (result < 0 && result != LIBUSB_ERROR_INTERRUPTED) return result;
  if (rxRing[rxHead].busy) return LIBUSB_ERROR_TIMEOUT;
  const struct libusb_transfer *t = rxRing[rxHead].transfer;
  rxHeld = true; *data = rxRing[rxHead].data; *received = t->actual_length;
  if (t->status == LIBUSB_TRANSFER_COMPLETED) return 0;
  return rxFailure(usb, t->status == LIBUSB_TRANSFER_NO_DEVICE ? LIBUSB_ERROR_NO_DEVICE : LIBUSB_ERROR_IO);
}

static int transmitFrame(libusb_device_handle *usb, uint8_t endpoint, uint8_t *buffer, size_t length) {
  if (monitorOnly) return LIBUSB_ERROR_ACCESS;
  if ((endpoint != 0x05 && endpoint != 0x08 && endpoint != 0x09) || length < 40 || length > 20480)
    return LIBUSB_ERROR_INVALID_PARAM;
  int sent = 0;
  uint64_t started = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  int result = libusb_bulk_transfer(usb, endpoint, buffer, (int)length, &sent, 1000);
  uint64_t spent = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - started;
  usbOut.frames++; usbOut.totalNs += spent;
  if (spent > usbOut.maxNs) usbOut.maxNs = spent;
  if (result < 0) return rxFailure(usb, result);
  if (sent != (int)length) return LIBUSB_ERROR_IO;
  if (length % 512 == 0) result = libusb_bulk_transfer(usb, endpoint, NULL, 0, &sent, 1000);
  return result < 0 ? rxFailure(usb, result) : 0;
}

#define T2U_HWACCEL_RADIO
#include "t2u_hwaccel.h"

#define T2U_PHY_DM_RADIO
#include "t2u_phy_dm.h"

// Single raw MPDU transmit. When token == 0, sends without waiting for a firmware ACK report.
static int injectionExchange(libusb_device_handle *usb, const uint8_t *frame, size_t length,
                              unsigned channel, unsigned width, unsigned rate, uint8_t token) {
  uint8_t buffer[32768];
  size_t size = injectionFrame(buffer, frame, length, channel, width, rate, token);
  if (!size) return LIBUSB_ERROR_INVALID_PARAM;
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  TRY(transmitFrame(usb, 0x09, buffer, size));
  if (!token) return 0;
  uint64_t start = monotonicMs();
  for (;;) {
    uint64_t now = monotonicMs();
    if (start == UINT64_MAX || now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
    if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
    unsigned wait = managementWait(start, now);
    if (!wait) return LIBUSB_ERROR_TIMEOUT;
    int received = 0;
    int result = libusb_bulk_transfer(usb, 0x84, buffer, sizeof(buffer), &received, wait);
    if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) return result;
    now = monotonicMs();
    if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
    if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
    if (received < 0 || received > (int)sizeof(buffer)) return LIBUSB_ERROR_IO;
    for (size_t offset = 0; offset + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(buffer + offset, (size_t)received - offset, &rx)) return LIBUSB_ERROR_IO;
      offset += rx.consumed;
      int report = decodeTxReport(&rx, token);
      if (report < 0) return LIBUSB_ERROR_IO;
      if (report == 1) return 0; // Firmware ACK evidence, not independent peer reception.
    }
    // Process bytes returned by the final bounded read, including partial timeout data.
    if (!managementWait(start, now)) return LIBUSB_ERROR_TIMEOUT;
  }
}

// Reserved-page download, not on-air beacon transmission. All queues must be
// paused and beacon scheduling disabled on entry. Caller still owns power-down.
static int beaconUpload(libusb_device_handle *usb, const struct Beacon *ap) {
  if (!ap) return LIBUSB_ERROR_INVALID_PARAM;
  if (monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint8_t buffer[552];
  static const uint8_t zeroPvb[3] = {0};
  size_t timOff = 0;
  size_t length = apBeaconTim(buffer + 40, ap, 0, zeroPvb, &timOff);
  if (!length) return LIBUSB_ERROR_INVALID_PARAM;
  // Pinned rtw_usb_write_data_rsvd_page: size/offset/LS/QSEL + W9 TIM_EN/TIM_OFFSET.
  memset(buffer, 0, 40);
  WPA_PUT_LE32(buffer, (uint32_t)length | 40u << 16 | 1u << 26);
  WPA_PUT_LE32(buffer + 4, 16u << 8);
  if (timOff >= 24 && timOff - 24 <= 127)
    WPA_PUT_LE32(buffer + 36, 0x80u | ((uint32_t)(timOff - 24) & 0x7fu));
  txChecksum(buffer);
  uint32_t paused, cr, bcn;
  TRY(readReg(usb, 0x522, 1, &paused));
  TRY(readReg(usb, 0x101, 1, &cr));
  TRY(readReg(usb, 0x550, 1, &bcn));
  if (paused != 0xff || (bcn & 8)) return LIBUSB_ERROR_ACCESS;
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  int result = updateReg(usb, 0x208, 4, 0x10000, 0x10000); // W1C BCN_VALID.
  if (!result) result = writeReg(usb, 0x101, 1, cr | 1); // ENSWBCN.
  if (!result) result = writeReg(usb, 0x550, 1, (bcn & ~8u) | 16);
  if (!result && interrupted) result = LIBUSB_ERROR_INTERRUPTED;
  if (!result) {
    int sent = 0, total = (int)length + 40;
    result = libusb_bulk_transfer(usb, 0x05, buffer, total, &sent, 1000);
    if (!result && sent != total) result = LIBUSB_ERROR_IO;
    if (!result && total % 512 == 0) {
      int zlp = 0;
      result = libusb_bulk_transfer(usb, 0x05, NULL, 0, &zlp, 1000);
    }
    if (!result) result = pollReg(usb, 0x208, 4, 0x10000, 0x10000, 200);
  }
  result = afterCancellation(result, interrupted);
  result = afterCleanup(result, writeReg(usb, 0x550, 1, bcn));
  result = afterCleanup(result, writeReg(usb, 0x101, 1, cr));
  uint32_t actual;
  int check = readReg(usb, 0x550, 1, &actual);
  if (!check && actual != bcn) check = LIBUSB_ERROR_IO;
  result = afterCleanup(result, check);
  check = readReg(usb, 0x101, 1, &actual);
  if (!check && actual != cr) check = LIBUSB_ERROR_IO;
  return afterCleanup(result, check);
}

// Always attempt every stop operation. A failed stop requires outer power-down.
static int beaconStop(libusb_device_handle *usb) {
  int result = writeReg(usb, 0x522, 1, 0xff);
  result = afterCleanup(result, updateReg(usb, 0x550, 1, 8, 0));
  result = afterCleanup(result, updateReg(usb, 0x422, 1, 0x40, 0));
  const uint16_t address[] = {0x522, 0x550, 0x422};
  const uint8_t mask[] = {0xff, 8, 0x40}, expected[] = {0xff, 0, 0};
  for (unsigned i = 0; i < COUNT(address); i++) {
    uint32_t actual;
    int check = readReg(usb, address[i], 1, &actual);
    if (!check && (actual & mask[i]) != expected[i]) check = LIBUSB_ERROR_IO;
    result = afterCleanup(result, check);
  }
  return result;
}

// Staged port0 lifecycle. Caller owns channel/power calibration and RX setup.
// Never called by scan/monitor. Successful upload is necessary, not RF evidence.
static int beaconStart(libusb_device_handle *usb, const struct Beacon *ap) {
  uint8_t frame[512];
  if (!ap || !apBeacon(frame, ap)) return LIBUSB_ERROR_INVALID_PARAM;
  if (monitorOnly) return LIBUSB_ERROR_ACCESS;
  uint32_t paused, bcn, net, valid, mac0, mac1;
  TRY(readReg(usb, 0x522, 1, &paused));
  TRY(readReg(usb, 0x550, 1, &bcn));
  TRY(readReg(usb, 0x102, 1, &net));
  TRY(readReg(usb, 0x208, 4, &valid));
  TRY(readReg(usb, 0x610, 4, &mac0));
  TRY(readReg(usb, 0x614, 2, &mac1));
  if (paused != 0xff || (bcn & 8) || (net & 3) != 3 || !(valid & 0x10000) ||
      mac0 != WPA_GET_LE32(ap->bssid) || mac1 != WPA_GET_LE16(ap->bssid + 4))
    return LIBUSB_ERROR_ACCESS;
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  // Vendor 8821 port0 AP sequence; all TX remains paused until the final write.
  const struct { uint16_t address; uint8_t length; uint32_t value; } timing[] = {
    {0x554, 2, 100}, {0x558, 1, 5}, {0x559, 1, 2}, {0x55a, 1, 10},
    {0x510, 2, 0}, {0x540, 2, 0xff04}, {0x518, 2, 0x7fff}, {0x5a8, 1, 0}
  };
  int result = 0;
  for (unsigned i = 0; !result && i < COUNT(timing); i++) {
    result = writeReg(usb, timing[i].address, timing[i].length, timing[i].value);
    uint32_t actual;
    if (!result) result = readReg(usb, timing[i].address, timing[i].length, &actual);
    if (!result && actual != timing[i].value) result = LIBUSB_ERROR_IO;
  }
  if (!result) result = updateReg(usb, 0x454, 1, 0x20, 0); // 8821 beacon port0.
  if (!result) result = updateReg(usb, 0x604, 4, 0x30, 0x30); // TIM/HIQ update.
  if (!result) result = writeReg(usb, 0x553, 1, 1); // Reset port0 TSF, W1 pulse.
  if (!result) result = updateReg(usb, 0x422, 1, 0x40, 0x40);
  if (!result) result = updateReg(usb, 0x542, 1, 1, 1); // Resume beacon TBTT hold.
  if (!result) result = updateReg(usb, 0x550, 1, 0x1e, 0x1e);
  const struct { uint16_t address; uint8_t mask, expected; } ready[] = {
    {0x454, 0x20, 0}, {0x604, 0x30, 0x30}, {0x422, 0x40, 0x40},
    {0x542, 1, 1}, {0x550, 0x1e, 0x1e}
  };
  for (unsigned i = 0; !result && i < COUNT(ready); i++) {
    uint32_t actual;
    result = readReg(usb, ready[i].address, 1, &actual);
    if (!result && (actual & ready[i].mask) != ready[i].expected) result = LIBUSB_ERROR_IO;
  }
  result = afterCancellation(result, interrupted);
  if (!result) result = writeReg(usb, 0x522, 1, 0xdf); // Only HIGH queue released.
  if (!result) {
    uint32_t actual;
    result = readReg(usb, 0x522, 1, &actual);
    if (!result && actual != 0xdf) result = LIBUSB_ERROR_IO;
  }
  result = afterCancellation(result, interrupted);
  return result ? afterCleanup(result, beaconStop(usb)) : 0;
}

static int sendManagement(libusb_device_handle *usb, const struct Beacon *ap,
                           const uint8_t own[6], uint8_t subtype, uint8_t reportToken) {
  uint8_t buffer[512];
  size_t length = managementFrame(buffer, ap, own, subtype);
  if (!length) return LIBUSB_ERROR_INVALID_PARAM;
  if (reportToken && !requestTxReport(buffer, length, reportToken)) return LIBUSB_ERROR_INVALID_PARAM;
  return transmitFrame(usb, 0x09, buffer, length);
}

static int exchangeManagement(libusb_device_handle *usb, struct Beacon *ap,
                               const uint8_t own[6], bool association) {
  uint8_t buffer[32768];
  for (unsigned attempt = 0; attempt < 3 && !interrupted; attempt++) {
    uint8_t token = 0;
    if (txReportTest) {
      txReportSerial = (txReportSerial % 63) + 1;
      token = (uint8_t)(txReportSerial << 2);
    }
    bool responseSeen = false, ackSeen = !token;
    TRY(sendManagement(usb, ap, own, association ? 0 : 0xb0, token));
    uint64_t start = monotonicMs(), now;
    if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
    do {
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
      unsigned wait = managementWait(start, now);
      if (interrupted || !wait) break; // libusb timeout=0 would wait indefinitely.
      int received = 0;
      int result = libusb_bulk_transfer(usb, 0x84, buffer, sizeof(buffer), &received, wait);
      if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) return result;
      if (received < 0 || received > (int)sizeof(buffer)) return LIBUSB_ERROR_IO;
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
      if (interrupted) break;
      // A timed-out read can contain partial records delivered within its budget.
      for (size_t offset = 0; offset + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(buffer + offset, received - offset, &rx)) break;
        offset += rx.consumed;
        if (rx.c2h && token && !ackSeen) {
          int report = decodeTxReport(&rx, token);
          if (report < 0) {
            fprintf(stderr, "TX report token=%u: %s\n", token,
                    report == -1 ? "firmware reports no ACK" : "malformed CCX report");
            return LIBUSB_ERROR_IO;
          }
          if (report == 1) {
            ackSeen = true;
            printf("PASS: correlated firmware TX ACK report; token=%u\n", token);
            if (responseSeen) return 0;
          }
        }
        if (rx.bad || rx.c2h) continue;
        uint16_t value = 0;
        int response = managementResponse(rx.frame, rx.length, own, ap->bssid, association, &value);
        if (response < 0) {
          fprintf(stderr, "%s rejected/malformed: status_or_aid=%u\n",
                  association ? "association" : "authentication", value);
          return LIBUSB_ERROR_ACCESS;
        }
        if (response == 1) {
          if (association && ap->hasMdie && rx.length > 34) {
            size_t ieLen = rx.length - 34;
            if (ieLen > sizeof(lastAssocRespIes)) ieLen = sizeof(lastAssocRespIes);
            memcpy(lastAssocRespIes, rx.frame + 30, ieLen);
            lastAssocRespIesLen = ieLen;
          }
          if (association && ap->selectedKeyMgmt == WPA_KEY_MGMT_OWE &&
              oweProcessAssocResp(ap, rx.frame, rx.length)) {
            fputs("OWE association response validation/key derivation failed\n", stderr);
            return LIBUSB_ERROR_ACCESS;
          }
          if (association && qosTest && !associationWmm(rx.frame, rx.length, ap)) {
            fputs("association lacks supported WMM/HT parameters; response IE layout:", stderr);
            for (size_t p = 30; p + 2 <= rx.length - 4;) {
              unsigned n = rx.frame[p + 1];
              fprintf(stderr, " %u:%u", rx.frame[p], n);
              if (n > rx.length - 4 - p - 2) break;
              if (rx.frame[p] == 45 && n == 26)
                fprintf(stderr, "(rx_mcs0_7=%02x)", rx.frame[p + 5]);
              if (rx.frame[p] == 61 && n == 22) {
                const uint8_t *op = rx.frame + p + 2;
                fprintf(stderr, "(primary=%u param=%02x mode=%04x param2=%04x basic=",
                        op[0], op[1], WPA_GET_LE16(op + 2), WPA_GET_LE16(op + 4));
                for (unsigned j = 6; j < 22; j++) fprintf(stderr, "%02x", op[j]);
                fputc(')', stderr);
              }
              p += n + 2;
            }
            fputc('\n', stderr);
            return LIBUSB_ERROR_NOT_SUPPORTED;
          }
          if (association) ap->aid = value;
          if (!responseSeen) printf("PASS: matching AP %s response%s%u\n", association ? "association" : "authentication",
                                    association ? "; AID=" : "; status=", value);
          responseSeen = true;
          if (ackSeen) return 0;
        }
      }
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) return LIBUSB_ERROR_IO;
    } while (!interrupted && now - start < 2000);
    fprintf(stderr, "%s attempt=%u timed out: AP_response=%s firmware_ACK=%s\n",
            association ? "association" : "authentication", attempt + 1,
            responseSeen ? "yes" : "no", token ? (ackSeen ? "yes" : "no") : "not_requested");
  }
  return interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;
}

#include "t2u_security.h"
#define T2U_TKIP_SELFTEST
#include "t2u_tkip.h"
#undef T2U_TKIP_SELFTEST

static int staPsEnsureAwake(libusb_device_handle *usb, struct WpaSession *w, uint64_t now);
static int serviceStaPs(libusb_device_handle *usb, struct WpaSession *w, uint64_t now);
static void bgScanObserveBeacon(struct BgScanState *bg, const struct RxRecord *rx);
static int serviceBgScan(libusb_device_handle *usb, const uint8_t efuse[512],
                         struct WpaSession *w, uint64_t now);
static int sendTxFragments(libusb_device_handle *usb, struct WpaSession *w,
                           const uint8_t dest[6], const uint8_t *payload, size_t length,
                           int tid, size_t maxPayload, unsigned count, bool reportTx);

static int flushEapol(libusb_device_handle *usb, struct WpaSession *w) {
  uint64_t now = monotonicMs();
  uint8_t request[BA_FRAME];
  if (!wpaLinkAlive(w, now)) return LIBUSB_ERROR_ACCESS;
  TRY(syncWpaCam(usb, w));
  if (staCsaQuiet(&w->csa) || w->dfsBeaconWait || w->bgScan.active) return 0; // Hold TX during CSA mode=1 quiet, DFS post-CSA beacon wait, or off-channel bg-scan.
  if (w->saQueryReplyLen) {
    size_t n = w->saQueryReplyLen;
    w->saQueryReplyLen = 0;
    TRY(transmitFrame(usb, 0x09, w->saQueryReply, n));
    phyStatsObserveTxDesc(&w->phyStats, w->saQueryReply, w->saQueryReply[40]);
  }
  if (w->tpcReplyLen) {
    size_t n = w->tpcReplyLen;
    w->tpcReplyLen = 0;
    if (w->pmfActive && w->keySet[4]) {
      uint8_t enc[4096];
      size_t encLen = ccmpMgmtEncrypt(w, w->tpcReply, n, enc, 18);
      if (!encLen) return LIBUSB_ERROR_IO;
      TRY(transmitFrame(usb, 0x09, enc, encLen));
      phyStatsObserveTxDesc(&w->phyStats, enc, enc[40]);
    } else {
      uint8_t pkt[128];
      txDescriptor(pkt, n, w->ap->channel, 18);
      memcpy(pkt + 40, w->tpcReply, n);
      TRY(transmitFrame(usb, 0x09, pkt, 40 + n));
      phyStatsObserveTxDesc(&w->phyStats, pkt, pkt[40]);
    }
  }
  if (w->baReplyPending) { // Queued by the same received frame.
    w->baReplyPending = false;
    if (w->pmfActive && w->keySet[4]) {
      uint8_t enc[4096];
      size_t n = ccmpMgmtEncrypt(w, w->baReply + 40, BA_FRAME - 40, enc, 18);
      if (!n) return LIBUSB_ERROR_IO;
      TRY(transmitFrame(usb, 0x09, enc, n));
      phyStatsObserveTxDesc(&w->phyStats, enc, enc[40]);
    } else {
      TRY(transmitFrame(usb, 0x09, w->baReply, BA_FRAME));
      phyStatsObserveTxDesc(&w->phyStats, w->baReply, w->baReply[40]);
    }
  }
  if (txBaRequest(w, now, request)) {
    if (w->pmfActive && w->keySet[4]) {
      uint8_t enc[4096];
      size_t n = ccmpMgmtEncrypt(w, request + 40, BA_FRAME - 40, enc, 0);
      if (!n) return LIBUSB_ERROR_IO;
      TRY(transmitFrame(usb, 0x08, enc, n));
      phyStatsObserveTxDesc(&w->phyStats, enc, enc[40]);
    } else {
      TRY(transmitFrame(usb, 0x08, request, BA_FRAME));
      phyStatsObserveTxDesc(&w->phyStats, request, request[40]);
    }
  }
  if (w->pendingLength) {
    int result = transmitFrame(usb, 0x08, w->pending, w->pendingLength);
    if (result == 0 && w->pendingLength > 40)
      phyStatsObserveTxDesc(&w->phyStats, w->pending, w->pending[40]);
    if (result == 0 && sidecar.fd >= 0 && w->pendingLength > 40)
      (void)sidecarRecordTxMpdu(&sidecar, w->pending + 40, w->pendingLength - 40,
                                w->ap->channel, sidecarNowWallUs());
    forced_memzero(w->pending, sizeof(w->pending));
    w->pendingLength = 0;
    if (result < 0) return result;
  }
  while (!w->pendingLength && w->tkipMicFailQueuedMask && w->sm && w->state != WPA_DISCONNECTED) {
    bool pw = (w->tkipMicFailQueuedMask & 2u) != 0;
    w->tkipMicFailQueuedMask &= (uint8_t)(pw ? ~2u : ~1u);
    wpa_sm_key_request(w->sm, 1, pw ? 1 : 0);
    if (w->pendingLength) {
      int result = transmitFrame(usb, 0x08, w->pending, w->pendingLength);
      if (result == 0) {
        phyStatsObserveTxDesc(&w->phyStats, w->pending, w->pending[40]);
        if (sidecar.fd >= 0 && (w->open || !w->hwCryptoActive) && w->pendingLength > 40)
          (void)sidecarRecordTxMpdu(&sidecar, w->pending + 40, w->pendingLength - 40,
                                    w->ap->channel, sidecarNowWallUs());
        w->sends++;
      }
      forced_memzero(w->pending, sizeof(w->pending));
      w->pendingLength = 0;
      if (result < 0) return result;
    }
  }
  if (w->tkipCountermeasuresActive) {
    uint8_t deauth[80] = {0};
    uint8_t *f = deauth + 40;
    f[0] = 0xc0;
    memcpy(f + 4, w->ap->bssid, 6);
    memcpy(f + 10, w->own, 6);
    memcpy(f + 16, w->ap->bssid, 6);
    WPA_PUT_LE16(f + 24, 14); // IEEE 802.11 reason 14: Michael MIC failure.
    txDescriptor(deauth, 26, w->ap->channel, 18);
    (void)transmitFrame(usb, 0x09, deauth, 66);
    w->tkipCountermeasuresActive = false;
    w->failure = SESSION_LINK_LOST;
    if (w->sm) wpa_sm_notify_disassoc(w->sm);
    wpaState(w, WPA_DISCONNECTED);
    return SESSION_LINK_LOST;
  }
  if (w->state == WPA_COMPLETED && !w->open && w->tdls.pendingTxLen) {
    int result = 0;
    if (w->tdls.pendingTxDirect) {
      uint8_t raw[1024] = {0};
      size_t n = w->tdls.pendingTxLen;
      if (n <= sizeof(raw) - 40) {
        memcpy(raw + 40, w->tdls.pendingTx, n);
        txDescriptor(raw, n, w->ap->channel, 18);
        result = transmitFrame(usb, 0x09, raw, 40 + n);
        if (result == 0) phyStatsObserveTxDesc(&w->phyStats, raw, raw[40]);
      }
      forced_memzero(raw, sizeof(raw));
    } else {
      uint8_t enc[4096];
      size_t n = ccmpEncrypt(w, w->tdls.peerMac, w->tdls.pendingTx, w->tdls.pendingTxLen,
                             w->ap->qosEnabled ? 0 : -1, enc);
      if (n) {
        result = transmitFrame(usb, 0x08, enc, n);
        if (result == 0 && n > 40) phyStatsObserveTxDesc(&w->phyStats, enc, enc[40]);
      }
      forced_memzero(enc, sizeof(enc));
    }
    forced_memzero(w->tdls.pendingTx, sizeof(w->tdls.pendingTx));
    w->tdls.pendingTxLen = 0;
    return result;
  }
  return 0;
}

static int sendProtected(libusb_device_handle *usb, struct WpaSession *w,
                          const uint8_t dest[6], const uint8_t *payload, size_t length) {
  uint64_t now = monotonicMs();
  if (!wpaLinkAlive(w, now)) return LIBUSB_ERROR_ACCESS;
  TRY(staPsEnsureAwake(usb, w, now));
  int tid = w->ap->qosEnabled ? 0 : -1;
  size_t maxPay = 0;
  unsigned fragCount = ccmpPrepareFragPlan(w, dest, payload, length, tid,
                                           psDefragCfg.fragThreshold, &maxPay);
  if (!fragCount) return LIBUSB_ERROR_ACCESS;
  if (fragCount > 1u) {
    int res = sendTxFragments(usb, w, dest, payload, length, tid, maxPay, fragCount, true);
    if (res == 0 && w->ap->htEnabled && w->ap->htFirmware && !w->txBa.at)
      w->txBa.at = monotonicMs() + BA_ASK_MS;
    return res;
  }
  uint8_t buffer[4096];
  size_t total = ccmpEncrypt(w, dest, payload, length, tid, buffer);
  if (!total) return LIBUSB_ERROR_ACCESS;
  if (w->ap->txReports) {
    unsigned serial = ++w->txReportCount;
    unsigned index = ((serial - 1) % 63) + 1;
    if (!requestTxReport(buffer, total, (uint8_t)(index << 2))) {
      forced_memzero(buffer, sizeof(buffer));
      return LIBUSB_ERROR_INVALID_PARAM;
    }
    w->txReportSeq[index] = serial;
    w->txReportPending |= UINT64_C(1) << index;
  }
  int result = transmitFrame(usb, 0x08, buffer, total);
  if (result == 0) {
    phyStatsObserveTxDesc(&w->phyStats, buffer, buffer[40]);
    if (w->ap->qosEnabled) w->qosSends++;
    if (sidecar.fd >= 0 && (w->open || !w->hwCryptoActive) && total > 40)
      (void)sidecarRecordTxMpdu(&sidecar, buffer + 40, total - 40,
                                w->ap->channel, sidecarNowWallUs());
  }
  // Fixed-rate tests stay unaggregated: they count one report per frame.
  if (w->ap->htEnabled && w->ap->htFirmware && !w->txBa.at) w->txBa.at = monotonicMs() + BA_ASK_MS;
  forced_memzero(buffer, sizeof(buffer));
  return result;
}

static int sendLeased(libusb_device_handle *usb, struct WpaSession *w, struct LeaseState *s,
                       const uint8_t dest[6], const uint8_t *payload, size_t length) {
  int result = checkLease(s, monotonicMs());
  if (result < 0) return result;
  return sendProtected(usb, w, dest, payload, length);
}

static int serviceStaCsa(libusb_device_handle *usb, const uint8_t efuse[512],
                         struct WpaSession *w, uint64_t now);

// Append one prepared MPDU to the USB TX batch, submitting it when the batch is full.
static int txBatchAppend(libusb_device_handle *usb, struct TxAggBatch *b,
                         const uint8_t *pkt, size_t length) {
  if (!txAggAppend(b, pkt, length)) {
    size_t aggLength = txAggFinalize(b);
    int result = txAsyncSubmit(usb, 0x08, b->buf, aggLength);
    if (result < 0) return result;
    txAggReset(b);
    if (!txAggAppend(b, pkt, length)) return LIBUSB_ERROR_INVALID_PARAM;
  }
  return 0;
}

// Flush pending small MSDUs: 2+ become one A-MSDU MPDU, a lone one stays a plain QoS MPDU.
static int txPendingFlush(libusb_device_handle *usb, struct WpaSession *w,
                          struct TxPending *p, struct TxAggBatch *b) {
  if (!p->count) return 0;
  TRY(staPsEnsureAwake(usb, w, monotonicMs()));
  uint8_t txPkt[4096];
  // One MSDU drops its 14-byte A-MSDU subframe header and goes out as a plain QoS MPDU.
  size_t txLen = p->count > 1 ? ccmpEncryptAmsdu(w, p, txPkt) :
    ccmpEncrypt(w, p->dest, p->plain + 14, p->length - 14, 0, txPkt);
  forced_memzero(p, sizeof(*p));
  int result = txLen ? txBatchAppend(usb, b, txPkt, txLen) : LIBUSB_ERROR_OTHER;
  if (result == 0 && txLen > 40)
    phyStatsObserveTxDesc(&w->phyStats, txPkt, txPkt[40]);
  if (result == 0 && sidecar.fd >= 0 && (w->open || !w->hwCryptoActive) && txLen > 40)
    (void)sidecarRecordTxMpdu(&sidecar, txPkt + 40, txLen - 40,
                              w->ap->channel, sidecarNowWallUs());
  forced_memzero(txPkt, sizeof(txPkt));
  return result;
}

static int txQueuePayload(libusb_device_handle *usb, struct WpaSession *w,
                          struct TxPending *p, struct TxAggBatch *b,
                          const uint8_t dest[6], const uint8_t *payload, size_t length) {
  if (w->tdls.active && w->tdls.tpkSet && !memcmp(dest, w->tdls.peerMac, 6) &&
      length >= 8 && memcmp(payload, tdlsSnapHdr, 8) &&
      memcmp(payload, "\xaa\xaa\x03\0\0\0\x88\x8e", 8)) {
    int flushed = txPendingFlush(usb, w, p, b);
    if (flushed < 0) return flushed;
    TRY(staPsEnsureAwake(usb, w, monotonicMs()));
    uint8_t txPkt[4096];
    size_t txLen = tdlsEncryptDirect(w, &w->tdls, payload, length, 0, txPkt);
    if (!txLen) { forced_memzero(txPkt, sizeof(txPkt)); return LIBUSB_ERROR_OTHER; }
    int res = txBatchAppend(usb, b, txPkt, txLen);
    if (res == 0 && txLen > 40) phyStatsObserveTxDesc(&w->phyStats, txPkt, txPkt[40]);
    if (res == 0 && sidecar.fd >= 0 && txLen > 40)
      (void)sidecarRecordTxMpdu(&sidecar, txPkt + 40, txLen - 40,
                                w->ap->channel, sidecarNowWallUs());
    forced_memzero(txPkt, sizeof(txPkt));
    return res;
  }
  if (!psDefragCfg.fragThreshold && amsduAppend(p, w, dest, payload, length)) return 0;
  int result = txPendingFlush(usb, w, p, b);
  if (result < 0) return result;
  if (!psDefragCfg.fragThreshold && amsduAppend(p, w, dest, payload, length)) return 0;
  TRY(staPsEnsureAwake(usb, w, monotonicMs()));
  int tid = w->ap->qosEnabled ? 0 : -1;
  if (psDefragCfg.fragThreshold) {
    size_t maxPay = 0;
    unsigned fragCount = ccmpPrepareFragPlan(w, dest, payload, length, tid,
                                             psDefragCfg.fragThreshold, &maxPay);
    if (!fragCount) return LIBUSB_ERROR_OTHER;
    if (fragCount > 1u) {
      if (b->count) {
        size_t aggLen = txAggFinalize(b);
        result = txAsyncSubmit(usb, 0x08, b->buf, aggLen);
        if (result < 0) return result;
        txAggReset(b);
      }
      result = sendTxFragments(usb, w, dest, payload, length, tid, maxPay, fragCount, false);
      if (result == 0 && w->ap->htEnabled && w->ap->htFirmware && !w->txBa.at)
        w->txBa.at = monotonicMs() + BA_ASK_MS;
      return result;
    }
  }
  uint8_t txPkt[4096];
  size_t txLen = ccmpEncrypt(w, dest, payload, length, tid, txPkt);
  if (!txLen) { forced_memzero(txPkt, sizeof(txPkt)); return LIBUSB_ERROR_OTHER; }
  result = txBatchAppend(usb, b, txPkt, txLen);
  if (result == 0 && txLen > 40)
    phyStatsObserveTxDesc(&w->phyStats, txPkt, txPkt[40]);
  if (result == 0 && sidecar.fd >= 0 && (w->open || !w->hwCryptoActive) && txLen > 40)
    (void)sidecarRecordTxMpdu(&sidecar, txPkt + 40, txLen - 40,
                              w->ap->channel, sidecarNowWallUs());
  forced_memzero(txPkt, sizeof(txPkt));
  if (result == 0 && w->ap->htEnabled && w->ap->htFirmware && !w->txBa.at)
    w->txBa.at = monotonicMs() + BA_ASK_MS;
  return result;
}

static int ipTest(libusb_device_handle *usb, struct WpaSession *w, struct LeaseState *s,
                  unsigned dataMode, const uint8_t efuse[512]) {
  bool tunnelMode = dataMode == 3, renewTest = dataMode == 4;
  const struct DhcpLease *lease = &s->lease;
  if (tunnelMode && tunnel.gateway) tunnel.remote = lease->router;
  if (!usableLease(lease) || (tunnelMode && (lease->seconds < 60 ||
      (tunnel.remote && !ipv4NextHop(lease, tunnel.remote))))) {
    fputs("IP test requires valid gateway/subnet and lease >=30s (>=60s for tunnel); invalid tunnel peer\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  // Let macOS handle TCP/IP; only Wi-Fi next-hop resolution lives here.
  const uint8_t broadcast[] = {255,255,255,255,255,255}, unknown[6] = {0};
  // Prefer the resolver this lease handed out: many networks permit their own
  // DNS server while blocking arbitrary outbound queries to 1.1.1.1, which
  // would otherwise look like a driver failure on an otherwise working link.
  const uint32_t remote = lease->dns && unicastIp(lease->dns) ? lease->dns : 0x01010101;
  struct Gateway gateway = {0};
  struct Neighbor neighbors[8] = {0};
  struct Ipv6State v6 = {0};
  if (tunnelMode && !tunnel.remote && !tunnel.bench && usb) ipv6Init(&v6, w->own, monotonicMs());
  uint64_t lastJsonMs = 0;
  uint8_t serverMac[6] = {0}, nonce[4], *buffer = NULL, decoded[4096], packet[336];
  if (os_get_random(nonce, sizeof(nonce))) return LIBUSB_ERROR_OTHER;
  unsigned phase = 0, sent = 0, replies = 0, replies6 = 0, authenticated = 0, dnsSeen = 0;
  unsigned serverArpSent = 0;
  uint64_t heartbeatAt = 0, arpReplyWindow = 0, naReplyWindow = 0, nextSendAt = 0;
  uint64_t toHost = 0, toRadio = 0, dropped = 0;
  uint64_t start = monotonicMs(), previous = start;
  struct TxPending pending = {0};
  int result = LIBUSB_ERROR_TIMEOUT;
  puts(tunnelMode ? "Tunnel test: probing lease ownership and resolving gateway before interface setup" :
    "IP test: probing lease ownership, resolving gateway, then up to three DNS queries");
  printf("IP test: lease=%u.%u.%u.%u mask=%u.%u.%u.%u router=%u.%u.%u.%u dns=%u.%u.%u.%u\n",
         lease->address >> 24, (lease->address >> 16) & 255, (lease->address >> 8) & 255, lease->address & 255,
         lease->mask >> 24, (lease->mask >> 16) & 255, (lease->mask >> 8) & 255, lease->mask & 255,
         lease->router >> 24, (lease->router >> 16) & 255, (lease->router >> 8) & 255, lease->router & 255,
         lease->dns >> 24, (lease->dns >> 16) & 255, (lease->dns >> 8) & 255, lease->dns & 255);
  if (remote != 0x01010101) printf("IP test: using the DHCP-provided resolver (not 1.1.1.1)\n");
  result = rxStart(usb);
  if (result < 0) goto done;
  for (;;) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || start == UINT64_MAX || now < previous || now < start) {
      result = LIBUSB_ERROR_IO; break;
    }
    previous = now;
    uint64_t elapsed = now - start;
    if (interrupted) { result = LIBUSB_ERROR_INTERRUPTED; break; }
    uint64_t leaseTime = monotonicMs();
    result = checkLease(s, leaseTime);
    if (result < 0) break;
    if (wpaTick(w)) { result = LIBUSB_ERROR_ACCESS; break; }
    if ((result = serviceBgScan(usb, efuse, w, now)) < 0) break;
    if (!w->bgScan.active && (result = serviceStaCsa(usb, efuse, w, now)) < 0) break;
    result = flushEapol(usb, w);
    if (result < 0) break;
    if ((result = serviceStaPs(usb, w, now)) < 0) break;
    bool dataReady = w->state == WPA_COMPLETED && !staCsaQuiet(&w->csa) &&
                     !w->dfsBeaconWait && !w->bgScan.active;
    if (phase == 0 && sent == 3 && elapsed >= 3000 && now >= nextSendAt) {
      phase = 1; sent = 0; elapsed = 0; start = now; nextSendAt = 0;
    }
    if (ipWindowExpired(phase, elapsed, dataMode, tunnel.seconds) ||
        (tunnelMode && tunnel.bench && phase == 2 && bench.done)) {
      result = tunnelMode && toHost && toRadio ? 0 : LIBUSB_ERROR_TIMEOUT; break;
    }
    if (phase == 2 && dataReady) {
      int refresh = gatewayDue(&gateway, leaseTime);
      if (refresh < 0) { result = refresh; break; }
      if (refresh) {
        arpPacket(packet, 1, w->own, lease->address, unknown, lease->router);
        result = sendLeased(usb, w, s, broadcast, packet, 36);
        if (result < 0) break;
        result = gatewaySent(&gateway, monotonicMs());
        if (result < 0) break;
        printf("gateway ARP refresh sent; attempt=%u\n", gateway.probes);
      }
      if (renewTest && !s->renewals && s->phase == LEASE_BOUND) s->phase = LEASE_RENEWING;
      enum LeasePhase prevPhase = s->phase;
      int request = leaseDue(s, leaseTime);
      if (prevPhase != s->phase && s->phase == LEASE_RENEWING) serverArpSent = 0;
      if (request < 0) { result = checkLease(s, leaseTime); break; }
      if (request) {
        bool direct = (lease->server & lease->mask) == (lease->address & lease->mask) &&
          lease->server != lease->router;
        if (request == LEASE_RENEWING && direct && !unicastMac(serverMac)) {
          if (serverArpSent < 3) {
            arpPacket(packet, 1, w->own, lease->address, unknown, lease->server);
            result = sendLeased(usb, w, s, broadcast, packet, 36);
            if (result < 0) break;
            serverArpSent++; s->next = leaseTime + 1000;
          }
        } else {
          // Fresh xid per attempt binds the new lifetime to this send time;
          // an older delayed ACK cannot extend the lease from a later retry.
          if (os_get_random((uint8_t *)&s->xid, sizeof(s->xid))) { result = LIBUSB_ERROR_OTHER; break; }
          s->requestAt = leaseTime; s->pending = true;
          size_t n = dhcpPacket(packet, w->own, s->xid,
            request == LEASE_RENEWING ? DHCP_RENEW : DHCP_REBIND, lease);
          const uint8_t *hop = request == LEASE_REBINDING ? broadcast : direct ? serverMac : gateway.mac;
          result = sendLeased(usb, w, s, hop, packet, n);
          if (result < 0) break;
          printf("DHCP %s sent through USB; lease remains valid pending reply\n",
                 request == LEASE_RENEWING ? "renewal" : "rebinding");
        }
      }
    }
    if (dataReady && now >= nextSendAt && !(tunnelMode && phase == 2) &&
        !(renewTest && phase == 2 && !s->renewals) && sent < 3 &&
        elapsed >= (uint64_t)sent * (phase == 0 ? 1000 : 2000)) {
      if (phase < 2) {
        arpPacket(packet, 1, w->own, phase == 0 ? 0 : lease->address, unknown,
                  phase == 0 ? lease->address : lease->router);
        result = sendLeased(usb, w, s, broadcast, packet, 36);
      } else {
        uint32_t hop = ipv4NextHop(lease, remote);
        const uint8_t *dnsMac = gateway.mac;
        if (hop && hop != lease->router) {
          struct Neighbor *neighbor = neighborSlot(neighbors, hop, leaseTime);
          if (neighbor && unicastMac(neighbor->arp.mac) && !neighbor->arp.probes) {
            dnsMac = neighbor->arp.mac;
          } else {
            if (neighbor) {
              int probe = gatewayDue(&neighbor->arp, leaseTime);
              if (probe > 0) {
                arpPacket(packet, 1, w->own, lease->address, unknown, hop);
                result = sendLeased(usb, w, s, broadcast, packet, 36);
                if (result < 0) break;
                result = gatewaySent(&neighbor->arp, monotonicMs());
                if (result < 0) break;
              }
            }
            nextSendAt = now + 1000;
            goto rxWait;
          }
        }
        dnsPacket(packet, lease->address, remote, nonce);
        result = sendLeased(usb, w, s, dnsMac, packet, 65);
      }
      if (result < 0) break;
      sent++;
      nextSendAt = now + (phase == 0 ? 1000 : 2000);
    }
rxWait:
    if (tunnelMode && phase == 2) {
      struct pollfd helper = {.fd=tunnel.control, .events=POLLIN};
      if (poll(&helper, 1, 0) != 0) { result = LIBUSB_ERROR_IO; break; }
      if (leaseTime >= heartbeatAt) {
        if (send(tunnel.control, "H", 1, 0) != 1) { result = LIBUSB_ERROR_IO; break; }
        heartbeatAt = leaseTime + 5000;
      }
      for (unsigned i = 0; dataReady && i < COUNT(neighbors); i++) {
        struct Neighbor *n = &neighbors[i];
        if (!n->length) continue;
        int probe = gatewayDue(&n->arp, monotonicMs());
        if (probe == LIBUSB_ERROR_TIMEOUT) {
          dropped++; forced_memzero(n, sizeof(*n)); continue;
        }
        if (probe < 0) { result = probe; goto done; }
        if (probe) {
          arpPacket(packet, 1, w->own, lease->address, unknown, n->address);
          result = sendLeased(usb, w, s, broadcast, packet, 36);
          if (result < 0) goto done;
          result = gatewaySent(&n->arp, monotonicMs());
          if (result < 0) goto done;
        } else if (!n->arp.probes && unicastMac(n->arp.mac)) {
          result = sendLeased(usb, w, s, n->arp.mac, n->packet, n->length);
          if (result < 0) goto done;
          forced_memzero(n->packet, sizeof(n->packet)); n->length = 0; toRadio++;
        }
      }
      if (usb) {
        uint8_t rssiRaw = w->rssiValid ? (uint8_t)(w->rssiAverage >> 10) : 35u;
        (void)phyDmTick(usb, &activePhyDm, w->ap->channel, true, rssiRaw, true, leaseTime);
      }
      if ((result = serviceStaRoam(usb, w, leaseTime)) < 0) goto done;
      if (w->roamRequested && autoTest && tunnel.reuse) {
        memcpy(roamHint.bssid, w->roamTargetBssid, 6);
        roamHint.channel = w->roamTargetChannel;
        roamHint.valid = true;
        result = SESSION_ROAM_REQUESTED;
        goto done;
      }
      if (jsonOutput && leaseTime >= lastJsonMs + 1000) {
        lastJsonMs = leaseTime;
        printf("{\"type\":\"status\",\"state\":\"%s\",\"channel\":%u,\"width\":%u,\"rssi_raw\":%d,\"ra_rate\":%d,\"ra_sgi\":%u,\"tx_packets\":%llu,\"rx_packets\":%llu,\"dropped\":%llu,\"igi\":%u,\"fa\":%u,\"thermal\":%u}\n",
               w->state == WPA_COMPLETED ? "connected" : "rekeying",
               w->ap->channel, apWidth(w->ap),
               w->rssiValid ? (int)(w->rssiAverage >> 10) : -1,
               w->firmwareRateReports ? (int)w->firmwareRate : -1,
               w->firmwareSgi,
               (unsigned long long)toRadio, (unsigned long long)toHost, (unsigned long long)dropped,
               activePhyDm.curIgi, activePhyDm.lastTotalFa, activePhyDm.thermalAvg);
      }
      if (v6.enabled && dataReady) {
        if (!v6.dadDone && leaseTime >= v6.dadAt + 1000) {
          v6.dadDone = true;
          (void)tunnelConfigure6(&v6);
        }
        if (!v6.hasRouter && v6.rsSent < 3 && leaseTime >= v6.rsNextAt) {
          uint8_t rs[64], allRoutersMac[6] = {0x33,0x33,0,0,0,2};
          if (solicitRouter6Packet(rs, &v6.ll6, w->own) == 64) {
            result = sendLeased(usb, w, s, allRoutersMac, rs, 64);
            if (result < 0) goto done;
          }
          v6.rsSent++; v6.rsNextAt = leaseTime + 2000;
        }
      }
      struct TxAggBatch txBatch;
      txAggReset(&txBatch);
      for (unsigned batch = 0; dataReady && batch < 16 && !(batch && rxPending()); batch++) {
        uint8_t frame[1504], payload[1508];
        struct iovec iov = {.iov_base=frame, .iov_len=sizeof(frame)};
        struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1};
        ssize_t n = recvmsg(tunnel.fd, &message, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0) { result = LIBUSB_ERROR_IO; goto done; }
        if (v6.enabled && n >= 44 && !(message.msg_flags & MSG_TRUNC) &&
            WPA_GET_BE32(frame) == AF_INET6) {
          size_t len6 = tunnelOutbound6(frame, (size_t)n, &v6, payload);
          if (!len6) { dropped++; continue; }
          struct in6_addr dst6; memcpy(dst6.s6_addr, payload + 32, 16);
          uint8_t mcast6Mac[6];
          const uint8_t *mac6 = NULL;
          if (ipv6MulticastMac(&dst6, mcast6Mac)) {
            mac6 = mcast6Mac;
          } else if (ipv6OnPrefix(&v6, &dst6)) {
            struct Neighbor6 *nb = neighbor6Slot(&v6, &dst6, leaseTime);
            if (nb && unicastMac(nb->mac) && leaseTime - nb->confirmedAt < 60000) {
              mac6 = nb->mac;
            } else if (nb) {
              memcpy(nb->pending, payload, len6); nb->pendingLen = len6;
              if (!nb->probedAt || leaseTime - nb->probedAt >= 1000) {
                uint8_t ns[80], snMac[6];
                struct in6_addr sn; solicitedNode6(&dst6, &sn);
                ipv6MulticastMac(&sn, snMac);
                size_t nsLen = solicit6Packet(ns, &v6.ll6, &dst6, w->own, false);
                if (nsLen) (void)sendLeased(usb, w, s, snMac, ns, nsLen);
                nb->probedAt = leaseTime; nb->probes++;
              }
              forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload));
              continue;
            }
          } else if (v6.hasRouter && unicastMac(v6.routerMac)) {
            mac6 = v6.routerMac;
          }
          if (!mac6) { dropped++; continue; }
          result = checkLease(s, monotonicMs());
          if (result < 0) { forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload)); goto done; }
          int queued = txQueuePayload(usb, w, &pending, &txBatch, mac6, payload, len6);
          forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload));
          if (queued < 0) { result = queued; goto done; }
          toRadio++;
          continue;
        }
        size_t length = (message.msg_flags & MSG_TRUNC) ? 0 :
          tunnelOutbound(frame, (size_t)n, lease->address, tunnel.remote, payload);
        if (!length) { dropped++; continue; }
        uint32_t destination = WPA_GET_BE32(payload + 24);
        uint8_t groupMac[6];
        bool group = !tunnel.remote && broadcastIp(destination, lease->address, lease->mask);
        if (group) memset(groupMac, 255, sizeof(groupMac));
        else group = ipv4MulticastMac(destination, groupMac);
        uint32_t hop = group ? 0 : ipv4NextHop(lease, destination);
        if (!group && !hop) { dropped++; continue; }
        const uint8_t *mac = group ? groupMac : gateway.mac;
        if (!group && hop != lease->router) {
          struct Neighbor *neighbor = neighborSlot(neighbors, hop, leaseTime);
          if (!neighbor) { dropped++; continue; }
          if (unicastMac(neighbor->arp.mac) && !neighbor->arp.probes &&
              leaseTime >= neighbor->arp.confirmedAt && leaseTime - neighbor->arp.confirmedAt < 60000) {
            mac = neighbor->arp.mac;
          } else {
            if (neighbor->length) dropped++;
            else { memcpy(neighbor->packet, payload, length); neighbor->length = length; }
            forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload));
            continue;
          }
        }
        result = checkLease(s, monotonicMs());
        if (result < 0) { forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload)); goto done; }
        int queued = txQueuePayload(usb, w, &pending, &txBatch, mac, payload, length);
        forced_memzero(frame, sizeof(frame)); forced_memzero(payload, sizeof(payload));
        if (queued < 0) { result = queued; goto done; }
        toRadio++;
      }
      result = txPendingFlush(usb, w, &pending, &txBatch);
      if (result < 0) goto done;
      if (txBatch.count) {
        size_t aggLen = txAggFinalize(&txBatch);
        result = txAsyncSubmit(usb, 0x08, txBatch.buf, aggLen);
        if (result < 0) goto done;
      }
    }
    int received = 0;
    bool forwarding = tunnelMode && phase == 2;
    result = rxRead(usb, &buffer, &received, forwarding && dataReady ? tunnel.fd : -1,
                    forwarding ? tunnel.control : -1, rxWaitMs(w));
    if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) break;
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    struct RxRecord rx;
    for (size_t offset = 0; nextRx(w, buffer, (size_t)received, &offset, monotonicMs(), &rx);) {
      observeTxReport(w, &rx);
      observeFirmwareRate(w, &rx);
      sidecarTapRx(&sidecar, &rx, w->hwCryptoActive,
                   w->bgScan.active ? w->bgScan.scanChannel : w->ap->channel);
      if (rx.bad || rx.c2h) continue;
      if (w->bgScan.active) {
        bgScanObserveBeacon(&w->bgScan, &rx);
        continue;
      }
      size_t decodedLength = receiveManaged(w, &rx, decoded);
      if ((result = serviceStaCsa(usb, efuse, w, monotonicMs())) < 0) goto done;
      if ((result = serviceStaRoam(usb, w, monotonicMs())) < 0) goto done;
      if (w->roamRequested && autoTest && tunnel.reuse) {
        memcpy(roamHint.bssid, w->roamTargetBssid, 6);
        roamHint.channel = w->roamTargetChannel;
        roamHint.valid = true;
        result = SESSION_ROAM_REQUESTED;
        goto done;
      }
      result = flushFirmwareRssi(usb, w);
      if (result == LIBUSB_ERROR_TIMEOUT) {
        fputs("warning: firmware RSSI mailbox timed out; continuing session\n", stderr);
        result = 0;
      }
      if (result < 0) goto done;
      result = flushPendingEdca(usb, w);
      if (result < 0) goto done;
      result = flushEapol(usb, w);
      if (result < 0) goto done;
      struct Msdu parts[MAX_RX_MSDUS];
      size_t count = splitReceivedData(w, &rx, decoded, decodedLength, parts);
      for (size_t part = 0; part < count; part++) {
        const uint8_t *plain = parts[part].data, *sourceMac = parts[part].source;
        size_t length = parts[part].length;
        authenticated++;
        leaseTime = monotonicMs();
        result = checkLease(s, leaseTime);
        if (result < 0) goto done;
        if (leaseTime - arpReplyWindow >= 1000) { replies = 0; arpReplyWindow = leaseTime; }
        if (leaseTime - naReplyWindow >= 1000) { replies6 = 0; naReplyWindow = leaseTime; }
        struct DhcpLease renewed;
        if (s->pending && unicastMac(sourceMac) &&
            !decodeDhcp(plain, length, w->own, s->xid, &renewed)) {
          int accepted = leaseReply(s, &renewed, leaseTime);
          if (accepted < 0) {
            fputs("DHCP lease rejected, expired or changed topology; stopping leased traffic\n", stderr);
            result = checkLease(s, leaseTime); goto done;
          }
          if (accepted) {
            memcpy(s->serverHop, sourceMac, 6);
            memset(serverMac, 0, sizeof(serverMac)); serverArpSent = 0;
            printf("PASS: correlated DHCP renewal ACK; lease=%us T1=%us T2=%us renewals=%u\n",
                   lease->seconds, lease->renew, lease->rebind, s->renewals);
          }
          continue;
        }
        if (validArp(plain, length, sourceMac)) {
          unsigned operation = WPA_GET_BE16(plain + 14);
          uint32_t source = WPA_GET_BE32(plain + 22), target = WPA_GET_BE32(plain + 32);
          if (memcmp(plain + 16, w->own, 6) && (source == lease->address ||
              (phase == 0 && !source && target == lease->address))) {
            fputs("address conflict observed; refusing to use this DHCP address\n", stderr);
            result = SESSION_LEASE_LOST; goto done;
          }
          if (phase > 0 && operation == 1 && target == lease->address && replies < 16 &&
              !staCsaQuiet(&w->csa) && !w->dfsBeaconWait) {
            arpPacket(packet, 2, w->own, lease->address, plain + 16, source);
            result = sendLeased(usb, w, s, plain + 16, packet, 36);
            if (result < 0) goto done;
            replies++;
          }
          if (phase == 2 && serverArpSent && operation == 2 && source == lease->server &&
              target == lease->address && !memcmp(plain + 26, w->own, 6)) {
            memcpy(serverMac, plain + 16, 6); s->next = 0;
          }
          if (phase == 2 && gatewayReply(&gateway, lease, w->own, plain, length, sourceMac, leaseTime)) {
            if (lease->server == lease->router ||
                (lease->server & lease->mask) != (lease->address & lease->mask))
              memcpy(s->serverHop, gateway.mac, 6);
            puts("PASS: authenticated gateway ARP refresh; cached next-hop updated");
          }
          if (phase == 2)
            for (unsigned i = 0; i < COUNT(neighbors); i++)
              if (neighbors[i].address)
                arpReply(&neighbors[i].arp, lease->address, neighbors[i].address,
                         w->own, plain, length, sourceMac, leaseTime);
          if (phase == 1 && operation == 2 && source == lease->router &&
              target == lease->address && !memcmp(plain + 26, w->own, 6)) {
            memcpy(gateway.mac, plain + 16, 6); gateway.confirmedAt = leaseTime; phase = 2; sent = 0;
            start = monotonicMs(); nextSendAt = 0;
            puts("PASS: gateway ARP reply received through authenticated USB Wi-Fi data");
            if (tunnelMode) {
              result = checkLease(s, monotonicMs());
              if (result < 0) goto done;
              if (tunnelConfigure(lease->address)) { result = LIBUSB_ERROR_IO; goto done; }
              if (!strcmp(tunnel.dnsSpec, "auto") && lease->dns)
                (void)tunnelConfigureDns4(lease->dns);
              if (v6.enabled) {
                uint8_t dadPkt[80], rsPkt[64], snMac[6], allRoutersMac[6] = {0x33,0x33,0,0,0,2};
                struct in6_addr zero6 = {0}, sn;
                solicitedNode6(&v6.ll6, &sn); ipv6MulticastMac(&sn, snMac);
                size_t dadLen = solicit6Packet(dadPkt, &zero6, &v6.ll6, NULL, false);
                if (dadLen) (void)sendLeased(usb, w, s, snMac, dadPkt, dadLen);
                if (solicitRouter6Packet(rsPkt, &v6.ll6, w->own) == 64)
                  (void)sendLeased(usb, w, s, allRoutersMac, rsPkt, 64);
                v6.dadAt = monotonicMs(); v6.rsSent = 1; v6.rsNextAt = v6.dadAt + 2000;
              }
              sessionReadyAt = monotonicMs();
              start = monotonicMs();
              memset(&usbOut, 0, sizeof(usbOut));
            }
          }
        } else if (tunnelMode && phase == 2) {
          if (v6.enabled && length >= 48 && !memcmp(plain, "\xaa\xaa\x03\0\0\0\x86\xdd", 8)) {
            struct RaInfo ra;
            struct Nd6Message nd;
            if (decodeRa(plain, length, &ra)) {
              bool changed = false;
              if (ra.routerLifetime) {
                v6.routerLl = ra.routerLl;
                memcpy(v6.routerMac, ra.hasRouterMac ? ra.routerMac : sourceMac, 6);
                v6.hasRouter = true;
              }
              if (ra.hasPrefix && (!v6.hasGlobal || memcmp(v6.prefix, ra.prefix, 8))) {
                memcpy(v6.prefix, ra.prefix, 8);
                eui64Global(ra.prefix, w->own, &v6.global6);
                v6.hasGlobal = true;
                changed = true;
              }
              if (ra.dnsCount) {
                v6.dnsCount = ra.dnsCount;
                memcpy(v6.dns, ra.dns, sizeof(v6.dns));
                changed = true;
              }
              if (changed && v6.dadDone) (void)tunnelConfigure6(&v6);
            } else if (decodeNd6(plain, length, &nd)) {
              bool isOwnTarget = !memcmp(&nd.target, &v6.ll6, 16) ||
                                 (v6.hasGlobal && !memcmp(&nd.target, &v6.global6, 16));
              if (nd.type == 135 && isOwnTarget) {
                bool dadProbe = IN6_IS_ADDR_UNSPECIFIED(&nd.source);
                if (dadProbe && !v6.dadDone && memcmp(sourceMac, w->own, 6) != 0) {
                  fputs("IPv6 DAD conflict detected on NS; disabling IPv6 for this session\n", stderr);
                  forced_memzero(&v6, sizeof(v6));
                  continue;
                }
                if (replies6 < 16 && !staCsaQuiet(&w->csa) && !w->dfsBeaconWait) {
                  uint8_t na[80];
                  struct in6_addr allNodes; inet_pton(AF_INET6, "ff02::1", &allNodes);
                  const struct in6_addr *dstAddr = dadProbe ? &allNodes : &nd.source;
                  const uint8_t *dstMac = dadProbe ? (const uint8_t[6]){0x33,0x33,0,0,0,1} :
                                          (nd.hasMac ? nd.mac : sourceMac);
                  if ((dadProbe || unicastMac(dstMac)) &&
                      advertise6Packet(na, &nd.target, dstAddr, &nd.target, w->own, !dadProbe) == 80) {
                    (void)sendLeased(usb, w, s, dstMac, na, 80);
                    replies6++;
                  }
                }
              } else if (nd.type == 136 && isOwnTarget && !v6.dadDone && memcmp(sourceMac, w->own, 6) != 0) {
                fputs("IPv6 DAD conflict detected on NA; disabling IPv6 for this session\n", stderr);
                forced_memzero(&v6, sizeof(v6));
                continue;
              } else if (nd.type == 136 && nd.hasMac && unicastMac(nd.mac)) {
                struct Neighbor6 *nb = NULL;
                for (unsigned i = 0; i < COUNT(v6.neighbors); i++) {
                  if (v6.neighbors[i].valid && !memcmp(&v6.neighbors[i].addr, &nd.target, 16)) {
                    nb = &v6.neighbors[i];
                    break;
                  }
                }
                if (nb && (nb->probes > 0 || (unicastMac(nb->mac) && !memcmp(nb->mac, nd.mac, 6)))) {
                  memcpy(nb->mac, nd.mac, 6);
                  nb->confirmedAt = leaseTime; nb->probes = 0;
                  if (nb->pendingLen) {
                    int sr = sendLeased(usb, w, s, nb->mac, nb->pending, nb->pendingLen);
                    forced_memzero(nb->pending, sizeof(nb->pending)); nb->pendingLen = 0;
                    if (sr == 0) toRadio++;
                    else if (sr < 0) { result = sr; goto done; }
                  }
                }
              }
            }
            uint8_t frame6[1504];
            size_t n6 = tunnelInbound6(plain, length, &v6, frame6);
            if (n6) {
              ssize_t written = send(tunnel.fd, frame6, n6, 0);
              forced_memzero(frame6, sizeof(frame6));
              if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) { dropped++; continue; }
              if (written != (ssize_t)n6) { result = LIBUSB_ERROR_IO; goto done; }
              toHost++;
            }
            continue;
          }
          uint8_t frame[1504];
          size_t n = tunnelInbound(plain, length, lease->address, tunnel.remote, lease->mask, frame);
          if (n) {
            ssize_t written = send(tunnel.fd, frame, n, 0);
            forced_memzero(frame, sizeof(frame));
            if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) { dropped++; continue; }
            if (written != (ssize_t)n) { result = LIBUSB_ERROR_IO; goto done; }
            toHost++;
          }
        } else if (phase == 2 && sent) {
          // Distinguish "the reply never arrived" from "the validator refused it".
          const uint8_t snap[] = {0xaa,0xaa,3,0,0,0,8,0};
          if (length >= 36 && !memcmp(plain, snap, sizeof(snap)) && plain[8] == 0x45 &&
              plain[8 + 9] == 17) {
            const uint8_t *ip = plain + 8;
            if (!dnsSeen++)
              printf("diagnostic: UDP frame reached us from %u.%u.%u.%u:%u to %u.%u.%u.%u:%u\n",
                     ip[12], ip[13], ip[14], ip[15], WPA_GET_BE16(ip + 20),
                     ip[16], ip[17], ip[18], ip[19], WPA_GET_BE16(ip + 22));
          }
          if (dnsReply(plain, length, lease->address, remote, nonce)) {
            printf("PASS: matched IPv4/UDP DNS answer for example.com from %u.%u.%u.%u through this USB adapter\n",
                   remote >> 24, (remote >> 16) & 255, (remote >> 8) & 255, remote & 255);
            result = 0; goto done;
          }
        }
      }
    }
  }
done:
  forced_memzero(&pending, sizeof(pending));
  txAsyncStop(usb);
  if (w->hwCryptoActive || w->hwCryptoRetired) {
    (void)camEnableEngine(usb, false);
    (void)camClearAll(usb);
    w->hwCryptoActive = false;
  }
  result = afterCleanup(result, rxStop());
  if (tunnelMode) {
    printf("tunnel summary: host_to_USB=%llu USB_to_host=%llu dropped=%llu\n",
      (unsigned long long)toRadio, (unsigned long long)toHost, (unsigned long long)dropped);
    printf("tunnel USB OUT time: frames=%llu mean_us=%.1f max_us=%.1f\n", (unsigned long long)usbOut.frames,
      usbOut.frames ? usbOut.totalNs / 1e3 / usbOut.frames : 0, usbOut.maxNs / 1e3);
    if (tunnel.bench && tunnel.fd >= 0) {
      char rate[16] = "na"; // Last firmware report: descriptor rates 12..19 are MCS0..7, 44..53 VHT MCS0..9.
      unsigned code = w->firmwareRate, first = code >= 44 && code < 54 ? 44 : code >= 12 && code < 20 ? 12 : 0;
      if (w->firmwareRateReports) snprintf(rate, sizeof(rate), first ? "MCS%u" : "legacy%u", code - first);
      snprintf(bench.mode, sizeof(bench.mode), "channel=%u mode=%s%.0u ra_rate=%s ra_sgi=%u", w->ap->channel,
        !w->ap->htEnabled ? "legacy" : w->ap->vht ? "VHT" : "HT", w->ap->htEnabled ? apWidth(w->ap) : 0, rate, w->firmwareSgi);
      bench.dropped = dropped;
      baSummary(w, bench.blockAck);
    }
    result = afterCleanup(result, tunnel.reuse ? tunnelRelease(true) : tunnelClose());
  }
  if (result < 0) fprintf(stderr, "IP test incomplete: phase=%u sent=%u authenticated_frames=%u\n",
                          phase, sent, authenticated);
  forced_memzero(&v6, sizeof(v6));
  forced_memzero(decoded, sizeof(decoded));
  forced_memzero(neighbors, sizeof(neighbors));
  return result;
}

static int releaseDhcp(libusb_device_handle *usb, struct WpaSession *w, struct LeaseState *s,
                       uint32_t xid, unsigned dataMode, int result) {
  int leaseStatus = checkLease(s, monotonicMs());
  if (leaseStatus < 0) {
    puts("Lease no longer valid; DHCP RELEASE not sent");
    if (leaseStatus == LIBUSB_ERROR_IO) return afterCleanup(result, leaseStatus);
    return result ? result : leaseStatus;
  }
  if (w->state != WPA_COMPLETED) {
    // Link loss clears the keys; protected release is no longer possible.
    puts("WPA session no longer connected; DHCP RELEASE not sent");
    return result ? result : LIBUSB_ERROR_ACCESS;
  }
  uint8_t packet[336];
  size_t length = dhcpPacket(packet, w->own, xid, 7, &s->lease);
  int release = sendLeased(usb, w, s, s->serverHop, packet, length);
  if (release == SESSION_LEASE_LOST) return result ? result : release;
  result = afterCleanup(result, release);
  if (release == 0) {
    usleep(20000);
    puts(dataMode == 3 ? "DHCP RELEASE queued after tunnel cleanup" :
      "DHCP RELEASE queued; no macOS interface, routes or DNS were changed");
  }
  return result;
}

static int dataTest(libusb_device_handle *usb, struct WpaSession *w, unsigned dataMode,
                    const uint8_t efuse[512]) {
  // Reconnect/topology changes remain fail-closed; lease renewal runs in ipTest.
  // Keep HW crypto enabled only when CAM was programmed on a non-PMF session;
  // otherwise force software CCMP and disable HW TXENC/RXDEC (0x680 bits 2..3).
  if (w->hwCryptoActive && !hwCryptoSessionAllowed(w)) {
    TRY(camEnableEngine(usb, false));
    TRY(camClearAll(usb));
    w->hwCryptoActive = false;
  }
  if (!w->hwCryptoActive) TRY(updateReg(usb, 0x680, 2, 0x0c, 0));
  const uint8_t broadcast[] = {255,255,255,255,255,255};
  struct DhcpLease lease = {0};
  uint32_t xid;
  if (os_get_random((uint8_t *)&xid, sizeof(xid))) return LIBUSB_ERROR_OTHER;
  uint8_t buffer[32768], decoded[4096], packet[336];
  unsigned type = 1, sent = 0, decrypted = 0;
  uint64_t requestedAt = 0;
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  int result = LIBUSB_ERROR_TIMEOUT;
  for (;;) {
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    if (interrupted || elapsed >= 20000) break;
    if (wpaTick(w)) { result = w->failure ? w->failure : LIBUSB_ERROR_ACCESS; goto done; }
    uint64_t loopNowMs = monotonicMs();
    if ((result = serviceBgScan(usb, efuse, w, loopNowMs)) < 0) goto done;
    if (!w->bgScan.active && (result = serviceStaCsa(usb, efuse, w, loopNowMs)) < 0) goto done;
    result = flushEapol(usb, w);
    if (result < 0) goto done;
    if ((result = serviceStaPs(usb, w, loopNowMs)) < 0) goto done;
    if (w->state == WPA_COMPLETED && !staCsaQuiet(&w->csa) && !w->dfsBeaconWait &&
        !w->bgScan.active &&
        (!sent || (sent == 1 && elapsed >= 4000) || (sent == 2 && elapsed >= 12000))) {
      if (type == 3 && !sent) requestedAt = monotonicMs();
      size_t length = dhcpPacket(packet, w->own, xid, type, &lease);
      result = sendProtected(usb, w, broadcast, packet, length);
      if (result < 0) goto done;
      printf("DHCP %s sent with CCMP; attempt=%u\n", type == 1 ? "DISCOVER" : "REQUEST", ++sent);
    }
    int received = 0;
    result = libusb_bulk_transfer(usb, 0x84, buffer, sizeof(buffer), &received, rxWaitMs(w));
    if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) goto done;
    if (received < 0 || received > (int)sizeof(buffer)) { result = LIBUSB_ERROR_IO; goto done; }
    struct RxRecord rx;
    for (size_t offset = 0; nextRx(w, buffer, (size_t)received, &offset, monotonicMs(), &rx);) {
      observeTxReport(w, &rx);
      observeFirmwareRate(w, &rx);
      sidecarTapRx(&sidecar, &rx, w->hwCryptoActive,
                   w->bgScan.active ? w->bgScan.scanChannel : w->ap->channel);
      if (rx.bad || rx.c2h) continue;
      if (w->bgScan.active) {
        bgScanObserveBeacon(&w->bgScan, &rx);
        continue;
      }
      size_t decodedLength = receiveManaged(w, &rx, decoded);
      if ((result = serviceStaCsa(usb, efuse, w, monotonicMs())) < 0) goto done;
      result = flushFirmwareRssi(usb, w);
      if (result == LIBUSB_ERROR_TIMEOUT) {
        fputs("warning: firmware RSSI mailbox timed out; continuing session\n", stderr);
        result = 0;
      }
      if (result < 0) goto done;
      result = flushPendingEdca(usb, w);
      if (result < 0) goto done;
      result = flushEapol(usb, w);
      if (result < 0) goto done;
      struct Msdu parts[MAX_RX_MSDUS];
      size_t count = splitReceivedData(w, &rx, decoded, decodedLength, parts);
      for (size_t part = 0; part < count; part++) {
        const uint8_t *plain = parts[part].data, *sourceMac = parts[part].source;
        size_t length = parts[part].length;
        decrypted++;
        struct DhcpLease reply;
        if (decodeDhcp(plain, length, w->own, xid, &reply)) continue;
        if (type == 1 && reply.type == 2) {
          lease = reply; type = 3; sent = 0;
          clock_gettime(CLOCK_MONOTONIC, &start);
          puts("PASS: authenticated CCMP DHCP OFFER for this MAC and transaction");
        } else if (type == 3 && sent && reply.server == lease.server) {
          if (reply.type == 6) { result = SESSION_LEASE_LOST; goto done; }
          if (reply.type != 5 || reply.address != lease.address || !reply.seconds ||
              !unicastMac(sourceMac)) continue;
          puts("PASS: authenticated CCMP DHCP ACK; adapter obtained a temporary IPv4 lease");
          struct LeaseState retained = {.lease=reply, .start=requestedAt};
          memcpy(retained.serverHop, sourceMac, 6);
          result = dataMode >= 2 ? ipTest(usb, w, &retained, dataMode, efuse) : 0;
          result = releaseDhcp(usb, w, &retained, xid, dataMode, result);
          goto done;
        }
      }
    }
  }
  result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;
  fprintf(stderr, "DHCP test incomplete: phase=%u attempts=%u authenticated_frames=%u\n",
          type, sent, decrypted);
done:
  if (w->hwCryptoActive || w->hwCryptoRetired) {
    (void)camEnableEngine(usb, false);
    (void)camClearAll(usb);
    w->hwCryptoActive = false;
  }
  forced_memzero(decoded, sizeof(decoded));
  forced_memzero(buffer, sizeof(buffer));
  return result;
}

static int managedReceiveFilter(libusb_device_handle *usb, bool multicast, bool vht) {
  const struct { uint16_t address; uint8_t length; uint32_t value; } filter[] = {
    // Data + management + control, physical/BSSID checks; rtw88 BIT_AM is bit2, BIT_VHT_DACK bit26.
    {0x608, 4, 0x900038ca | (multicast ? 4u : 0u) | (vht ? 1u << 26 : 0u)},
    {0x6a0, 2, 0x3d02}, {0x6a2, 2, 0x100} // joinTest's subtypes plus Action; control: BlockAckReq only.
  };
  for (unsigned i = 0; i < COUNT(filter); i++) {
    uint32_t actual;
    TRY(writeReg(usb, filter[i].address, filter[i].length, filter[i].value));
    TRY(readReg(usb, filter[i].address, filter[i].length, &actual));
    if (actual != filter[i].value) return LIBUSB_ERROR_IO;
  }
  return 0;
}

// Several records per bulk transfer: the value rtw_usb_dynamic_rx_agg_v2 uses under load on
// USB 2.0. rtw88 returns to 0x0100 when idle; do the same if idle round trips get slower.
static int aggregateRx(libusb_device_handle *usb) { return writeReg(usb, 0x280, 2, 0x2005); }

// Called only by joinTest with `ap` = &negotiated (a mutable stack Beacon); CSA updates
// `w->ap` in place via a cast to keep AP channel/HT fields in sync across retunes.
static int exchangeFtTransition(libusb_device_handle *usb, struct Beacon *ap,
                                const uint8_t own[6], struct FtCache *ft,
                                struct FtReassocKeys *outKeys) {
  if (!ap || !own || !ft || !outKeys) return LIBUSB_ERROR_INVALID_PARAM;
  forced_memzero(outKeys, sizeof(*outKeys));
  uint8_t authIes[FT_MAX_IES_LEN], reassocIes[FT_MAX_IES_LEN];
  uint8_t txBuf[1024], rxBuf[32768];
  size_t authIesLen = 0, reassocIesLen = 0;
  int result = LIBUSB_ERROR_ACCESS;

  if (ftBuildAuthReqIes(ft, ap->bssid, ap->ftCapab, ap->selectedMfp, ap->saeH2e,
                        authIes, &authIesLen) < 0)
    goto done;
  size_t authMpduLen = ftBuildAuthReqMpdu(txBuf + 40, sizeof(txBuf) - 40,
                                          own, ap->bssid, authIes, authIesLen);
  if (!authMpduLen) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
  txDescriptor(txBuf, authMpduLen, ap->channel, 18);

  bool authDone = false;
  for (unsigned attempt = 0; attempt < 3 && !interrupted && !authDone; attempt++) {
    result = transmitFrame(usb, 0x09, txBuf, 40 + authMpduLen);
    if (result < 0) goto done;
    uint64_t start = monotonicMs(), now;
    if (start == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto done; }
    do {
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; goto done; }
      unsigned wait = managementWait(start, now);
      if (interrupted || !wait) break;
      int received = 0;
      result = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, wait);
      if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) goto done;
      if (received < 0 || received > (int)sizeof(rxBuf)) { result = LIBUSB_ERROR_IO; goto done; }
      if (interrupted) break;
      for (size_t offset = 0; offset + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + offset, (size_t)received - offset, &rx)) break;
        offset += rx.consumed;
        if (rx.bad || rx.c2h) continue;
        uint16_t status = 0;
        const uint8_t *respIes = NULL;
        size_t respIesLen = 0;
        int parsed = ftParseAuthRespMpdu(rx.frame, rx.length, own, ap->bssid,
                                         &status, &respIes, &respIesLen);
        if (parsed < 0) {
          fprintf(stderr, "FT authentication rejected/malformed: status=%u\n", status);
          result = LIBUSB_ERROR_ACCESS;
          goto done;
        }
        if (parsed == 1) {
          if (ftDerivePtk(ft, ap->bssid, respIes, respIesLen, ap->selectedMfp,
                          reassocIes, &reassocIesLen) < 0) {
            fputs("FT authentication response verification/PTK derivation failed\n", stderr);
            result = LIBUSB_ERROR_ACCESS;
            goto done;
          }
          puts("PASS: 802.11r FT authentication response verified; PMK-R1 and PTK derived");
          authDone = true;
          break;
        }
      }
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; goto done; }
    } while (!interrupted && !authDone && now - start < 2000);
  }
  if (!authDone) {
    result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;
    goto done;
  }

  memset(txBuf, 0, sizeof(txBuf));
  size_t reassocMpduLen = ftBuildReassocReqMpdu(txBuf + 40, sizeof(txBuf) - 40,
                                                own, ap->bssid, ft->currentAp,
                                                ap->capability, ap->ssid, ap->ssidLength,
                                                ap->rates, ap->rateCount,
                                                reassocIes, reassocIesLen,
                                                qosTest && ap->hasWmm);
  if (!reassocMpduLen) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
  if (htTest && htTarget(ap, htSgiTest)) {
    uint8_t ht[28] = {45,26,0x2c,0x01,0x1f,255};
    ht[15] = 72; ht[17] = 1;
    if (ap->ht40) {
      ht[2] |= 0x42; ht[15] = 150;
      if (band24(ap->channel) && (ap->htCapabilities & 0x1000)) ht[3] |= 0x10;
    }
    if (phyTuneCfg.obssIntolerant && band24(ap->channel)) ht[3] |= 0x40;
    if (40 + reassocMpduLen + sizeof(ht) > sizeof(txBuf)) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
    memcpy(txBuf + 40 + reassocMpduLen, ht, sizeof(ht));
    reassocMpduLen += sizeof(ht);
    if (ap->vht) {
      uint8_t vht[14] = {191,12,0,0x01,0x80,1,0xfe,0xff,0x86,1,0xfe,0xff,0x86,1};
      if (ap->vht80) vht[2] = 0x20;
      if (40 + reassocMpduLen + sizeof(vht) > sizeof(txBuf)) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
      memcpy(txBuf + 40 + reassocMpduLen, vht, sizeof(vht));
      reassocMpduLen += sizeof(vht);
      if (!ap->vht80) {
        static const uint8_t mode[] = {127,8,0,0,0,0,0,0,0,0x40,199,1,1};
        if (40 + reassocMpduLen + sizeof(mode) > sizeof(txBuf)) { result = LIBUSB_ERROR_INVALID_PARAM; goto done; }
        memcpy(txBuf + 40 + reassocMpduLen, mode, sizeof(mode));
        reassocMpduLen += sizeof(mode);
      }
    }
  }
  txDescriptor(txBuf, reassocMpduLen, ap->channel, 18);

  bool reassocDone = false;
  for (unsigned attempt = 0; attempt < 3 && !interrupted && !reassocDone; attempt++) {
    result = transmitFrame(usb, 0x09, txBuf, 40 + reassocMpduLen);
    if (result < 0) goto done;
    uint64_t start = monotonicMs(), now;
    if (start == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto done; }
    do {
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; goto done; }
      unsigned wait = managementWait(start, now);
      if (interrupted || !wait) break;
      int received = 0;
      result = libusb_bulk_transfer(usb, 0x84, rxBuf, sizeof(rxBuf), &received, wait);
      if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) goto done;
      if (received < 0 || received > (int)sizeof(rxBuf)) { result = LIBUSB_ERROR_IO; goto done; }
      if (interrupted) break;
      for (size_t offset = 0; offset + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(rxBuf + offset, (size_t)received - offset, &rx)) break;
        offset += rx.consumed;
        if (rx.bad || rx.c2h) continue;
        uint16_t aid = 0;
        const uint8_t *rrIes = NULL;
        size_t rrIesLen = 0;
        int parsed = ftParseReassocRespMpdu(rx.frame, rx.length, own, ap->bssid,
                                            &aid, &rrIes, &rrIesLen);
        if (parsed < 0) {
          fputs("FT reassociation rejected/malformed\n", stderr);
          result = LIBUSB_ERROR_ACCESS;
          goto done;
        }
        if (parsed == 1) {
          if (ftVerifyReassocResp(ft, ap->bssid, rrIes, rrIesLen, ap->selectedMfp > 0,
                                  ap->rsnxeLength ? ap->rsnxe : NULL, ap->rsnxeLength,
                                  outKeys) < 0) {
            fputs("FT reassociation response MIC/key unwrap failed\n", stderr);
            result = LIBUSB_ERROR_ACCESS;
            goto done;
          }
          if (qosTest && !associationWmm(rx.frame, rx.length, ap)) {
            result = LIBUSB_ERROR_NOT_SUPPORTED;
            goto done;
          }
          ap->aid = aid;
          printf("PASS: 802.11r FT reassociation response verified; AID=%u\n", aid);
          reassocDone = true;
          break;
        }
      }
      now = monotonicMs();
      if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; goto done; }
    } while (!interrupted && !reassocDone && now - start < 2000);
  }
  result = reassocDone ? 0 : (interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT);
done:
  forced_memzero(authIes, sizeof(authIes));
  forced_memzero(reassocIes, sizeof(reassocIes));
  forced_memzero(txBuf, sizeof(txBuf));
  forced_memzero(rxBuf, sizeof(rxBuf));
  if (result != 0) forced_memzero(outKeys, sizeof(*outKeys));
  return result;
}

static int wpaTest(libusb_device_handle *usb, const struct Beacon *ap,
                    const uint8_t own[6], const uint8_t pmk[32], unsigned dataMode,
                    unsigned *firmwareBox, const uint8_t efuse[512],
                    const uint8_t *ftTk, const struct FtReassocKeys *ftKeys) {
  sidecarKeylogWritten = false;
  if (sidecarKeylogFd >= 0 && pmk) (void)sidecarKeylogWritePmk(pmk);
  if (eloop_init()) return LIBUSB_ERROR_OTHER;
  bool ftBypass = ftTk && ftKeys && ftKeys->hasGtk;
  struct WpaSession w = {0};
  unsigned rekeyBaseline = 0;
  int rekeyAck = 0;
  int result = LIBUSB_ERROR_OTHER;
  if (startWpaEx(&w, ap, own, pmk, monotonicMs(), ftBypass)) {
    result = w.failure ? w.failure : LIBUSB_ERROR_OTHER;
    goto done;
  }
  {
    uint64_t initMs = monotonicMs();
    staPsInit(&w.ps, psDefragCfg.powerSave, psDefragCfg.uapsd, initMs);
    bgScanInit(&w.bgScan, psDefragCfg.bgScanSec, initMs);
  }
  w.firmwareBox = firmwareBox;
  {
    int tpcBase = staTxPower(efuse, ap->channel,
                             ap->vht80 ? POWER_VHT80 : ap->ht40 ? POWER_HT40 :
                             ap->htEnabled ? POWER_HT20 : POWER_OFDM);
    if (tpcBase >= 0) {
      int tpcRate = ap->vht ? 44 : ap->htEnabled ? 12 : 4;
      int tpcOff = txPowerBaseOffset(ap->channel, tpcBase);
      int tpcIdx = ratePowerOffset(ap, tpcRate, tpcBase, tpcOff);
      int tpcHalfDbm = tpcIdx - tpcOff;
      if (tpcHalfDbm >= 0) w.tpcTxPowerDbm = (int8_t)(tpcHalfDbm / 2);
    }
  }
  result = managedReceiveFilter(usb, dataMode == 3 && !tunnel.remote, ap->vht);
  if (result < 0) goto done;
  result = writeReg(usb, 0x6a4, 2, 0xffff);
  if (result < 0) goto done;
  result = aggregateRx(usb);
  if (result < 0) goto done;
  result = writeReg(usb, 0x522, 1, 0x6b); // Management and BE (EAPOL) only.
  if (result < 0) goto done;
  if (w.open || w.wep) {
    puts(w.wep ? "PASS: legacy WEP associated (SW-only RC4); running data path without WPA"
               : "PASS: open network associated; running data path without WPA");
    result = dataMode ? dataTest(usb, &w, dataMode, efuse) : 0;
    goto done;
  }
  if (ftBypass) {
    static const uint8_t broadcast[6] = {255,255,255,255,255,255};
    static const uint8_t nullRsc[6] = {0};
    uint8_t gtkRscBytes[6], igtkIpnBytes[6];
    for (unsigned i = 0; i < 6; i++) {
      gtkRscBytes[i] = (uint8_t)(ftKeys->gtkRsc >> (8 * i));
      igtkIpnBytes[i] = (uint8_t)(ftKeys->igtkIpn >> (8 * i));
    }
    if (wpaKey(&w, -1, WPA_ALG_CCMP, ap->bssid, 0, 1, nullRsc, 6,
               ftTk, 16, KEY_FLAG_PAIRWISE_RX_TX) < 0 ||
        wpaKey(&w, -1, WPA_ALG_CCMP, broadcast, ftKeys->gtkId, 0, gtkRscBytes, 6,
               ftKeys->gtk, 16, KEY_FLAG_GROUP_RX) < 0 ||
        (w.pmfActive && ftKeys->hasIgtk &&
         wpaKey(&w, -1, WPA_ALG_BIP_CMAC_128, broadcast, ftKeys->igtkId, 0, igtkIpnBytes, 6,
                ftKeys->igtk, 16, KEY_FLAG_GROUP_RX) < 0)) {
      result = LIBUSB_ERROR_ACCESS;
      goto done;
    }
    wpaState(&w, WPA_COMPLETED);
    memcpy(activeFtCache.currentAp, ap->bssid, 6);
    ftCacheClearTransient(&activeFtCache);
    printf("PASS: %s over-the-air FT transition completed; bypassed 4-way handshake%s\n",
           ftAkmName(ap->selectedKeyMgmt),
           (w.pmfActive && ftKeys->hasIgtk) ? " (GTK+IGTK installed)" : " (GTK installed)");
    result = dataMode ? dataTest(usb, &w, dataMode, efuse) : 0;
    goto done;
  }
  uint8_t buffer[32768], plain[4096];
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  int64_t deadlineMs = w.eapol ? 35000 : 15000;
  do {
    if (wpaTick(&w)) { result = w.failure ? w.failure : LIBUSB_ERROR_ACCESS; goto done; }
    uint64_t loopNowMs = monotonicMs();
    if ((result = serviceStaCsa(usb, efuse, &w, loopNowMs)) < 0) goto done;
    result = flushEapol(usb, &w);
    if (result < 0) goto done;
    int received = 0;
    result = libusb_bulk_transfer(usb, 0x84, buffer, sizeof(buffer), &received, rxWaitMs(&w));
    if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) goto done;
    if (received < 0 || received > (int)sizeof(buffer)) { result = LIBUSB_ERROR_IO; goto done; }
    struct RxRecord rx;
    for (size_t offset = 0; nextRx(&w, buffer, (size_t)received, &offset, monotonicMs(), &rx);) {
      observeFirmwareRate(&w, &rx);
      if (rekeyBaseline && !rekeyAck) {
        int report = decodeTxReport(&rx, PAIRWISE_REQUEST_TOKEN);
        if (report == 1 || report == -1) rekeyAck = report;
      }
      sidecarTapRx(&sidecar, &rx, w.hwCryptoActive, ap->channel);
      if (rx.bad || rx.c2h) continue;
      unsigned before = w.received;
      (void)receiveManaged(&w, &rx, plain);
      if ((result = serviceStaCsa(usb, efuse, &w, monotonicMs())) < 0) goto done;
      result = flushFirmwareRssi(usb, &w);
      if (result == LIBUSB_ERROR_TIMEOUT) {
        fputs("warning: firmware RSSI mailbox timed out; continuing session\n", stderr);
        result = 0;
      }
      if (result < 0) goto done;
      result = flushPendingEdca(usb, &w);
      if (result < 0) goto done;
      result = flushEapol(usb, &w);
      if (result < 0) goto done;
      if (w.received == before) continue;
      printf("WPA progress: received=%u sent=%u state=%d\n", w.received, w.sends, w.state);
      if (w.state == WPA_DISCONNECTED) { result = w.failure ? w.failure : LIBUSB_ERROR_ACCESS; goto done; }
      if (w.state == WPA_COMPLETED && w.keySet[4] && w.keyInstalls >= 2) {
        if (pairwiseRekeyTest) {
          if (!rekeyBaseline) {
            rekeyBaseline = w.pairwiseInstalls;
            result = requestPairwiseRekey(&w);
            if (result < 0) goto done;
            result = flushEapol(usb, &w);
            if (result < 0) goto done;
            if (clock_gettime(CLOCK_MONOTONIC, &start)) { result = LIBUSB_ERROR_IO; goto done; }
            puts("Pairwise-only rekey requested for this station; waiting up to 15s for a new PTK");
            continue;
          }
          if (w.pairwiseInstalls <= rekeyBaseline) continue;
          puts("PASS: new pairwise key installed after request; testing protected data next");
        }
        if (ftOptIn && w.eapol && !activeFtCache.valid && ap->hasMdie &&
            ap->selectedKeyMgmt == WPA_KEY_MGMT_FT_IEEE8021X && lastAssocRespIesLen) {
          uint8_t ftMsk[32];
          if (eapol_sm_get_key(w.eapol, ftMsk, sizeof(ftMsk)) == 0 &&
              ftCacheDeriveInitial(&activeFtCache, ftMsk, sizeof(ftMsk),
                                   ap->ssid, ap->ssidLength, own, ap->bssid,
                                   WPA_KEY_MGMT_FT_IEEE8021X,
                                   lastAssocRespIes, lastAssocRespIesLen) == 0)
            printf("PASS: 802.11r FT mobility domain cached (%s)\n",
                   ftAkmName(WPA_KEY_MGMT_FT_IEEE8021X));
          forced_memzero(ftMsk, sizeof(ftMsk));
        }
        printf("PASS: %s four-way handshake completed; volatile pairwise/group%s keys derived\n",
               ftAkmSupported(ap->selectedKeyMgmt) ? ftAkmName(ap->selectedKeyMgmt) :
               ap->selectedKeyMgmt == WPA_KEY_MGMT_SAE ? "WPA3-SAE" :
               ap->selectedKeyMgmt == WPA_KEY_MGMT_OWE ? "OWE" :
               (ap->selectedKeyMgmt == WPA_KEY_MGMT_IEEE8021X || ap->selectedKeyMgmt == WPA_KEY_MGMT_IEEE8021X_SHA256) ? "802.1X" : "WPA2",
               w.pmfActive ? "/IGTK(PMF)" : "");
        if (!dataMode) puts("Protected data and an internet connection are not tested by this command.");
        result = dataMode ? dataTest(usb, &w, dataMode, efuse) : 0;
        goto done;
      }
    }
    clock_gettime(CLOCK_MONOTONIC, &now);
  } while (!interrupted && (now.tv_sec - start.tv_sec) * 1000 +
                           (now.tv_nsec - start.tv_nsec) / 1000000 < deadlineMs);
  result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_TIMEOUT;
  fprintf(stderr, "WPA%s did not complete: received=%u sent=%u state=%d\n",
          rekeyBaseline ? " pairwise rekey" : "", w.received, w.sends, w.state);
done:
  if (w.ps.sleeping && w.state == WPA_COMPLETED && !w.csaPaused && !w.bgScan.active)
    (void)staPsEnsureAwake(usb, &w, monotonicMs());
  if (w.tdls.active && w.tdls.tpkSet && !w.csaPaused && !w.bgScan.active && result != LIBUSB_ERROR_NO_DEVICE) {
    uint8_t tdBuf[256];
    size_t tdLen = tdlsBuildTeardown(&w.tdls, 26, tdBuf, sizeof(tdBuf));
    if (tdLen) (void)sendProtected(usb, &w, w.tdls.peerMac, tdBuf, tdLen);
    forced_memzero(tdBuf, sizeof(tdBuf));
  }
  tdlsClearPeer(&w.tdls);
  if (w.pmfActive && w.keySet[4] && !w.csaPaused && !w.bgScan.active) {
    uint8_t deauthRaw[26] = {0xc0}, encDeauth[4096];
    memcpy(deauthRaw + 4, ap->bssid, 6);
    memcpy(deauthRaw + 10, own, 6);
    memcpy(deauthRaw + 16, ap->bssid, 6);
    WPA_PUT_LE16(deauthRaw + 24, 3);
    size_t dn = ccmpMgmtEncrypt(&w, deauthRaw, sizeof(deauthRaw), encDeauth, 18);
    if (dn) (void)transmitFrame(usb, 0x09, encDeauth, dn);
    forced_memzero(encDeauth, sizeof(encDeauth));
  }
  forced_memzero(plain, sizeof(plain));
  forced_memzero(buffer, sizeof(buffer));
  printf("WPA session summary: received=%u sent=%u key_installs=%u pairwise_installs=%u link_beacons=%u qos_tx=%u\n",
         w.received, w.sends, w.keyInstalls, w.pairwiseInstalls, w.linkBeacons, w.qosSends);
  if (rekeyBaseline)
    printf("Pairwise request firmware report: %s; ACK alone does not prove request acceptance or rekey\n",
           rekeyAck == 1 ? "ACK" : rekeyAck == -1 ? "no ACK" : "unobserved");
  for (unsigned rate = 0; rate < COUNT(w.rxDataRates); rate++)
    if (w.rxDataRates[rate])
      printf("Authenticated RX payload: descriptor_rate=%u frames=%llu; not throughput evidence\n",
             rate, (unsigned long long)w.rxDataRates[rate]);
  printf("Authenticated RX payload widths: bw20=%llu bw40=%llu bw80=%llu\n", (unsigned long long)w.rxDataWidths[0],
         (unsigned long long)w.rxDataWidths[1], (unsigned long long)w.rxDataWidths[2]);
  if (ap->htEnabled) {
    char blockAck[480]; baSummary(&w, blockAck);
    printf("BlockAck:%s\n", blockAck);
  }
  if (ap->txReports)
    printf("Data TX reports: requested=%u acked=%u no_ack=%u unobserved=%u malformed=%u; not throughput evidence\n",
           w.txReportCount, w.txAcked, w.txNoAck,
           (unsigned)__builtin_popcountll(w.txReportPending), w.txReportMalformed);
  if (ap->htFirmware) {
    printf("Firmware RSSI feedback: reports=%u latest_estimate=%u; normalized PHY estimate, not calibrated signal strength\n",
           w.rssiReports, w.rssiValid ? w.rssiAverage >> 10 : 0);
    if (w.firmwareRateReports)
      printf("Firmware RA selection: reports=%u last_descriptor_rate=%u short_gi=%u bandwidth_code=%d (-1=unreported); not per-packet or throughput evidence\n",
             w.firmwareRateReports, w.firmwareRate, w.firmwareSgi, w.firmwareBandwidth);
    else puts("Firmware RA selection: unobserved; requested rate mask is not observed transmit rate");
  }
  phyStatsPrintSummary(&w.phyStats, jsonOutput);
  if (result == LIBUSB_ERROR_ACCESS && w.failure) result = w.failure;
  stopWpa(&w);
  eloop_destroy();
  return result;
}

static int prepareWide(libusb_device_handle *usb, const uint8_t efuse[512], const struct Beacon *ap);

static int joinTest(libusb_device_handle *usb, const uint8_t efuse[512], const struct Beacon *target,
                    const uint8_t *pmk, unsigned dataMode) {
  struct Beacon negotiated = *target, *ap = &negotiated;
  unsigned firmwareBox = 0;
  bool firmwareConnected = false;
  ap->qosEnabled = false;
  ap->htEnabled = false;
  ap->txReports = (htTest && !fwRateTest) || qosReportTest;
  ap->htTxMcs = htMcs;
  ap->htAdaptive = htAutoTest;
  ap->htFirmware = fwRateTest;
  ap->htShortGi = htSgiTest;
  if (!supportedTarget(ap)) return LIBUSB_ERROR_NOT_SUPPORTED;
  ap->open = secCfg.openMode;
  ap->wep = secCfg.wepMode;
  if (!ap->open && !ap->wep && !selectTargetSecurity(ap, &ap->selectedKeyMgmt, &ap->selectedMfp, &ap->saeH2e))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  if (secCfg.wpa1Mode) {
    if (tkipCountermeasuresBlocked(monotonicMs())) {
      fputs("TKIP countermeasures lockout active; refusing re-association for 60s\n", stderr);
      return LIBUSB_ERROR_ACCESS;
    }
    int pw = 0, gr = 0;
    if (!tkipSelectWpa1(ap, &pw, &gr) || (pw == WPA_CIPHER_TKIP && htTest))
      return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  if (secCfg.wepMode && (!wepSelectAp(ap) || htTest))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  if (ap->ht40 && !htTest) return LIBUSB_ERROR_NOT_SUPPORTED;
  unsigned htPowerCh = ap->channel;
  if (ap->ht40 && band24(ap->channel)) {
    unsigned c, s;
    if (capturePlanEx(ap->channel, 40, htSecondaryDir(ap), &c, &s)) htPowerCh = c;
  }
  int htPower = staTxPower(efuse, htPowerCh, ap->ht40 ? POWER_HT40 : POWER_HT20);
  if (ap->ht40 && ap->vht80) {
    int widePower = staTxPower(efuse, ap->channel, POWER_VHT80);
    if (widePower < htPower) htPower = widePower;
  }
  if (ap->ht40 && ap->htFirmware) {
    // Firmware may select a narrower width. One TXAGC bank must respect every width cap.
    int narrowPower = staTxPower(efuse, ap->channel, POWER_HT20);
    if (narrowPower < htPower) htPower = narrowPower;
  }
  if (htTest && (!htTarget(ap, htSgiTest) || htPower < 0))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  uint32_t edca[4];
  if (qosTest && !edcaValues(ap, edca)) return LIBUSB_ERROR_NOT_SUPPORTED;
  int cck = band24(ap->channel) ? staTxPower(efuse, ap->channel, POWER_CCK) : 0;
  int ofdm = staTxPower(efuse, ap->channel, POWER_OFDM);
  if (cck < 0 || ofdm < 0) {
    fputs("missing/invalid factory TX power; refusing transmit\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  if (ap->ht40) TRY(prepareWide(usb, efuse, ap));
  forceDfsTxNotice(ap->channel);
  uint32_t readback;
  for (unsigned rate = 0; band24(ap->channel) && rate < 4; rate++) {
    uint32_t index = ratePower(ap, rate, cck);
    TRY(writeReg(usb, 0xc20 + rate, 1, index));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != index) return LIBUSB_ERROR_IO;
  }
  if (!band24(ap->channel)) TRY(writeReg(usb, 0xc20, 4, 0));
  for (unsigned rate = 4; rate < 12; rate++) {
    uint32_t index = ratePower(ap, rate, ofdm);
    TRY(writeReg(usb, 0xc20 + rate, 1, index));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != index) return LIBUSB_ERROR_IO;
  }
  const uint8_t *own = activeOwnMac(efuse);
  if (usb) {
    phyDmInit(&activePhyDm, efuse, ap->channel, monotonicMs());
    (void)phyDmWriteTxPwrTraining(usb, ratePower(ap, 19, ofdm));
  }
  if (injection.count) {
    uint8_t prepared[4096], first[4056];
    memcpy(first, injection.frame, injection.length);
    labApplyOverrides(first, injection.length, &injectionOverrides);
    if (!injectionFrame(prepared, first, injection.length, ap->channel,
                        injection.width ? injection.width : 20, injection.rate, 4))
      return LIBUSB_ERROR_INVALID_PARAM;
    if (injection.rate >= 12) {
      int injPower = staTxPower(efuse, ap->channel, POWER_HT20);
      if (injPower < 0) return LIBUSB_ERROR_NOT_SUPPORTED;
      unsigned last = band24(ap->channel) ? 7 : 17;
      for (unsigned mcs = 0; mcs <= last; mcs++) {
        uint16_t reg = 0xc2c + mcs + (mcs > 7 ? 8 : 0);
        uint32_t index = ratePower(ap, mcs + (mcs > 7 ? 36 : 12), injPower);
        TRY(writeReg(usb, reg, 1, index));
        TRY(readReg(usb, reg, 1, &readback));
        if (readback != index) return LIBUSB_ERROR_IO;
      }
    }
  }
  TRY(writeReg(usb, 0x610, 4, WPA_GET_LE32(own)));
  TRY(writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4)));
  TRY(writeReg(usb, 0x618, 4, WPA_GET_LE32(ap->bssid)));
  TRY(writeReg(usb, 0x61c, 2, WPA_GET_LE16(ap->bssid + 4)));
  // Management only: unicast addressed to this factory MAC and broadcast beacons.
  TRY(writeReg(usb, 0x608, 4, (injectAnyAddr && injectTestMode) ? 0x90003b2fu : 0x9000208au));
  TRY(writeReg(usb, 0x6a0, 2, 0x1d02)); // Assoc response, beacon, disassoc, auth, deauth.
  TRY(readReg(usb, 0x6a0, 2, &readback));
  if (readback != 0x1d02) return LIBUSB_ERROR_IO;
  TRY(writeReg(usb, 0x6a2, 2, 0));
  TRY(writeReg(usb, 0x6a4, 2, 0));
  TRY(writeReg(usb, 0x423, 1, 0xff));
  TRY(writeReg(usb, 0x428, 2, 0x100a));
  TRY(writeReg(usb, 0x63a, 2, 0x100a));
  TRY(writeReg(usb, 0x514, 4, 0x100a100a));
  TRY(writeReg(usb, 0x51b, 1, (ap->capability & 0x400) ? 9 : 20));
  TRY(writeReg(usb, 0x42a, 2, phyTuneRetryReg())); // rtw88 default 0x3030 (48 retries); --retry-limit overrides.
  TRY(writeReg(usb, 0x508, 4, 0x005ea42b));
  TRY(writeReg(usb, 0x50c, 4, 0x0000a44f));
  TRY(writeReg(usb, 0x504, 4, 0x005ea324));
  TRY(writeReg(usb, 0x500, 4, 0x002fa226));
  TRY(writeReg(usb, 0x55c, 1, 0x50));
  TRY(writeReg(usb, 0x638, 1, 0x50));
  TRY(writeReg(usb, 0x640, 1, 0x80));
  TRY(writeReg(usb, 0x420, 1, 0x80));
  if (txReportTest || ap->txReports || pairwiseRekeyTest || injection.count) {
    // rtw88xxa initialization: report enable plus management-frame ACK reporting.
    TRY(updateReg(usb, 0x421, 1, 0x1f, 0x1f));
    TRY(readReg(usb, 0x421, 1, &readback));
    if ((readback & 0x1f) != 0x1f) return LIBUSB_ERROR_IO;
  }
  TRY(writeReg(usb, 0x460, 4, 0x03087777));
  // rtw88xxa A-MPDU length, single-MPDU aggregates, count and BAR; the MAC table sets time (0x456).
  TRY(writeReg(usb, 0x458, 4, 0xffffffff));
  TRY(updateReg(usb, 0x4c7, 1, 0x80, 0x80));
  TRY(writeReg(usb, 0x4ca, 2, 0x1f1f));
  TRY(writeReg(usb, 0x4cc, 4, 0x0201ffff));
  TRY(writeReg(usb, 0x512, 1, 0));
  TRY(updateReg(usb, 0x440, 4, 0xfffff, responseRates(ap)));
  printf("join_test channel=%u bssid=%02x:%02x:%02x:%02x:%02x:%02x CCK_index=%d OFDM_index=%d; bounded management exchange only\n",
         ap->channel, ap->bssid[0], ap->bssid[1], ap->bssid[2],
         ap->bssid[3], ap->bssid[4], ap->bssid[5], cck, ofdm);
  // 0xef left packets stuck in EXTRA RAM on this device; 0x6f permits the AP
  // exchange. Keep bit 7 clear, with data/high/beacon queues still paused.
  TRY(writeReg(usb, 0x522, 1, 0x6f));
  if (injection.count) {
    int result = 0;
    unsigned sent = 0, acknowledged = 0;
    unsigned width = injection.width ? injection.width : 20;
    bool expectAck = false;
    for (unsigned i = 0; i < injection.count && !result && !interrupted; i++) {
      uint8_t frame[4056];
      memcpy(frame, injection.frame, injection.length);
      struct LabFrameOverrides ov = injectionOverrides;
      if (ov.hasSeq && !ov.seqFixed) ov.seq = (ov.seq + i) & 0xfffu;
      labApplyOverrides(frame, injection.length, &ov);
      if (i == 0) expectAck = !(frame[4] & 1) && ((frame[0] >> 2) & 3) != 1;
      uint8_t token = expectAck ? (uint8_t)(((i % 63) + 1) << 2) : 0;
      result = injectionExchange(usb, frame, injection.length,
                                 ap->channel, width, injection.rate, token);
      if (!result) {
        sent++;
        if (token) acknowledged++;
      }
      if (!result && injection.intervalMs && i + 1 < injection.count) {
        struct timespec remaining = {.tv_sec=injection.intervalMs / 1000,
                                     .tv_nsec=(long)(injection.intervalMs % 1000) * 1000000L};
        while (nanosleep(&remaining, &remaining)) {
          if (interrupted || errno != EINTR) {
            result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_IO; break;
          }
        }
      }
    }
    if (!result && interrupted) result = LIBUSB_ERROR_INTERRUPTED;
    printf("injection summary: requested=%u sent=%u firmware_acked=%u\n",
           injection.count, sent, acknowledged);
    return afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
  }
  uint8_t saePmk[32] = {0}, cachedPmk[32] = {0}, cachedPmkid[16] = {0};
  int saePwe = 0;
  bool usedCachedPmksa = false, ftCompleted = false;
  struct FtReassocKeys ftKeys = {0};
  hasPendingSaePmkid = false;
  oweClearPending();
  ap->hasCachedPmkid = false;
  lastAssocRespIesLen = 0;
  bool ftCanRoam = ftOptIn && !ap->open && !ap->wep && ap->hasMdie &&
                   ftCacheMatchesTarget(&activeFtCache, ap->ssid, ap->ssidLength,
                                        ap->mdid, ap->selectedKeyMgmt, ap->bssid);
  if (activeFtCache.valid && !ftCanRoam &&
      (activeFtCache.ssidLen != ap->ssidLength ||
       memcmp(activeFtCache.ssid, ap->ssid, ap->ssidLength) != 0 ||
       !ap->hasMdie || memcmp(activeFtCache.mdid, ap->mdid, MOBILITY_DOMAIN_ID_LEN) != 0 ||
       activeFtCache.akm != ap->selectedKeyMgmt))
    ftCacheClear(&activeFtCache);
  int result = 0;
  if (ftCanRoam) {
    result = exchangeFtTransition(usb, ap, own, &activeFtCache, &ftKeys);
    if (result == 0) {
      ftCompleted = true;
    } else if (result == LIBUSB_ERROR_ACCESS || result == LIBUSB_ERROR_TIMEOUT ||
               result == LIBUSB_ERROR_NOT_SUPPORTED) {
      fprintf(stderr, "FT transition failed (%d); clearing transient FT state and falling back\n",
              result);
      ftCacheClearTransient(&activeFtCache);
      forced_memzero(&ftKeys, sizeof(ftKeys));
      result = 0;
    }
  }
  if (result == 0 && !ftCompleted) {
    if (!ap->open && !ap->wep && pmksaCacheLookup(ap->bssid, ap->ssid, ap->ssidLength,
                                      ap->selectedKeyMgmt, cachedPmk, cachedPmkid, monotonicMs())) {
      if (ap->selectedKeyMgmt == WPA_KEY_MGMT_PSK || ap->selectedKeyMgmt == WPA_KEY_MGMT_PSK_SHA256) {
        if (pmk && !memcmp(pmk, cachedPmk, 32)) {
          ap->hasCachedPmkid = true;
          memcpy(ap->cachedPmkid, cachedPmkid, 16);
        }
      } else {
        ap->hasCachedPmkid = true;
        memcpy(ap->cachedPmkid, cachedPmkid, 16);
        usedCachedPmksa = true;
        if (ap->selectedKeyMgmt != WPA_KEY_MGMT_OWE) {
          memcpy(saePmk, cachedPmk, 32);
          pmk = saePmk;
          printf("PASS: PMKSA cache hit; skipping full %s authentication\n",
                 ap->selectedKeyMgmt == WPA_KEY_MGMT_SAE ? "SAE" : "802.1X");
        }
      }
      forced_memzero(cachedPmk, sizeof(cachedPmk));
    }
    if (!ap->open && !ap->wep &&
        (ap->selectedKeyMgmt == WPA_KEY_MGMT_SAE || ap->selectedKeyMgmt == WPA_KEY_MGMT_FT_SAE) &&
        !usedCachedPmksa) {
      if (!secCfg.hasPassphrase) {
        result = LIBUSB_ERROR_INVALID_PARAM;
      } else {
        result = saeAuthenticate(usb, ap, own, secCfg.passphrase, saePmk, pendingSaePmkid, &saePwe);
        if (result == 0) {
          hasPendingSaePmkid = true;
          pmk = saePmk;
        }
      }
    } else {
      if (!ap->open && !ap->wep && ap->selectedKeyMgmt == WPA_KEY_MGMT_OWE && owePrepareAssocReq())
        result = LIBUSB_ERROR_OTHER;
      else
        result = exchangeManagement(usb, ap, own, false);
    }
  }
  if (result == 0) {
    if (!ftCompleted) {
      result = exchangeManagement(usb, ap, own, true);
      const uint8_t *ftKey = (ap->selectedKeyMgmt == WPA_KEY_MGMT_FT_SAE)
                               ? (pmk == saePmk ? saePmk : NULL) : pmk;
      if (result == 0 && !ap->open && !ap->wep && ap->hasMdie &&
          ftAkmSupported(ap->selectedKeyMgmt) && ftKey && lastAssocRespIesLen) {
        if (ftCacheDeriveInitial(&activeFtCache, ftKey, 32, ap->ssid, ap->ssidLength,
                                 own, ap->bssid, ap->selectedKeyMgmt,
                                 lastAssocRespIes, lastAssocRespIesLen) == 0)
          printf("PASS: 802.11r FT mobility domain cached (%s)\n",
                 ftAkmName(ap->selectedKeyMgmt));
      }
      if (result == 0 && !ap->open && !ap->wep && ap->selectedKeyMgmt == WPA_KEY_MGMT_OWE) {
        bool reusedOwe = false;
        if (!oweConsumePending(saePmk, pendingSaePmkid, &reusedOwe)) {
          result = LIBUSB_ERROR_ACCESS;
        } else {
          hasPendingSaePmkid = true;
          pmk = saePmk;
          if (reusedOwe) {
            puts("PASS: OWE PMKSA cache hit; reused cached PMK");
          } else {
            if (ap->hasCachedPmkid)
              pmksaCacheRemove(ap->bssid, ap->ssid, ap->ssidLength, WPA_KEY_MGMT_OWE,
                               ap->cachedPmkid);
            ap->hasCachedPmkid = false;
            usedCachedPmksa = false;
          }
        }
      }
    }
    if (result == 0 && qosTest) {
      if (!edcaValues(ap, edca)) result = LIBUSB_ERROR_NOT_SUPPORTED;
      else result = writeEdca(usb, ap->channel, ap->capability, edca);
      if (result == 0) {
        ap->qosEnabled = true;
        puts("PASS: WMM association parameters and EDCA readback; data TX uses QoS TID0");
      }
    }
    if (result == 0 && htTest) {
      int power = htPower;
      if (!ap->qosEnabled || power < 0) result = LIBUSB_ERROR_NOT_SUPPORTED;
      // C2C..C33 cover MCS0..7, C3C..C45 VHT MCS0..9.
      unsigned first = ap->htAdaptive || ap->htFirmware ? 0 : ap->htTxMcs;
      unsigned last = ap->vht ? 17 : ap->htAdaptive || ap->htFirmware ? 7 : ap->htTxMcs;
      for (unsigned mcs = first; result == 0 && mcs <= last; mcs++) {
        uint16_t powerRegister = 0xc2c + mcs + (mcs > 7 ? 8 : 0);
        power = ratePower(ap, mcs + (mcs > 7 ? 36 : 12), htPower);
        result = writeReg(usb, powerRegister, 1, power);
        if (result == 0) result = readReg(usb, powerRegister, 1, &readback);
        if (result == 0 && readback != (unsigned)power) result = LIBUSB_ERROR_IO;
      }
      if (result == 0 && ap->vht) { // rtw88xxa rate table 10; the MAC table leaves it empty.
        result = writeReg(usb, 0x44c, 4, 0x10);
        if (result == 0) result = writeReg(usb, 0x450, 4, ((1u << vhtRates(ap)) - 1) << 12);
      }
      if (result == 0) {
        ap->htEnabled = true;
        if (ap->htFirmware)
          printf("%s%u MCS0..%u power profile ready: top MCS index=%d readbacks verified; firmware setup pending\n",
                 ap->vht ? "VHT" : "HT", apWidth(ap), ap->vht ? 9 : 7, power);
        else
          printf("HT%u MCS%u %s GI selected: power_index=%d readback verified; no throughput claim\n",
                 ap->ht40 ? 40 : 20, ap->htTxMcs, ap->htShortGi ? "short" : "long", power);
      }
    }
    if (result == 0 && ap->htFirmware) {
      uint8_t command[8];
      if (!ap->htEnabled || !firmwareRaCommandDfs(ap->channel, apWidth(ap), ap->vht ? vhtRates(ap) : 0,
            sgiSupported(ap), dfsClientOptIn || forceDfsTx, command))
        result = LIBUSB_ERROR_NOT_SUPPORTED;
      else {
        firmwareConnected = true; // Attempt disconnect even if command consumption fails.
        // rtw88 stations set EN_BCN_FUNCTION. Without it the firmware never adapts the rate:
        // every frame starts at MCS7 and is retried down. The beacon queue stays paused.
        result = updateReg(usb, 0x550, 1, 8, 8);
        if (result == 0)
          phyTuneApplyRaLdpc(
            phyTuneTxLdpcActive(phyTuneCfg.txLdpc, ap->htEnabled, ap->vht,
                                ap->hasHt, ap->htCapabilities, ap->vhtCapabilities),
            command);
        if (result == 0) result = sendFirmwareCommand(usb, &firmwareBox, (const uint8_t[8]){1,1});
        if (result == 0) result = sendFirmwareCommand(usb, &firmwareBox, command);
      }
    }
    if (result == 0 && (ftCompleted || pmk || ap->open || ap->wep || secCfg.eapMode != EAP_MODE_NONE))
      result = wpaTest(usb, ap, own, pmk, dataMode, &firmwareBox, efuse,
                       ftCompleted ? activeFtCache.ptk.tk : NULL,
                       ftCompleted ? &ftKeys : NULL);
    if (result != 0 && usedCachedPmksa)
      pmksaCacheRemove(ap->bssid, ap->ssid, ap->ssidLength, ap->selectedKeyMgmt,
                       ap->hasCachedPmkid ? ap->cachedPmkid : NULL);
    oweClearPending();
    forced_memzero(&ftKeys, sizeof(ftKeys));
    forced_memzero(lastAssocRespIes, sizeof(lastAssocRespIes));
    lastAssocRespIesLen = 0;
    forced_memzero(saePmk, sizeof(saePmk));
    forced_memzero(pendingSaePmkid, sizeof(pendingSaePmkid));
    hasPendingSaePmkid = false;
    int disconnect = ap->selectedMfp ? 0 : sendManagement(usb, ap, own, 0xc0, 0);
    result = afterCleanup(result, disconnect);
    if (!ap->selectedMfp && disconnect == 0) {
      usleep(20000);
      puts("disconnect for this station queued; adapter will now power down");
    }
    if (firmwareConnected) {
      int cleanup = sendFirmwareCommand(usb, &firmwareBox, (const uint8_t[8]){1});
      result = afterCleanup(result, cleanup);
    }
  }
  if (result != SESSION_ROAM_REQUESTED)
    ftCacheClear(&activeFtCache);
  forced_memzero(&ftKeys, sizeof(ftKeys));
  forced_memzero(lastAssocRespIes, sizeof(lastAssocRespIes));
  lastAssocRespIesLen = 0;
  forced_memzero(saePmk, sizeof(saePmk));
  forced_memzero(pendingSaePmkid, sizeof(pendingSaePmkid));
  hasPendingSaePmkid = false;
  int pause = writeReg(usb, 0x522, 1, 0xff);
  result = afterCleanup(result, pause);
  if (result == 0 && !pmk && !ftCompleted) puts("PASS: temporary association only; WPA keys and internet are not established");
  return result;
}

static int setRadioChannelDir(libusb_device_handle *usb, const uint8_t efuse[512],
                              unsigned primary, unsigned width, int secondaryDir,
                              unsigned *l1Threshold) {
  unsigned center, subchannel;
  if (!capturePlanEx(primary, width, secondaryDir, &center, &subchannel)) return LIBUSB_ERROR_INVALID_PARAM;
  TRY(setChannel(usb, center, efuse));
  *l1Threshold = 8;
  if (width == 20) return 0;
  // Pinned rtw88xxa_post_set_bw_mode, single-path 8821A only; caller controls TX permission.
  TRY(updateReg(usb, 0x668, 2, 0x180, width == 80 ? 0x100 : 0x80));
  TRY(writeReg(usb, 0x483, 1, subchannel));
  TRY(updateReg(usb, 0x8ac, 4, 0x003003c3, width == 80 ? 0x00300202 : 0x00300201));
  TRY(updateReg(usb, 0x8c4, 4, 0x40000000, width == 80 ? 0x40000000 : 0));
  TRY(updateReg(usb, 0x8ac, 4, 0x3c, (subchannel & 15) << 2));
  TRY(updateReg(usb, 0x838, 4, 0xf0000000, (subchannel & 15) << 28));
  uint32_t indication;
  TRY(readReg(usb, 0x837, 1, &indication));
  *l1Threshold = width == 80 ? (indication & 4 ? 5 : 7) : (indication & 4 ? 6 : 8);
  TRY(updateReg(usb, 0x848, 4, 0x03c00000, *l1Threshold << 22));
  if (width == 40) TRY(updateReg(usb, 0xa00, 4, 0x10, subchannel == 1 ? 0x10 : 0));
  TRY(writeRf(usb, 0x18, 0xc00, width == 80 ? 0 : 0x400));
  usleep(10000);
  return 0;
}

#define setRadioChannel(usb, efuse, primary, width, l1Threshold) \
  setRadioChannelDir((usb), (efuse), (primary), (width), 0, (l1Threshold))

static int radioChannelReadbackDir(libusb_device_handle *usb, unsigned primary,
                                   unsigned width, int secondaryDir, unsigned l1Threshold) {
  unsigned center, expectedSubchannel;
  if (!capturePlanEx(primary, width, secondaryDir, &center, &expectedSubchannel)) return LIBUSB_ERROR_INVALID_PARAM;
  uint32_t rf, mac, subchannel, adc, sampling, l1, cca, sideband;
  TRY(readRf(usb, 0x18, &rf));
  TRY(readReg(usb, 0x668, 2, &mac));
  TRY(readReg(usb, 0x483, 1, &subchannel));
  TRY(readReg(usb, 0x8ac, 4, &adc));
  TRY(readReg(usb, 0x8c4, 4, &sampling));
  TRY(readReg(usb, 0x848, 4, &l1));
  unsigned rfWidth = width == 80 ? 0 : width == 40 ? 0x400 : 0xc00;
  unsigned macWidth = width == 80 ? 0x100 : width == 40 ? 0x80 : 0;
  unsigned adcMode = width == 80 ? 2 : width == 40 ? 1 : 0;
  if ((rf & 0xcff) != (center | rfWidth) || (mac & 0x180) != macWidth ||
      subchannel != expectedSubchannel || (adc & 0x003003c3) != (0x00300200 | adcMode) ||
      (sampling & 0x40000000) != (width == 80 ? 0x40000000u : 0) ||
      (l1 & 0x03c00000) != l1Threshold << 22) goto mismatch;
  if (width != 20) {
    TRY(readReg(usb, 0x838, 4, &cca));
    if ((adc & 0x3c) != (expectedSubchannel & 15) << 2 ||
        (cca >> 28) != (expectedSubchannel & 15)) goto mismatch;
  }
  if (width == 40) {
    TRY(readReg(usb, 0xa00, 4, &sideband));
    if ((sideband & 0x10) != (expectedSubchannel == 1 ? 0x10u : 0)) goto mismatch;
  }
  return 0;
mismatch:
  fputs("radio channel/bandwidth readback mismatch; aborting\n", stderr);
  return LIBUSB_ERROR_IO;
}

#define radioChannelReadback(usb, primary, width, l1Threshold) \
  radioChannelReadbackDir((usb), (primary), (width), 0, (l1Threshold))

// Program 2.4/5 GHz TXAGC rate registers for the active STA channel using staTxPower.
static int programStaTxPower(libusb_device_handle *usb, const uint8_t efuse[512],
                             const struct Beacon *ap, unsigned channel, unsigned width) {
  unsigned htPowerCh = channel, center = channel, side = 0;
  if (width == 40 && band24(channel) && capturePlanEx(channel, 40, htSecondaryDir(ap), &center, &side))
    htPowerCh = center;
  int cck = band24(channel) ? staTxPower(efuse, channel, POWER_CCK) : 0;
  int ofdm = staTxPower(efuse, channel, POWER_OFDM);
  int ht = staTxPower(efuse, htPowerCh, width >= 40 ? POWER_HT40 : POWER_HT20);
  int narrow = staTxPower(efuse, channel, POWER_HT20);
  int vht = width == 80 ? staTxPower(efuse, channel, POWER_VHT80) : ht;
  if (cck < 0 || ofdm < 0 || ht < 0 || narrow < 0 || vht < 0) return LIBUSB_ERROR_NOT_SUPPORTED;
  struct Beacon profile = {.channel=(uint8_t)channel, .ht40=width >= 40,
                           .vht=width >= 40 && !band24(channel), .vht80=width == 80,
                           .hasCountryMaxPower=ap->hasCountryMaxPower,
                           .countryMaxPowerDbm=ap->countryMaxPowerDbm,
                           .hasPowerConstraint=ap->hasPowerConstraint,
                           .powerConstraintDb=ap->powerConstraintDb};
  if (width == 40) profile.htOperation[1] = side ? (side == 2 ? 5 : 7) : ap->htOperation[1];
  if (width == 80 && vht < ht) ht = vht;
  if (width >= 40 && ap->htFirmware && narrow < ht) ht = narrow;
  if (width == 80 && ap->htFirmware) vht = ht;
  uint32_t readback;
  for (unsigned rate = 0; band24(channel) && rate < 4; rate++) {
    uint32_t idx = (uint32_t)ratePower(&profile, rate, cck);
    TRY(writeReg(usb, 0xc20 + rate, 1, idx));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  if (!band24(channel)) TRY(writeReg(usb, 0xc20, 4, 0));
  for (unsigned rate = 4; rate < 12; rate++) {
    uint32_t idx = (uint32_t)ratePower(&profile, rate, ofdm);
    TRY(writeReg(usb, 0xc20 + rate, 1, idx));
    TRY(readReg(usb, 0xc20 + rate, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  for (unsigned mcs = 0; mcs < 8; mcs++) {
    uint32_t idx = (uint32_t)ratePower(&profile, 12 + mcs, ht);
    TRY(writeReg(usb, 0xc2c + mcs, 1, idx));
    TRY(readReg(usb, 0xc2c + mcs, 1, &readback));
    if (readback != idx) return LIBUSB_ERROR_IO;
  }
  if (!band24(channel) && (ap->vht || width == 80)) {
    for (unsigned mcs = 0; mcs < 10; mcs++) {
      uint32_t idx = (uint32_t)ratePower(&profile, 44 + mcs, vht);
      TRY(writeReg(usb, 0xc3c + mcs, 1, idx));
      TRY(readReg(usb, 0xc3c + mcs, 1, &readback));
      if (readback != idx) return LIBUSB_ERROR_IO;
    }
    if (ap->vht) {
      unsigned rates = vhtRates(ap);
      TRY(writeReg(usb, 0x44c, 4, 0x10));
      TRY(writeReg(usb, 0x450, 4, rates ? (((1u << rates) - 1) << 12) : 0x003ff000u));
    }
  }
  TRY(phyDmWriteTxPwrTraining(usb, ratePower(&profile, 19, narrow)));
  return 0;
}

// Execute CSA quiet pause (mode=1) and due channel switches, re-verifying regulatory rules,
// channel plan, TX power, and radio readback before allowing TX to resume.
static int serviceStaCsa(libusb_device_handle *usb, const uint8_t efuse[512],
                         struct WpaSession *w, uint64_t now) {
  if (interrupted || !efuse || !w || !w->ap) return 0;
  if (w->dfsBeaconWait && (w->dfsBeaconReady || forceDfsTx)) {
    int resume = writeReg(usb, 0x522, 1, w->csaOldPaused);
    if (resume < 0) return resume;
    w->csaPaused = false;
    w->dfsBeaconWait = false;
    w->dfsBeaconReady = false;
  }
  if (staCsaExpired(&w->csa, now)) {
    w->csa.pending = false;
    if (w->csaPaused) {
      int resume = writeReg(usb, 0x522, 1, w->csaOldPaused);
      if (resume == 0) w->csaPaused = false;
      return resume;
    }
    return 0;
  }
  if (!w->csa.pending) return 0;
  uint8_t target = w->csa.targetChannel;
  if (!staCsaChannelAllowed(w->ap->channel, target) || !stationTxChannel(target)) {
  abort_csa:
    w->csa.pending = false;
    w->csaPaused = true;
    int paused = writeReg(usb, 0x522, 1, 0xff);
    w->failure = SESSION_LINK_LOST;
    if (w->sm) wpa_sm_notify_disassoc(w->sm);
    wpaState(w, WPA_DISCONNECTED);
    return afterCleanup(LIBUSB_ERROR_NOT_SUPPORTED, paused);
  }
  // mode=1 (quiet): pause TX queues immediately during countdown, not only at switch time.
  if (staCsaQuiet(&w->csa) && !w->csaPaused) {
    uint32_t oldPaused = 0x6b, confirmPaused = 0;
    TRY(readReg(usb, 0x522, 1, &oldPaused));
    TRY(writeReg(usb, 0x522, 1, 0xff));
    TRY(readReg(usb, 0x522, 1, &confirmPaused));
    if (confirmPaused != 0xff) return LIBUSB_ERROR_IO;
    w->csaOldPaused = oldPaused;
    w->csaPaused = true;
  }
  if (!staCsaDue(&w->csa, now)) return 0;
  if (target == w->ap->channel) {
    w->csa.pending = false;
    if (w->csaPaused) {
      int resume = writeReg(usb, 0x522, 1, w->csaOldPaused);
      if (resume == 0) w->csaPaused = false;
      return resume;
    }
    return 0;
  }
  unsigned width = apWidth(w->ap);
  int secDir = htSecondaryDir(w->ap);
  unsigned center, side;
  struct Beacon targetAp = *w->ap;
  targetAp.channel = target;
  targetAp.htOperation[0] = target;
  if (!capturePlanEx(target, width, secDir, &center, &side) ||
      (width >= 40 && !htTarget(&targetAp, w->ap->htShortGi))) {
    // Fall back to 20 MHz on the new primary channel if 40/80 geometry or caps don't fit.
    if (!capturePlanEx(target, 20, 0, &center, &side)) goto abort_csa;
    width = 20; secDir = 0;
    targetAp.ht40 = targetAp.vht = targetAp.vht80 = false;
    targetAp.htOperation[1] &= (uint8_t)~7u;
  }
  unsigned htPowerCh = target;
  if (width == 40 && band24(target)) htPowerCh = center;
  if ((band24(target) && staTxPower(efuse, target, POWER_CCK) < 0) ||
      staTxPower(efuse, target, POWER_OFDM) < 0 ||
      staTxPower(efuse, htPowerCh, width >= 40 ? POWER_HT40 : POWER_HT20) < 0 ||
      staTxPower(efuse, target, POWER_HT20) < 0 ||
      (width == 80 && staTxPower(efuse, target, POWER_VHT80) < 0))
    goto abort_csa;
  if (!w->csaPaused) {
    uint32_t oldPaused = 0x6b, confirmPaused = 0;
    TRY(readReg(usb, 0x522, 1, &oldPaused));
    TRY(writeReg(usb, 0x522, 1, 0xff));
    TRY(readReg(usb, 0x522, 1, &confirmPaused));
    if (confirmPaused != 0xff) return LIBUSB_ERROR_IO;
    w->csaOldPaused = oldPaused;
    w->csaPaused = true;
  }
  unsigned threshold = 8;
  int result = setRadioChannelDir(usb, efuse, target, width, secDir, &threshold);
  if (result == 0) {
    // measureIq pauses queues and does not restore 0x522; keep them paused until power/EDCA finish.
    result = calibrateChannelRadio(usb, center, width);
  }
  if (result == 0) result = radioChannelReadbackDir(usb, target, width, secDir, threshold);
  if (result == 0) result = programStaTxPower(usb, efuse, &targetAp, target, width);
  if (result == 0 && targetAp.qosEnabled) {
    uint32_t edca[4];
    struct Beacon active = targetAp;
    active.capability = w->activeCapability;
    memcpy(active.wmmAc, w->activeWmmAc, sizeof(active.wmmAc));
    result = edcaValues(&active, edca) ? writeEdca(usb, target, active.capability, edca)
                                      : LIBUSB_ERROR_NOT_SUPPORTED;
  }
  if (result == 0 && targetAp.htFirmware && w->firmwareBox) {
    uint8_t command[8];
    if (!firmwareRaCommandDfs(target, width, targetAp.vht ? vhtRates(&targetAp) : 0,
                              sgiSupported(&targetAp), dfsClientOptIn || forceDfsTx, command)) result = LIBUSB_ERROR_NOT_SUPPORTED;
    else {
      phyTuneApplyRaLdpc(
        phyTuneTxLdpcActive(phyTuneCfg.txLdpc, targetAp.htEnabled, targetAp.vht,
                            targetAp.hasHt, targetAp.htCapabilities, targetAp.vhtCapabilities),
        command);
      result = sendFirmwareCommand(usb, w->firmwareBox, command);
    }
  }
  if (result < 0) {
    // Keep 0x522=0xff (w->csaPaused stays true) when retune or readback fails.
    w->csa.pending = false;
    return result;
  }
  if (managedChannel(target) && !forceDfsTx) {
    result = writeReg(usb, 0x522, 1, w->csaOldPaused);
    if (result < 0) { w->csa.pending = false; return result; }
    w->csaPaused = false;
    w->dfsBeaconWait = false;
    w->dfsBeaconReady = false;
  } else if (!forceDfsTx) {
    // Listen-before-talk: keep TX paused on DFS target until a valid AP beacon is heard there.
    w->csaPaused = true;
    w->dfsBeaconWait = true;
    w->dfsBeaconReady = false;
  } else {
    result = writeReg(usb, 0x522, 1, w->csaOldPaused);
    if (result < 0) { w->csa.pending = false; return result; }
    w->csaPaused = false;
    w->dfsBeaconWait = false;
    w->dfsBeaconReady = false;
  }
  // w->ap points to joinTest's mutable stack `negotiated` Beacon (verified caller).
  struct Beacon *mutableAp = (struct Beacon *)(uintptr_t)w->ap;
  *mutableAp = targetAp;
  unsigned previousEvents = w->csa.events;
  w->csa = (struct StaCsa){0};
  w->csa.events = previousEvents + 1;
  w->lastLinkMs = now;
  w->activeProtection = mutableAp->htOperation[2] & 3;
  if (jsonOutput) printf("{\"type\":\"csa_switch\",\"channel\":%u,\"width\":%u}\n", target, width);
  else printf("CSA switched channel=%u width=%u\n", target, width);
  return 0;
}

#define T2U_PS_DEFRAG_RADIO
#include "t2u_ps_defrag.h"

static int prepareWide(libusb_device_handle *usb, const uint8_t efuse[512], const struct Beacon *ap) {
  unsigned center, subchannel, threshold;
  unsigned width = apWidth(ap);
  int secDir = htSecondaryDir(ap);
  if (!ap->ht40 || !htTarget(ap, ap->htShortGi) ||
      !capturePlanEx(ap->channel, width, secDir, &center, &subchannel) ||
      staTxPower(efuse, band24(ap->channel) ? center : ap->channel, POWER_HT40) < 0 ||
      (ap->vht80 && staTxPower(efuse, ap->channel, POWER_VHT80) < 0))
    return LIBUSB_ERROR_NOT_SUPPORTED;
  TRY(writeReg(usb, 0x522, 1, 0xff));
  uint32_t paused;
  TRY(readReg(usb, 0x522, 1, &paused));
  if (paused != 0xff) return LIBUSB_ERROR_IO;
  TRY(setRadioChannelDir(usb, efuse, ap->channel, width, secDir, &threshold));
  TRY(calibrateChannelRadio(usb, center, width));
  TRY(radioChannelReadbackDir(usb, ap->channel, width, secDir, threshold));
  TRY(readReg(usb, 0x522, 1, &paused));
  return paused == 0xff ? 0 : LIBUSB_ERROR_IO;
}

static int monitorReadback(libusb_device_handle *usb, const struct Monitor *m) {
  uint32_t control, paused, receive, security;
  TRY(readReg(usb, 0x100, 4, &control));
  TRY(readReg(usb, 0x522, 1, &paused));
  TRY(readReg(usb, 0x608, 4, &receive));
  TRY(readReg(usb, 0x680, 2, &security));
  if ((control & 0x300c0) != 0xc0 || paused != 0xff ||
      receive != 0x90003b2f || (security & 0x0c)) {
    fputs("monitor receive-only state changed; aborting\n", stderr);
    return LIBUSB_ERROR_IO;
  }
  return radioChannelReadbackDir(usb, m->channel, m->width, m->secondaryDir, m->l1Threshold);
}

// Non-aborting RX DMA / FIFO read-only counter snapshot. Never fails monitor on
// counter-read hiccups; counts read failures into usbErrors. Registers:
// 0x0284 REG_RXPKT_NUM, 0x0288 REG_RXDMA_STATUS, 0x00bc HISR1 (bit8 RXFOVW is
// sticky interrupt status on PCI/SDIO; on USB we only report its raw read value
// and never write-clear it).
static void monitorReadLossCounters(libusb_device_handle *usb, struct Monitor *m) {
  uint32_t v;
  if (!readReg(usb, 0x0284, 4, &v)) { m->rxPktNum = v; m->rxDmaRxNum = v & 0xffffu; }
  else m->usbErrors++;
  if (!readReg(usb, 0x0288, 4, &v)) m->rxDmaStatus = v;
  else m->usbErrors++;
  if (!readReg(usb, 0x00bc, 4, &v)) m->rxFovwCount += (v >> 8) & 1u;
  else m->usbErrors++;
}

static void monitorPrintSummary(const struct Monitor *m, uint64_t frames, uint64_t malformed,
                                uint64_t events, uint64_t hops, uint64_t durationMs) {
  printf("monitor summary: received=%llu saved=%llu management=%llu control=%llu data=%llu "
         "other=%llu bad_fcs=%llu malformed=%llu firmware_events=%llu hops=%llu\n",
         (unsigned long long)frames, (unsigned long long)m->saved,
         (unsigned long long)m->types[0], (unsigned long long)m->types[1],
         (unsigned long long)m->types[2], (unsigned long long)m->types[3],
         (unsigned long long)m->badFcs, (unsigned long long)malformed, (unsigned long long)events,
         (unsigned long long)hops);
  printf("captured valid payload data, RX descriptor reports: bw20=%llu bw40=%llu bw80=%llu "
         "legacy=%llu HT=%llu VHT=%llu; not measured throughput\n",
         (unsigned long long)m->dataWidths[0], (unsigned long long)m->dataWidths[1],
         (unsigned long long)m->dataWidths[2], (unsigned long long)m->dataRates[0],
         (unsigned long long)m->dataRates[1], (unsigned long long)m->dataRates[2]);
  printf("monitor loss/clock accounting: saved=%llu filtered=%llu unencodable=%llu "
         "(received=%llu = saved+filtered+unencodable) malformed_bytes=%llu "
         "usb_bytes=%llu usb_reads=%llu usb_timeouts=%llu usb_errors=%llu usb_overflows=%llu "
         "rx_dma_status=0x%08x rx_pkt_num=%u rx_fovw_observations=%llu "
         "tsft_wraps=%llu tsf_last=%llu tsf_pcap_time=%s rssi_offset_dbm=%d "
         "rssi_source=%s reorder_held=0 reorder_dropped=0\n",
         (unsigned long long)m->saved, (unsigned long long)m->filtered,
         (unsigned long long)m->unencodable, (unsigned long long)frames,
         (unsigned long long)m->malformedBytes, (unsigned long long)m->usbBytes,
         (unsigned long long)m->usbReads, (unsigned long long)m->usbTimeouts,
         (unsigned long long)m->usbErrors, (unsigned long long)m->usbOverflows,
         m->rxDmaStatus, m->rxDmaRxNum, (unsigned long long)m->rxFovwCount,
         (unsigned long long)m->tsfClock.wraps, (unsigned long long)m->tsfClock.tsft,
         m->tsfTime ? "tsf" : "host", rssiOffsetDbm, rssiOffsetDbm ? "user_calibrated" : "chip_estimate");
  if (jsonOutput) {
    printf("{\"type\":\"monitor_summary\",\"received\":%llu,\"saved\":%llu,\"filtered\":%llu,"
           "\"unencodable\":%llu,\"management\":%llu,\"control\":%llu,\"data\":%llu,\"other\":%llu,"
           "\"bw20\":%llu,\"bw40\":%llu,\"bw80\":%llu,\"legacy\":%llu,\"ht\":%llu,\"vht\":%llu,"
           "\"hops\":%llu,\"malformed\":%llu,\"malformed_bytes\":%llu,"
           "\"firmware_events\":%llu,\"bad_fcs\":%llu,\"usb_bytes\":%llu,\"usb_reads\":%llu,"
           "\"usb_timeouts\":%llu,\"usb_errors\":%llu,\"usb_overflows\":%llu,"
           "\"rx_dma_status\":%u,\"rx_pkt_num\":%u,\"rx_fovw_observations\":%llu,"
           "\"tsf_wraps\":%llu,\"tsft_us\":%llu,"
           "\"tsf_pcap_time\":%s,\"rssi_offset_dbm\":%d,\"rssi_source\":\"%s\",\"duration_ms\":%llu}\n",
           (unsigned long long)frames, (unsigned long long)m->saved,
           (unsigned long long)m->filtered, (unsigned long long)m->unencodable,
           (unsigned long long)m->types[0], (unsigned long long)m->types[1],
           (unsigned long long)m->types[2], (unsigned long long)m->types[3],
           (unsigned long long)m->dataWidths[0], (unsigned long long)m->dataWidths[1],
           (unsigned long long)m->dataWidths[2], (unsigned long long)m->dataRates[0],
           (unsigned long long)m->dataRates[1], (unsigned long long)m->dataRates[2],
           (unsigned long long)hops, (unsigned long long)malformed,
           (unsigned long long)m->malformedBytes, (unsigned long long)events,
           (unsigned long long)m->badFcs, (unsigned long long)m->usbBytes,
           (unsigned long long)m->usbReads, (unsigned long long)m->usbTimeouts,
           (unsigned long long)m->usbErrors, (unsigned long long)m->usbOverflows,
           m->rxDmaStatus, m->rxDmaRxNum, (unsigned long long)m->rxFovwCount,
           (unsigned long long)m->tsfClock.wraps, (unsigned long long)m->tsfClock.tsft,
           m->tsfTime ? "true" : "false", rssiOffsetDbm,
           rssiOffsetDbm ? "user_calibrated" : "chip_estimate", (unsigned long long)durationMs);
  }
}

// Read-only channel survey snapshots: pure read-only register reads and unsigned 16-bit wrap deltas
// (no CCA control writes or counter-reset toggles in survey). Noise proxy uses BB IGI (0x0c50).
static int surveySnapshot(libusb_device_handle *usb, struct SurveySample *out) {
  uint32_t rxpsel = 0, ofdmFa = 0, cckFa = 0, ccaOfdm = 0, ccaCck = 0, igi = 0;
  TRY(readReg(usb, 0x0808, 4, &rxpsel));
  TRY(readReg(usb, 0x0f48, 2, &ofdmFa)); // REG_FA_OFDM
  out->cckEnable = (rxpsel & (1u << 28)) != 0;
  if (out->cckEnable) TRY(readReg(usb, 0x0a5c, 2, &cckFa)); // REG_FA_CCK
  TRY(readReg(usb, 0x0f08, 4, &ccaOfdm)); // REG_CCA_OFDM: high word is OFDM CCA count (rtw88xxa.c:1720).
  if (out->cckEnable) TRY(readReg(usb, 0x0fcc, 4, &ccaCck)); // REG_CCA_CCK: low word (rtw88xxa.c:1724).
  TRY(readReg(usb, 0x0c50, 1, &igi));
  out->ofdmFa = (uint16_t)ofdmFa; out->cckFa = (uint16_t)cckFa;
  out->ofdmCca = (uint16_t)(ccaOfdm >> 16); out->cckCca = (uint16_t)(ccaCck & 0xffffu);
  out->igi = (uint8_t)(igi & 0x7f);
  return 0;
}

static int surveyRadio(libusb_device_handle *usb, const uint8_t efuse[512], struct Monitor *m) {
  TRY(writeReg(usb, 0x522, 1, 0xff)); // Pause all TX queues for the whole survey.
  TRY(updateReg(usb, 0x100, 4, 0x30040, 0x40)); // No-link role, shared MAC RX engine enabled.
  TRY(updateReg(usb, 0x680, 2, 0x0c, 0)); // No hardware crypto/IV stripping.
  unsigned firstCenter = 0, firstSub = 0;
  if (!capturePlanEx(m->channel, m->width, m->secondaryDir, &firstCenter, &firstSub))
    return LIBUSB_ERROR_INVALID_PARAM;
  // Passive read-only survey: never invoke calibrateRadio() (IQK emits internal tones
  // and refuses DFS/ch14/non-center channels).
  TRY(setRadioChannelDir(usb, efuse, m->channel, m->width, m->secondaryDir, &m->l1Threshold));
  TRY(writeReg(usb, 0x608, 4, 0x90003b2f)); // Raw all-type RX + PHY/FCS (passive beacons/frames).
  TRY(writeReg(usb, 0x6a0, 2, 0xffff));
  TRY(writeReg(usb, 0x6a2, 2, 0xffff));
  TRY(writeReg(usb, 0x6a4, 2, 0xffff));
  TRY(aggregateRx(usb));
  TRY(monitorReadback(usb, m));
  uint64_t start = monotonicMs();
  if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
  unsigned hopTotal = m->hopCount ? m->hopCount : 1;
  if (m->seconds)
    printf("survey started: channels=%u width=%u duration=%us dwell_ms=500; no-link mode, all TX queues paused\n",
           hopTotal, m->width, m->seconds);
  else
    printf("survey started: channels=%u width=%u duration=unlimited dwell_ms=500; no-link mode, all TX queues paused\n",
           hopTotal, m->width);
  int result = rxStart(usb);
  if (result) return result;
  unsigned hopIndex = 0;
  uint64_t dwellStart = monotonicMs(), channelFrames = 0, signalSum = 0;
  if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; goto stop; }
  unsigned signalCount = 0;
  struct SurveySample s0 = {0};
  bool haveSnapshot = surveySnapshot(usb, &s0) == 0;
  uint8_t *buffer = NULL;
  while (result == 0) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (interrupted || (m->seconds && now - start >= (uint64_t)m->seconds * 1000)) break;
    if (now >= dwellStart && now - dwellStart >= 500) {
      struct SurveySample s1 = {0};
      if (surveySnapshot(usb, &s1) != 0) { result = LIBUSB_ERROR_IO; break; }
      if (monitorReadback(usb, m)) { result = LIBUSB_ERROR_IO; break; }
      unsigned busyPct = 0, dwellMs = (unsigned)(now - dwellStart);
      uint32_t faDelta = 0, ccaDelta = 0;
      int rssiDbm = 0, noiseDbm = -100;
      bool hasRssi = false;
      double faRate = 0;
      if (haveSnapshot)
        surveyCompute(&s0, &s1, dwellMs, signalSum, signalCount, rssiOffsetDbm,
                      &busyPct, &faDelta, &ccaDelta, &rssiDbm, &hasRssi, &noiseDbm, &faRate);
      unsigned ch = m->hopCount ? m->hopChannels[hopIndex] : m->channel;
      if (hasRssi)
        printf("survey channel=%u dwell_ms=%u busy_pct=%u busy_source=cca_proxy fa=%u fa_per_s=%.1f "
               "cca=%u rssi_dbm=%d rssi_source=%s noise_dbm=%d noise_source=igi_proxy frames=%llu\n",
               ch, dwellMs, busyPct, faDelta, faRate, ccaDelta, rssiDbm,
               rssiOffsetDbm ? "user_calibrated" : "chip_estimate", noiseDbm,
               (unsigned long long)channelFrames);
      else
        printf("survey channel=%u dwell_ms=%u busy_pct=%u busy_source=cca_proxy fa=%u fa_per_s=%.1f "
               "cca=%u rssi_dbm=none rssi_source=none noise_dbm=%d noise_source=igi_proxy frames=%llu\n",
               ch, dwellMs, busyPct, faDelta, faRate, ccaDelta, noiseDbm,
               (unsigned long long)channelFrames);
      if (jsonOutput) {
        if (hasRssi)
          printf("{\"type\":\"survey\",\"channel\":%u,\"width\":%u,\"dwell_ms\":%u,\"busy_pct\":%u,"
                 "\"busy_source\":\"cca_proxy\",\"fa\":%u,\"fa_rate_per_s\":%.1f,\"cca\":%u,"
                 "\"rssi_dbm\":%d,\"rssi_source\":\"%s\",\"noise_dbm\":%d,"
                 "\"noise_source\":\"igi_proxy\",\"frames\":%llu}\n",
                 ch, m->width, dwellMs, busyPct, faDelta, faRate, ccaDelta, rssiDbm,
                 rssiOffsetDbm ? "user_calibrated" : "chip_estimate", noiseDbm,
                 (unsigned long long)channelFrames);
        else
          printf("{\"type\":\"survey\",\"channel\":%u,\"width\":%u,\"dwell_ms\":%u,\"busy_pct\":%u,"
                 "\"busy_source\":\"cca_proxy\",\"fa\":%u,\"fa_rate_per_s\":%.1f,\"cca\":%u,"
                 "\"rssi_dbm\":null,\"rssi_source\":\"none\",\"noise_dbm\":%d,"
                 "\"noise_source\":\"igi_proxy\",\"frames\":%llu}\n",
                 ch, m->width, dwellMs, busyPct, faDelta, faRate, ccaDelta, noiseDbm,
                 (unsigned long long)channelFrames);
      }
      fflush(stdout);
      channelFrames = 0; signalSum = 0; signalCount = 0;
      if (hopTotal > 1) {
        hopIndex = (hopIndex + 1) % hopTotal;
        unsigned nextCh = m->hopChannels[hopIndex], nextCenter = 0, nextSub = 0;
        if (!capturePlanEx(nextCh, m->width, m->secondaryDir, &nextCenter, &nextSub)) {
          result = LIBUSB_ERROR_INVALID_PARAM; break;
        }
        if (setRadioChannelDir(usb, efuse, nextCh, m->width, m->secondaryDir, &m->l1Threshold) < 0) {
          result = LIBUSB_ERROR_IO; break;
        }
        m->channel = nextCh; m->center = nextCenter; m->subchannel = nextSub;
        // Take a fresh baseline after retuning so transition counts and cckEnable stay isolated.
        haveSnapshot = surveySnapshot(usb, &s0) == 0;
        dwellStart = monotonicMs();
        if (dwellStart == UINT64_MAX) { result = LIBUSB_ERROR_IO; break; }
      } else {
        s0 = s1; haveSnapshot = true; dwellStart = now;
      }
      continue;
    }
    int received = 0;
    result = rxRead(usb, &buffer, &received, -1, -1, 50);
    if (result == LIBUSB_ERROR_TIMEOUT) {
      m->usbTimeouts++;
      result = 0;
    } else if (result < 0) {
      m->usbErrors++;
      break;
    }
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    for (size_t offset = 0; offset + 24 <= (size_t)received;) {
      struct RxRecord rx;
      if (decodeRx(buffer + offset, (size_t)received - offset, &rx)) break;
      offset += rx.consumed;
      if (rx.c2h) continue;
      channelFrames++;
      if (rx.hasSignal) {
        int dbm = rx.signalDbm < -110 ? -110 : rx.signalDbm > 17 ? 17 : rx.signalDbm;
        signalSum += (uint64_t)(dbm + 120);
        signalCount++;
      }
    }
  }
stop:
  result = afterCleanup(result, rxStop());
  if (result == 0) result = monitorReadback(usb, m);
  if (result == 0 && interrupted) result = LIBUSB_ERROR_INTERRUPTED;
  return result;
}

static int monitorRadio(libusb_device_handle *usb, const uint8_t efuse[512], struct Monitor *m) {
  if (m->survey) return surveyRadio(usb, efuse, m);
  TRY(writeReg(usb, 0x522, 1, 0xff));
  // Clearing MACTXEN also stopped reception (0 frames vs 7147 with only that
  // bit restored). Keep the shared engine enabled, no-link role and paused
  // queues. transmitFrame separately forbids software packet transmission.
  TRY(updateReg(usb, 0x100, 4, 0x30040, 0x40)); // No-link role; shared MAC engine enabled.
  TRY(updateReg(usb, 0x680, 2, 0x0c, 0)); // No hardware cryptography/IV stripping.
  TRY(setRadioChannelDir(usb, efuse, m->channel, m->width, m->secondaryDir, &m->l1Threshold));
  TRY(writeReg(usb, 0x608, 4, 0x90003b2f)); // Raw all-type reception + PHY/FCS, incl. bad FCS.
  TRY(writeReg(usb, 0x6a0, 2, 0xffff));
  TRY(writeReg(usb, 0x6a2, 2, 0xffff));
  TRY(writeReg(usb, 0x6a4, 2, 0xffff));
  TRY(aggregateRx(usb));
  TRY(monitorReadback(usb, m));
  if (m->seconds)
    printf("monitor started: channel=%u center=%u width=%uMHz hop_channels=%u hop_ms=%u duration=%us; no-link mode, all TX queues paused\n",
           m->channel, m->center, m->width, m->hopCount ? m->hopCount : 1, m->hopMs, m->seconds);
  else
    printf("monitor started: channel=%u center=%u width=%uMHz hop_channels=%u hop_ms=%u duration=unlimited; no-link mode, all TX queues paused\n",
           m->channel, m->center, m->width, m->hopCount ? m->hopCount : 1, m->hopMs);
  uint64_t start = monotonicMs(), lastHop = start;
  if (start == UINT64_MAX) return LIBUSB_ERROR_IO;
  if (usb) phyDmInit(&activePhyDm, efuse, m->channel, start);
  uint8_t *buffer = NULL;
  uint64_t frames = 0, malformed = 0, events = 0, hops = 0;
  unsigned checkedSecond = 0, hopIndex = 0;
  int result = rxStart(usb);
  while (result == 0) {
    uint64_t now = monotonicMs();
    if (now == UINT64_MAX || now < start) { result = LIBUSB_ERROR_IO; break; }
    if (usb) (void)phyDmTick(usb, &activePhyDm, m->channel, false, 0, false, now);
    uint64_t elapsed = now - start;
    if (interrupted || (m->seconds && elapsed >= (uint64_t)m->seconds * 1000)) break;
    if (captureHealth(m)) { result = LIBUSB_ERROR_IO; break; }
    if (m->hopCount > 1 && m->hopMs && now - lastHop >= m->hopMs) {
      hopIndex = (hopIndex + 1) % m->hopCount;
      unsigned nextCh = m->hopChannels[hopIndex], nextCenter = 0, nextSub = 0;
      if (!capturePlanEx(nextCh, m->width, m->secondaryDir, &nextCenter, &nextSub)) {
        result = LIBUSB_ERROR_INVALID_PARAM; break;
      }
      result = setRadioChannelDir(usb, efuse, nextCh, m->width, m->secondaryDir, &m->l1Threshold);
      if (result < 0) break;
      m->channel = nextCh; m->center = nextCenter; m->subchannel = nextSub;
      hops++; lastHop = monotonicMs();
    }
    if ((unsigned)(elapsed / 1000) > checkedSecond) {
      result = monitorReadback(usb, m);
      if (result < 0) break;
      monitorReadLossCounters(usb, m);
      if (pcap_dump_flush(m->dumper) < 0) { result = LIBUSB_ERROR_IO; break; }
      checkedSecond = (unsigned)(elapsed / 1000);
    }
    int waitMs = 100;
    if (m->hopCount > 1 && m->hopMs) {
      uint64_t spent = now - lastHop;
      if (spent < m->hopMs && m->hopMs - spent < (uint64_t)waitMs) waitMs = (int)(m->hopMs - spent);
    }
    int received = 0;
    result = rxRead(usb, &buffer, &received, -1, -1, waitMs);
    if (result == LIBUSB_ERROR_TIMEOUT) {
      m->usbTimeouts++;
      result = 0;
    } else if (result < 0) {
      m->usbErrors++;
      break;
    }
    if (received < 0 || received > RX_BYTES) { result = LIBUSB_ERROR_IO; break; }
    if (monitorAccountBuffer(m, buffer, received, true, &frames, &malformed, &events)) {
      result = LIBUSB_ERROR_IO;
      break;
    }
  }
  result = afterCleanup(result, rxStop());
  if (result == 0) result = monitorReadback(usb, m);
  if (result == 0) monitorReadLossCounters(usb, m);
  if (result == 0 && interrupted) result = LIBUSB_ERROR_INTERRUPTED;
  if (!monLossIdentityHolds(frames, m->saved, m->filtered, m->unencodable)) {
    fprintf(stderr, "capture accounting mismatch: frames=%llu saved=%llu filtered=%llu unencodable=%llu\n",
            (unsigned long long)frames, (unsigned long long)m->saved,
            (unsigned long long)m->filtered, (unsigned long long)m->unencodable);
    if (result == 0) result = LIBUSB_ERROR_IO;
  }
  uint64_t endMs = monotonicMs();
  monitorPrintSummary(m, frames, malformed, events, hops,
                      endMs != UINT64_MAX && endMs >= start ? endMs - start : 0);
  return result;
}

#include "t2u_mon_tx.h"
static struct MonTxConfig monTxConfig;

static int injectRadio(libusb_device_handle *usb, const uint8_t efuse[512], unsigned channel) {
  unsigned width = injection.width ? injection.width : 20, center, subchannel, threshold;
  uint8_t prepared[4096], first[4056];
  memcpy(first, injection.frame, injection.length);
  labApplyOverrides(first, injection.length, &injectionOverrides);
  if (monitorOnly || !capturePlanEx(channel, width, injection.secondaryDir, &center, &subchannel) ||
      !injectionFrame(prepared, first, injection.length, channel, width, injection.rate, 0))
    return LIBUSB_ERROR_INVALID_PARAM;
  TRY(writeReg(usb, 0x522, 1, 0xff));
  TRY(setRadioChannelDir(usb, efuse, channel, width, injection.secondaryDir, &threshold));
  TRY(calibrateChannelRadio(usb, center, width));
  TRY(radioChannelReadbackDir(usb, channel, width, injection.secondaryDir, threshold));
  TRY(programChannelTxPower(usb, efuse, channel, width, injection.secondaryDir));
  forceDfsTxNotice(channel);
  uint32_t readback;
  const uint8_t *own = activeOwnMac(efuse);
  TRY(writeReg(usb, 0x610, 4, WPA_GET_LE32(own)));
  TRY(writeReg(usb, 0x614, 2, WPA_GET_LE16(own + 4)));
  TRY(updateReg(usb, 0x680, 2, 0x0c, 0));
  TRY(writeReg(usb, 0x608, 4, injectAnyAddr ? 0x90003b2fu : 0x9000208au));
  TRY(writeReg(usb, 0x6a0, 2, 0xffff));
  TRY(writeReg(usb, 0x6a2, 2, 0xffff));
  TRY(writeReg(usb, 0x6a4, 2, 0xffff));
  TRY(writeReg(usb, 0x423, 1, 0xff));
  TRY(writeReg(usb, 0x428, 2, 0x100a));
  TRY(writeReg(usb, 0x63a, 2, 0x100a));
  TRY(writeReg(usb, 0x514, 4, 0x100a100a));
  TRY(writeReg(usb, 0x51b, 1, band24(channel) ? 20 : 9));
  TRY(writeReg(usb, 0x42a, 2, phyTuneRetryReg()));
  TRY(writeReg(usb, 0x508, 4, 0x005ea42b));
  TRY(writeReg(usb, 0x55c, 1, 0x50));
  TRY(writeReg(usb, 0x638, 1, 0x50));
  TRY(writeReg(usb, 0x640, 1, 0x80));
  TRY(writeReg(usb, 0x420, 1, 0x80));
  if (injection.ack) {
    TRY(updateReg(usb, 0x421, 1, 0x1f, 0x1f));
    TRY(readReg(usb, 0x421, 1, &readback));
    if ((readback & 0x1f) != 0x1f) return LIBUSB_ERROR_IO;
  }
  TRY(writeReg(usb, 0x460, 4, 0x03087777));
  TRY(writeReg(usb, 0x458, 4, 0xffffffff));
  TRY(updateReg(usb, 0x4c7, 1, 0x80, 0x80));
  TRY(writeReg(usb, 0x4ca, 2, 0x1f1f));
  TRY(writeReg(usb, 0x4cc, 4, 0x0201ffff));
  TRY(writeReg(usb, 0x512, 1, 0));
  TRY(updateReg(usb, 0x440, 4, 0xfffff, band24(channel) ? 0x15f : 0x150));
  TRY(writeReg(usb, 0x522, 1, 0x6f));
  int result = 0;
  unsigned sent = 0, acknowledged = 0;
  bool wantAck = injection.ack && !(first[4] & 1) && ((first[0] >> 2) & 3) != 1;
  for (unsigned i = 0; (!injection.count || i < injection.count) && !result && !interrupted; i++) {
    uint8_t token = wantAck ? (uint8_t)(((i % 63) + 1) << 2) : 0;
    uint8_t frame[4056];
    memcpy(frame, injection.frame, injection.length);
    struct LabFrameOverrides ov = injectionOverrides;
    if (ov.hasSeq && !ov.seqFixed) ov.seq = (ov.seq + i) & 0xfffu;
    labApplyOverrides(frame, injection.length, &ov);
    result = injectionExchange(usb, frame, injection.length,
                               channel, width, injection.rate, token);
    if (!result) {
      sent++;
      if (token) acknowledged++;
    }
    if (!result && injection.intervalMs && (!injection.count || i + 1 < injection.count)) {
      struct timespec remaining = {.tv_sec=injection.intervalMs / 1000,
                                   .tv_nsec=(long)(injection.intervalMs % 1000) * 1000000L};
      while (nanosleep(&remaining, &remaining)) {
        if (interrupted || errno != EINTR) {
          result = interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_IO; break;
        }
      }
    }
  }
  if (!result && interrupted && injection.count) result = LIBUSB_ERROR_INTERRUPTED;
  printf("injection summary: requested=%u sent=%u firmware_acked=%u channel=%u width=%u rate=%u\n",
         injection.count, sent, acknowledged, channel, width, injection.rate);
  return afterCleanup(result, writeReg(usb, 0x522, 1, 0xff));
}

static size_t apProbeReplyEx(const struct Beacon *ap, const struct ApCsaState *csa,
                             const struct ApBeaconOpts *opts,
                             const uint8_t *request, size_t length, uint8_t buffer[4096]) {
  if (!ap || !request || !buffer || length < 26 || request[0] != 0x40 ||
      (request[1] & 0xc7) || (request[22] & 15) ||
      !unicastMac(request + 10) || !memcmp(request + 10, ap->bssid, 6) ||
      (opts && opts->hasExtraBss && !memcmp(request + 10, opts->extraBssid, 6)) ||
      (opts && opts->hasOweTrans && opts->oweRsnLen && !memcmp(request + 10, opts->oweTransBssid, 6)))
    return 0;
  struct ieee802_11_elems elems;
  if (ieee802_11_parse_elems(request + 24, length - 24, &elems, 0) == ParseFailed || !elems.ssid)
    return 0;
  // Companion hidden OWE BSS: answer only directed Probe Requests for its SSID or BSSID.
  if (opts && opts->hasOweTrans && opts->oweRsnLen) {
    bool dstOwe = !memcmp(request + 4, opts->oweTransBssid, 6) ||
                  !memcmp(request + 16, opts->oweTransBssid, 6);
    bool daOweOk = is_broadcast_ether_addr(request + 4) || !memcmp(request + 4, opts->oweTransBssid, 6);
    bool bssidOweOk = is_broadcast_ether_addr(request + 16) || !memcmp(request + 16, opts->oweTransBssid, 6);
    bool matchOweSsid = elems.ssid_len == opts->oweTransSsidLen &&
                        !memcmp(elems.ssid, opts->oweTransSsid, opts->oweTransSsidLen);
    if (daOweOk && bssidOweOk && (matchOweSsid || (dstOwe && elems.ssid_len == 0))) {
      struct Beacon virt = *ap;
      memcpy(virt.bssid, opts->oweTransBssid, 6);
      memcpy(virt.ssid, opts->oweTransSsid, opts->oweTransSsidLen);
      virt.ssidLength = opts->oweTransSsidLen;
      virt.open = false;
      virt.privacy = true;
      memcpy(virt.rsn, opts->oweRsn, opts->oweRsnLen);
      virt.rsnLength = (uint16_t)opts->oweRsnLen;
      struct ApBeaconOpts oweOpts = {
        .isProbeResp = true,
        .hasOweTrans = true,
        .oweTransSsidLen = ap->ssidLength,
        .hasTpc = opts->hasTpc,
        .tpcPowerDbm = opts->tpcPowerDbm,
        .hasAnqp = opts->hasAnqp
      };
      memcpy(oweOpts.oweTransBssid, ap->bssid, 6);
      memcpy(oweOpts.oweTransSsid, ap->ssid, ap->ssidLength);
      memset(buffer, 0, 4096);
      uint8_t *frame = buffer + 40;
      static const uint8_t zero[3] = {0};
      size_t size = apBeaconTimExOpts(frame, &virt, 0, zero, NULL, csa, &oweOpts);
      if (!size) return 0;
      frame[0] = 0x50; memcpy(frame + 4, request + 10, 6);
      for (size_t offset = 36; offset + 2 <= size; offset += frame[offset + 1] + 2) {
        if (frame[offset] != 5) continue;
        size_t tim = frame[offset + 1] + 2;
        memmove(frame + offset, frame + offset + tim, size - offset - tim);
        size -= tim; break; // Probe response has no TIM.
      }
      txDescriptor(buffer, size, ap->channel, 18);
      return size + 40;
    }
  }
  bool daOk = is_broadcast_ether_addr(request + 4) || !memcmp(request + 4, ap->bssid, 6) ||
              (opts && opts->hasExtraBss && !memcmp(request + 4, opts->extraBssid, 6));
  bool bssidOk = is_broadcast_ether_addr(request + 16) || !memcmp(request + 16, ap->bssid, 6) ||
                 (opts && opts->hasExtraBss && !memcmp(request + 16, opts->extraBssid, 6));
  if (!daOk || !bssidOk) return 0;
  bool matchPrimary = elems.ssid_len == ap->ssidLength && !memcmp(elems.ssid, ap->ssid, ap->ssidLength);
  bool matchExtra = opts && opts->hasExtraBss && elems.ssid_len == opts->extraSsidLen &&
                    !memcmp(elems.ssid, opts->extraSsid, opts->extraSsidLen);
  if (elems.ssid_len && !matchPrimary && !matchExtra) return 0;
  struct ApBeaconOpts prOpts = {0};
  if (opts) { prOpts = *opts; prOpts.isProbeResp = true; }
  memset(buffer, 0, 4096);
  uint8_t *frame = buffer + 40;
  static const uint8_t zero[3] = {0};
  size_t size = apBeaconTimExOpts(frame, ap, 0, zero, NULL, csa, opts ? &prOpts : NULL);
  if (!size) return 0;
  frame[0] = 0x50; memcpy(frame + 4, request + 10, 6);
  for (size_t offset = 36; offset + 2 <= size; offset += frame[offset + 1] + 2) {
    if (frame[offset] != 5) continue;
    size_t tim = frame[offset + 1] + 2;
    memmove(frame + offset, frame + offset + tim, size - offset - tim);
    size -= tim; break; // Probe response has no TIM.
  }
  txDescriptor(buffer, size, ap->channel, 18);
  return size + 40;
}

__attribute__((unused))
static size_t apProbeReply(const struct Beacon *ap, const struct ApCsaState *csa,
                            const uint8_t *request, size_t length, uint8_t buffer[4096]) {
  return apProbeReplyEx(ap, csa, NULL, request, length, buffer);
}

#define T2U_AP_RADIO
#include "t2u_ap.h"

#include "t2u_responder.h"

#define T2U_MODES_RADIO
#include "t2u_modes.h"
#undef T2U_AP_RADIO

#define T2U_TDLS_ANQP_RADIO
#include "t2u_tdls_anqp.h"
#undef T2U_TDLS_ANQP_RADIO

#define T2U_REPEATER_RADIO
#include "t2u_repeater.h"
#undef T2U_REPEATER_RADIO

#define T2U_MESH_RADIO
#include "t2u_mesh.h"
#undef T2U_MESH_RADIO

#define T2U_WPS_DPP_RADIO
#include "t2u_wps_dpp.h"
#undef T2U_WPS_DPP_RADIO

#define T2U_LAB_RADIO
#include "t2u_lab.h"
#undef T2U_LAB_RADIO

static bool anqpScanCmd;
static uint8_t anqpScanBssid[6];

static char ppCachedEapPassword[sizeof(secCfg.eapPassword)];
static bool ppCachedEapPasswordSet;

static bool readPasspointEapPassword(const char *prompt) {
  if (ppCachedEapPasswordSet) {
    memcpy(secCfg.eapPassword, ppCachedEapPassword, sizeof(secCfg.eapPassword));
    return secCfg.eapPassword[0] != 0;
  }
  char *rd = NULL;
  if (passphraseFd >= 3) {
    if (readPassphraseFromFd(passphraseFd, secCfg.eapPassword, sizeof(secCfg.eapPassword)) == 0)
      rd = secCfg.eapPassword;
  } else {
    rd = readpassphrase(prompt, secCfg.eapPassword, sizeof(secCfg.eapPassword), RPP_REQUIRE_TTY);
  }
  if (!rd || interrupted || !secCfg.eapPassword[0]) {
    forced_memzero(secCfg.eapPassword, sizeof(secCfg.eapPassword));
    return false;
  }
  memcpy(ppCachedEapPassword, secCfg.eapPassword, sizeof(ppCachedEapPassword));
  ppCachedEapPasswordSet = true;
  return true;
}

static int radioTest(libusb_device_handle *usb, const uint8_t efuse[512], const char *ssid,
                     unsigned calibrationChannel, bool associate, const uint8_t *pmk,
                     unsigned dataMode, struct Monitor *monitor) {
  uint32_t chip, bt;
  TRY(readReg(usb, 0xf0, 4, &chip));
  TRY(readReg(usb, 0x68, 4, &bt));
  if (bt & 0x40000) {
    fputs("Bluetooth-combo board is outside this USB adapter port\n", stderr);
    return LIBUSB_ERROR_NOT_SUPPORTED;
  }
  unsigned cut = (chip >> 12) & 15;
  if (!cut) cut = 15;
  amplifiers = externalAmplifiers(efuse);
  TRY(writeReg(usb, 0x522, 1, 0xff)); // All TX queues paused for passive reception.
  TRY(writeReg(usb, 0x1cc, 1, 0xf));
  TRY(loadTable(usb, rtw8821a_mac, COUNT(rtw8821a_mac), 'M', cut));
  // Four bulk-out queues, 248 normal TX pages, 16KB RX RAM minus report space.
  const struct { uint16_t address; uint8_t length; uint32_t value; } settings[] = {
    {0x214, 4, 0x40000}, {0x200, 4, 0x80e30808},
    {0x424, 1, 248}, {0x425, 1, 248}, {0x45d, 1, 248},
    {0x114, 1, 248}, {0x209, 1, 248}, {0x116, 2, 15999},
    {0x5a7, 1, 0xff}, {0x60f, 1, 4}, {0xb0, 4, 0}, {0xb8, 4, 0},
    {0x6a0, 2, 0x100}, {0x6a2, 2, 0}, {0x6a4, 2, 0}, // Beacon subtype only.
    {0x620, 4, 0xffffffff}, {0x624, 4, 0xffffffff},
    {0x550, 2, 0x1010}, {0x290, 1, 0x1e}, {0xf050, 1, 1},
    {0x288, 2, 0xf500}, {0x60c, 1, 0x18}, {0x280, 2, 0x100},
    {0x1f, 1, 7}, {0x76, 1, 7},
    // 8821A RCR bit 13 accepts management frames (not in newer rtw88 reg.h).
    // Append FCS/PHY, accept broadcasts, no BSSID restriction or bad CRC acceptance.
    {0x608, 4, 0x90002008}
  };
  for (unsigned i = 0; i < COUNT(settings); i++)
    TRY(writeReg(usb, settings[i].address, settings[i].length, settings[i].value));
  TRY(updateReg(usb, 0x10c, 2, 0xfffc, 0xc5a4)); // Queue mapping + RX aggregation.
  TRY(updateReg(usb, 0x20c, 2, 0x200, 0x200));
  TRY(txAggInit(usb));
  // The shared MAC protocol engine is enabled as in the vendor sequence.
  // All transmit queues remain paused; only broadcast beacons are accepted (no ACK).
  TRY(updateReg(usb, 0x100, 4, 0x300c0, 0x200c0));
  TRY(updateReg(usb, 0x02, 1, 7, 7));
  TRY(loadTable(usb, rtw8821a_bb, COUNT(rtw8821a_bb), 'B', cut));
  TRY(loadTable(usb, rtw8821a_agc, COUNT(rtw8821a_agc), 'A', cut));
  unsigned crystal = efuse[0xb9] == 0xff ? 0x20 : efuse[0xb9] & 0x3f;
  TRY(updateReg(usb, 0x2c, 4, 0xfff000, (crystal | crystal << 6) << 12));
  TRY(loadTable(usb, rtw8821a_rf_a, COUNT(rtw8821a_rf_a), 'R', cut));
  TRY(updateReg(usb, 0x40, 1, 0x20, 0));
  TRY(readReg(usb, 0x100, 1, &chip));
  if ((chip & 0xc0) != 0xc0) return LIBUSB_ERROR_IO;
  if (modesCfg.ibss) return ibssRadioTest(usb, efuse, ssid, calibrationChannel, modesCfg.seconds);
  if (meshCfg.active) return meshRadioTest(usb, efuse, ssid, calibrationChannel, meshCfg.seconds);
  if (modesCfg.p2pScan) return p2pScanRadio(usb, efuse, modesCfg.seconds);
  if (modesCfg.p2pGo) return p2pGoRadio(usb, efuse, ssid, calibrationChannel, pmk);
  if (apTestMode) return apRadioTest(usb, efuse, ssid, calibrationChannel, pmk);
  if (repeaterCfg.active)
    return repeaterRadioTest(usb, efuse, ssid, repeaterCfg.localSsid, calibrationChannel,
                             pmk, repeaterCfg.apOpen ? NULL : activeApPmk);
  if (karmaCfg.active) return karmaRadioTest(usb, efuse, &karmaCfg);
  if (monTxConfig.active) return monitorInjectRadio(usb, efuse, monitor, &monTxConfig);
  if (labCfg.kind != LAB_CMD_NONE) return labRadio(usb, efuse, &labCfg);
  if (monitor) return monitorRadio(usb, efuse, monitor);
  if (injection.direct) return injectRadio(usb, efuse, calibrationChannel);
  if (anqpScanCmd) return anqpScanRadio(usb, efuse, calibrationChannel, anqpScanBssid);
  if (wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet) {
    struct WpsDppOnboardResult onb;
    int onbRc = wpsDppCfg.dppUriSet
      ? dppOnboardRadio(usb, efuse, wpsDppCfg.dppUri, calibrationChannel, &onb)
      : wpsOnboardRadio(usb, efuse, ssid, calibrationChannel, &wpsDppCfg, &onb);
    wpsDppWipeConfig(&wpsDppCfg);
    if (onbRc < 0) {
      forced_memzero(&onb, sizeof(onb));
      return onbRc;
    }
    printf("PASS: %s onboarding provisioned SSID=\"%s\" (channel=%u)\n",
           onb.isDpp ? "DPP" : "WPS", onb.ssid, onb.channel);
    if (onb.hasPassphrase) {
      snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", onb.passphrase);
      secCfg.hasPassphrase = true;
    }
    int rc = radioTest(usb, efuse, onb.ssid, onb.isDpp ? 0 : onb.channel,
                       associate, onb.pmk, dataMode, monitor);
    forced_memzero(&onb, sizeof(onb));
    return rc;
  }
  puts("radio initialized; all TX queues paused; beginning passive beacon scan");
  struct Beacon seen[128];
  unsigned seenCount = 0, printed = 0, frames = 0, bad = 0, events = 0;
  size_t bytes = 0;
  uint8_t data[32768];
  // A single tune can come up deaf before the RF/AGC settle, which on a crowded
  // 2.4 GHz channel looks exactly like an absent AP. Retry a targeted scan a
  // bounded number of times; a full sweep already covers every channel.
  const unsigned scanAttempts = calibrationChannel || associate ? 3 : 1;
  for (unsigned scanAttempt = 0; scanAttempt < scanAttempts && !seenCount &&
       !interrupted; scanAttempt++) {
  if (scanAttempt) printf("targeted scan found no matching beacon; retuning (attempt %u/%u)\n",
                          scanAttempt + 1, scanAttempts);
  for (unsigned c = 0; c < COUNT(channels) && !interrupted; c++) {
    if (calibrationChannel ? channels[c] != calibrationChannel : associate && !stationTxChannel(channels[c])) continue;
    TRY(setChannel(usb, channels[c], efuse));
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    do {
      int received = 0;
      int result = libusb_bulk_transfer(usb, 0x84, data, sizeof(data), &received, 100);
      if (result < 0 && result != LIBUSB_ERROR_TIMEOUT) return result;
      if (received < 0 || received > (int)sizeof(data)) return LIBUSB_ERROR_IO;
      bytes += received;
      for (size_t offset = 0; offset + 24 <= (size_t)received;) {
        struct RxRecord rx;
        if (decodeRx(data + offset, (size_t)received - offset, &rx)) { bad++; break; }
        offset += rx.consumed;
        if (rx.c2h) { events++; continue; }
        frames++;
        struct Beacon beacon;
        if (rx.bad || decodeBeacon(rx.frame, rx.length, &beacon)) { bad++; continue; }
        if (!matchesTarget(&beacon, ssid, calibrationChannel,
                           bssidSelected ? selectedBssid : NULL)) continue;
        beacon.hasSignal = rx.hasSignal;
        beacon.signalDbm = rx.signalDbm;
        bool duplicate = false;
        for (unsigned i = 0; i < seenCount; i++) {
          if (!memcmp(seen[i].bssid, beacon.bssid, 6)) {
            if (beacon.hasSignal && (!seen[i].hasSignal || beacon.signalDbm > seen[i].signalDbm)) {
              seen[i].hasSignal = true;
              seen[i].signalDbm = beacon.signalDbm;
            }
            duplicate = true;
          }
        }
        if (duplicate) continue;
        // ponytail: cap this diagnostic inventory at 128 APs; grow for a persistent scanner.
        if (seenCount < COUNT(seen)) seen[seenCount++] = beacon;
      }
      clock_gettime(CLOCK_MONOTONIC, &now);
    } while (!interrupted && (now.tv_sec - start.tv_sec) * 1000 +
                             (now.tv_nsec - start.tv_nsec) / 1000000 < (calibrationChannel ? 1500 : 350));
    for (; printed < seenCount; printed++) {
      const struct Beacon beacon = seen[printed];
      printf("beacon channel=%u ssid=\"", beacon.channel ? beacon.channel : channels[c]);
      for (unsigned i = 0; i < beacon.ssidLength; i++) {
        unsigned ch = beacon.ssid[i];
        if (ch >= 32 && ch < 127 && ch != '"' && ch != '\\') putchar(ch);
        else printf("\\x%02x", ch);
      }
      printf("\" privacy=%s bssid=%02x:%02x:%02x:%02x:%02x:%02x",
             beacon.privacy ? "yes" : "no", beacon.bssid[0], beacon.bssid[1],
             beacon.bssid[2], beacon.bssid[3], beacon.bssid[4], beacon.bssid[5]);
      if (beacon.hasSignal) printf(" signal=%ddBm", beacon.signalDbm); // Strongest beacon heard.
      putchar('\n');
      if (jsonOutput) {
        struct wpa_ie_data jsec = {0};
        bool hasRsn = beacon.rsnLength && !wpa_parse_wpa_ie_rsn(beacon.rsn, beacon.rsnLength, &jsec);
        const char *secStr = !beacon.privacy ? "Open" :
          !hasRsn ? "WEP/WPA" :
          ((jsec.key_mgmt & WPA_KEY_MGMT_SAE) && (jsec.key_mgmt & WPA_KEY_MGMT_PSK)) ? "WPA2/WPA3" :
          (jsec.key_mgmt & WPA_KEY_MGMT_SAE) ? "WPA3-SAE" :
          (jsec.key_mgmt & WPA_KEY_MGMT_OWE) ? "OWE" :
          (jsec.key_mgmt & (WPA_KEY_MGMT_IEEE8021X | WPA_KEY_MGMT_IEEE8021X_SHA256)) ? "802.1X" :
          "WPA2-PSK";
        const char *pmfStr = !hasRsn ? "none" :
          (jsec.capabilities & WPA_CAPABILITY_MFPR) ? "required" :
          (jsec.capabilities & WPA_CAPABILITY_MFPC) ? "capable" : "none";
        printf("{\"type\":\"beacon\",\"channel\":%u,\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"ssid\":",
               beacon.channel ? beacon.channel : channels[c], beacon.bssid[0], beacon.bssid[1], beacon.bssid[2],
               beacon.bssid[3], beacon.bssid[4], beacon.bssid[5]);
        jsonPrintEscaped(beacon.ssid, beacon.ssidLength);
        printf(",\"signal_dbm\":%d,\"privacy\":%s,\"security\":\"%s\",\"pmf\":\"%s\",\"ht\":%s,\"vht\":%s,\"wmm\":%s}\n",
               beacon.hasSignal ? beacon.signalDbm : -100,
               beacon.privacy ? "true" : "false", secStr, pmfStr,
               beacon.hasHt ? "true" : "false", beacon.hasVht ? "true" : "false",
               beacon.hasWmm ? "true" : "false");
      }
      if (ssid) {
        printf("target_phy advertised_only=true HT=%s VHT=%s",
               beacon.hasHt ? "yes" : "no", beacon.hasVht ? "yes" : "no");
        if (beacon.hasHt) {
          printf(" ht_cap=0x%04x ht_mcs_set=", beacon.htCapabilities);
          for (unsigned i = 0; i < sizeof(beacon.htMcs); i++) printf("%02x", beacon.htMcs[i]);
        }
        if (beacon.hasVhtOperation) printf(" vht_op=%02x%02x%02x%02x%02x", beacon.vhtOperation[0], beacon.vhtOperation[1],
                                           beacon.vhtOperation[2], beacon.vhtOperation[3], beacon.vhtOperation[4]);
        if (beacon.hasVht) printf(" vht_cap=0x%08x vht_rx_mcs_map=0x%04x vht_tx_mcs_map=0x%04x",
                                  beacon.vhtCapabilities, beacon.vhtRxMap, beacon.vhtTxMap);
        puts("");
        if (beacon.hasHtOperation) {
          printf("target_ht_operation advertised_only=true primary=%u secondary_offset=%u width40_allowed=%u protection=%u flags=0x%04x basic_mcs=",
                 beacon.htOperation[0], beacon.htOperation[1] & 3,
                 (beacon.htOperation[1] >> 2) & 1,
                 WPA_GET_LE16(beacon.htOperation + 2) & 3,
                 WPA_GET_LE16(beacon.htOperation + 2));
          for (unsigned i = 6; i < sizeof(beacon.htOperation); i++)
            printf("%02x", beacon.htOperation[i]);
          putchar('\n');
        }
        if (beacon.hasWmm) {
          printf("target_wmm advertised_only=true qos_info=0x%02x", beacon.wmmQosInfo);
          for (unsigned ac = 0; ac < 4; ac++)
            printf(" ac%u=%02x%02x%02x%02x", ac, beacon.wmmAc[ac][0],
                   beacon.wmmAc[ac][1], beacon.wmmAc[ac][2], beacon.wmmAc[ac][3]);
          putchar('\n');
        }
        struct wpa_ie_data security;
        if (beacon.rsnLength && !wpa_parse_wpa_ie_rsn(beacon.rsn, beacon.rsnLength, &security)) {
          printf("target_security group=0x%x pairwise=0x%x akm=0x%x capabilities=0x%x rates=",
                 security.group_cipher, security.pairwise_cipher, security.key_mgmt,
                 security.capabilities);
          for (unsigned i = 0; i < beacon.rateCount; i++) printf("%02x", beacon.rates[i]);
          printf(" rsn=");
          for (unsigned i = 0; i < beacon.rsnLength; i++) printf("%02x", beacon.rsn[i]);
          puts("");
        } else puts("target_security no_valid_RSN; connection must not assume WPA2");
      }
    }
  }
  }
  printf("scan_summary networks=%u frames=%u rejected=%u firmware_events=%u usb_bytes=%zu\n",
         seenCount, frames, bad, events, bytes);
  if (jsonOutput)
    printf("{\"type\":\"scan_done\",\"count\":%u,\"frames\":%u,\"rejected\":%u}\n",
           seenCount, frames, bad);
  if (!seenCount) {
    const uint16_t regs[] = {0x100,0x104,0x10c,0x114,0x280,0x284,0x288,0x290,
      0x608,0x6a0,0x6a4,0x800,0x808,0xc00,0xc50,0xcb0,0xcb4,0xf04,0xf14,0xf48};
    for (unsigned i = 0; i < COUNT(regs); i++) {
      uint32_t value;
      TRY(readReg(usb, regs[i], 4, &value));
      printf("rx_diagnostic reg=%04x value=%08x\n", regs[i], value);
    }
    uint32_t mode;
    TRY(readRf(usb, 0, &mode));
    printf("rx_diagnostic RF_MODE=%05x\n", mode);
  }
  if (interrupted) return LIBUSB_ERROR_INTERRUPTED;
  if (!seenCount) {
    fputs("no matching valid beacons; requested AP may be absent; no association attempted\n", stderr);
    return LIBUSB_ERROR_NOT_FOUND;
  }
  int best = -1, bestScore = INT_MIN;
  // Passpoint: run ANQP + provider credential selection BEFORE any association choice so
  // non-matching APs never receive association/auth frames.
  struct PpSelection ppSel[128];
  if (ppStoreLoaded && !anqpScanCmd) {
    forced_memzero(secCfg.eapPassword, sizeof(secCfg.eapPassword)); // Read from --passphrase-fd or TTY only after selecting a provider.
    for (unsigned i = 0; i < seenCount; i++) {
      bool isEntCandidate = (seen[i].anqp.hasAnqp || seen[i].anqp.hasInterworking);
      if (passpointRealm[0]) isEntCandidate = seen[i].anqp.hasAnqp;
      if (!isEntCandidate) {
        ppSel[i] = (struct PpSelection){.credIndex = -1};
        snprintf(ppSel[i].reason, sizeof(ppSel[i].reason), "AP does not advertise Passpoint/ANQP for target realm");
        continue;
      }
      struct AnqpResult ar;
      if (anqpQueryApEx(usb, efuse, &seen[i], false, false, &ar)) {
        ppSel[i] = (struct PpSelection){.credIndex = -1};
        snprintf(ppSel[i].reason, sizeof(ppSel[i].reason), "ANQP query failed or timed out");
        continue;
      }
      ppSel[i] = ppSelectCredential(&ar, &ppActiveStore,
                                    passpointRealm[0] ? passpointRealm : NULL,
                                    (ppExplicitFlags & PP_EXP_EAP) ? ppEapTypeFromSecMode(ppBaseSecCfg.eapMode) : 0,
                                    ppExplicitFlags);
      anqpPrintSummary(seen[i].bssid, &seen[i].anqp, &ar, passpointRealm[0] ? passpointRealm : NULL);
      if (jsonOutput) anqpPrintJson(seen[i].bssid, &seen[i].anqp, &ar, passpointRealm[0] ? passpointRealm : NULL);
      anqpPrintSelectionOutput(seen[i].bssid, &ar);
      if (jsonOutput) {
        printf("{\"type\":\"passpoint_ap_selection\",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"matched\":%s,\"credential_id\":",
               seen[i].bssid[0], seen[i].bssid[1], seen[i].bssid[2], seen[i].bssid[3], seen[i].bssid[4], seen[i].bssid[5],
               ppSel[i].matched ? "true" : "false");
        const char *cid = ppSel[i].matched ? ppActiveStore.creds[ppSel[i].credIndex].id : "";
        jsonPrintEscaped((const uint8_t *)cid, strlen(cid));
        fputs(",\"reason\":", stdout);
        jsonPrintEscaped((const uint8_t *)ppSel[i].reason, strlen(ppSel[i].reason));
        fputs("}\n", stdout);
      }
    }
  }
  if (associate) {
    for (unsigned i = 0; i < seenCount; i++) {
      uint32_t edca[4];
      if (ppStoreLoaded && !anqpScanCmd) {
        if (!ppSel[i].matched) continue;
        struct Beacon probe = seen[i];
        struct SecurityConfig savedSc = secCfg;
        memcpy(&secCfg, &ppBaseSecCfg, sizeof(secCfg));
        bool validSel = ppApplyCredentialToSecCfg(&ppActiveStore.creds[ppSel[i].credIndex], ppSel[i].eapType, ppExplicitFlags) &&
                        ppValidateResolvedEapConfig() &&
                        (autoTest || supportedTarget(&probe));
        int score = INT_MIN;
        if (validSel && autoTest) score = autoScore(&probe, autoFailureCount(probe.bssid));
        secCfg = savedSc;
        if (!validSel || (autoTest && score == INT_MIN)) continue;
        if (autoTest) {
          seen[i].ht40 = probe.ht40; seen[i].vht = probe.vht; seen[i].vht80 = probe.vht80;
          seen[i].htFirmware = probe.htFirmware;
        }
        if (autoTest ? score > bestScore : (best < 0 || (probe.hasSignal && (!seen[best].hasSignal || probe.signalDbm > seen[best].signalDbm)))) {
          best = (int)i; bestScore = score;
        }
        continue;
      }
      if (autoTest) {
        int score = autoScore(&seen[i], autoFailureCount(seen[i].bssid));
        if (score > bestScore) { best = (int)i; bestScore = score; }
        continue;
      }
      seen[i].ht40 = ht40Test; seen[i].vht = vhtTest; seen[i].vht80 = vht80Test;
      if (vhtTest) fallbackWidth(&seen[i]);
      if (!supportedTarget(&seen[i]) || (htTest && !htTarget(&seen[i], htSgiTest)) ||
          (qosTest && !edcaValues(&seen[i], edca))) continue;
      if (best < 0 || (seen[i].hasSignal && (!seen[best].hasSignal ||
          seen[i].signalDbm > seen[best].signalDbm))) best = (int)i;
    }
    if (autoTest && roamHint.valid) {
      for (unsigned i = 0; i < seenCount; i++) {
        if (memcmp(seen[i].bssid, roamHint.bssid, 6)) continue;
        if (ppStoreLoaded && !anqpScanCmd) {
          if (!ppSel[i].matched) continue;
          struct Beacon probe = seen[i];
          struct SecurityConfig savedSc = secCfg;
          memcpy(&secCfg, &ppBaseSecCfg, sizeof(secCfg));
          bool validSel = ppApplyCredentialToSecCfg(&ppActiveStore.creds[ppSel[i].credIndex], ppSel[i].eapType, ppExplicitFlags) &&
                          ppValidateResolvedEapConfig();
          int score = validSel ? autoScore(&probe, autoFailureCount(probe.bssid)) : INT_MIN;
          secCfg = savedSc;
          if (!validSel || score == INT_MIN) continue;
          seen[i].ht40 = probe.ht40; seen[i].vht = probe.vht; seen[i].vht80 = probe.vht80;
          seen[i].htFirmware = probe.htFirmware;
          best = (int)i;
          break;
        }
        if (autoScore(&seen[i], autoFailureCount(seen[i].bssid)) > INT_MIN) {
          best = (int)i;
          break;
        }
      }
      memset(&roamHint, 0, sizeof(roamHint));
    }
    if (autoTest && !ppStoreLoaded && best < 0 && autoFailed[0].count) { // Every AP failed three times: start over.
      memset(autoFailed, 0, sizeof(autoFailed));
      return LIBUSB_ERROR_TIMEOUT;
    }
    if (best < 0 && ppStoreLoaded && !anqpScanCmd && !ppAllowFallback) {
      fputs("passpoint: no scanned AP advertised a matching Passpoint provider and EAP method for the credential store; refusing association (pass --passpoint-allow-fallback to fall back to explicit security flags)\n", stderr);
      forced_memzero(&secCfg, sizeof(secCfg));
      return LIBUSB_ERROR_ACCESS;
    }
    bool ppFallbackUsed = false;
    if (best < 0 && ppStoreLoaded && !anqpScanCmd && ppAllowFallback) {
      // Explicit opt-in fallback: restore user security flags and pick a normal AP with explicit flags.
      memcpy(&secCfg, &ppBaseSecCfg, sizeof(secCfg));
      if (secCfg.eapMode == EAP_MODE_NONE) {
        fputs("passpoint: --passpoint-allow-fallback requires explicit --eap flags\n", stderr);
        return LIBUSB_ERROR_NOT_SUPPORTED;
      }
      if (secCfg.eapMode != EAP_MODE_TLS && !secCfg.eapPassword[0] &&
          !readPasspointEapPassword("802.1X EAP password (hidden, not saved): ")) {
        fputs("passpoint: EAP password required from --passphrase-fd or TTY for fallback\n", stderr);
        forced_memzero(&secCfg, sizeof(secCfg));
        return LIBUSB_ERROR_ACCESS;
      }
      for (unsigned i = 0; i < seenCount; i++) {
        uint32_t fbEdca[4];
        seen[i].ht40 = ht40Test; seen[i].vht = vhtTest; seen[i].vht80 = vht80Test;
        if (vhtTest) fallbackWidth(&seen[i]);
        if (!ppSel[i].matched && supportedTarget(&seen[i]) &&
            (!htTest || htTarget(&seen[i], htSgiTest)) &&
            (!qosTest || edcaValues(&seen[i], fbEdca)) &&
            (best < 0 || (seen[i].hasSignal && (!seen[best].hasSignal || seen[i].signalDbm > seen[best].signalDbm))))
          best = (int)i;
      }
      ppFallbackUsed = true;
    }
    if (best < 0) return LIBUSB_ERROR_NOT_SUPPORTED;
    if (ppStoreLoaded && !anqpScanCmd && !ppFallbackUsed && ppSel[best].matched) {
      memcpy(&secCfg, &ppBaseSecCfg, sizeof(secCfg));
      if (!ppApplyCredentialToSecCfg(&ppActiveStore.creds[ppSel[best].credIndex], ppSel[best].eapType, ppExplicitFlags) ||
          !ppValidateResolvedEapConfig()) {
        fputs("passpoint: selected credential conflicts with explicit security flags\n", stderr);
        forced_memzero(&secCfg, sizeof(secCfg));
        return LIBUSB_ERROR_INVALID_PARAM;
      }
      const struct PpCredential *pc = &ppActiveStore.creds[ppSel[best].credIndex];
      printf("passpoint: selected credential id=\"%s\" eap=%s realm=\"%s\" (%s)\n",
             pc->id, ppEapMethodName(ppSel[best].eapType), ppSel[best].matchedRealm, ppSel[best].reason);
      if (ppSel[best].eapType != EAP_TYPE_TLS &&
          !readPasspointEapPassword("Passpoint 802.1X EAP password (hidden, not saved): ")) {
        fputs("passpoint: EAP password required from --passphrase-fd or TTY\n", stderr);
        forced_memzero(&secCfg, sizeof(secCfg));
        return LIBUSB_ERROR_ACCESS;
      }
    }
  }
  if (autoTest && best >= 0) {
    const struct Beacon *ap = &seen[best];
    htTest = qosTest = fwRateTest = ap->htFirmware;
    memcpy(autoChosen, ap->bssid, 6);
    printf("connect choice: channel=%u bssid=%02x:%02x:%02x:%02x:%02x:%02x signal=%ddBm mode=%s%.0u failures=%u of %u access points heard\n",
           ap->channel, ap->bssid[0], ap->bssid[1], ap->bssid[2], ap->bssid[3], ap->bssid[4], ap->bssid[5],
           ap->signalDbm, !ap->htFirmware ? "legacy" : ap->vht ? "VHT" : "HT", ap->htFirmware ? apWidth(ap) : 0,
           autoFailureCount(ap->bssid), seenCount);
    calibrationChannel = ap->channel;
    TRY(setChannel(usb, calibrationChannel, efuse));
  }
  if (calibrationChannel && (best < 0 || !seen[best].ht40))
    TRY(calibrateChannelRadio(usb, calibrationChannel, 20));
  if (associate) return joinTest(usb, efuse, &seen[best], pmk, dataMode);
  if (anqpScanOptIn && !ppStoreLoaded) {
    for (unsigned i = 0; i < seenCount && !interrupted; i++)
      if (seen[i].anqp.hasAnqp) (void)anqpQueryAp(usb, efuse, &seen[i], false);
  }
  return 0;
}

static int firmwareTest(libusb_device_handle *usb, const char *path, const uint8_t *efuse,
                        const char *ssid, unsigned calibrationChannel, bool associate,
                        const uint8_t *pmk, unsigned dataMode, struct Monitor *monitor,
                        bool *poweredDown) {
  *poweredDown = false;
  // Pin the inspected RTL8821A firmware, not the similarly named 8812A image.
  static const uint8_t expected[32] = {
    0x46,0x93,0xec,0xe6,0x55,0x04,0x4d,0x96,0xf8,0x1b,0xd3,0xf3,0xe8,0xdb,0x14,0xdc,
    0x35,0x2b,0x49,0x32,0x19,0xc4,0xfd,0x0a,0x75,0x78,0x8a,0x6f,0xbd,0x9e,0xac,0x3c
  };
  uint8_t data[32768 + 33], digest[32];
  FILE *file = fopen(path, "rb");
  if (!file) { perror(path); return LIBUSB_ERROR_IO; }
  size_t size = fread(data, 1, sizeof(data), file);
  bool failed = ferror(file);
  if (fclose(file) != 0) failed = true;
  if (failed || size < 33 || size > 32768 + 32 || data[0] != 1 || data[1] != 0x21 ||
      size - 32 != ((size_t)data[12] | (size_t)data[13] << 8)) {
    fputs("invalid RTL8821A firmware header/length\n", stderr);
    return LIBUSB_ERROR_INVALID_PARAM;
  }
  CC_SHA256(data, (CC_LONG)size, digest);
  if (memcmp(digest, expected, sizeof(expected)) != 0) {
    fputs("firmware checksum differs from the inspected reference\n", stderr);
    return LIBUSB_ERROR_INVALID_PARAM;
  }
  printf("firmware=RTL8821A version=%u.%u payload=%zu SHA256=verified\n",
         data[4] | data[5] << 8, data[6], size - 32);
  uint32_t state;
  int result = readReg(usb, 0x80, 4, &state);
  if (result < 0) return result;
  // The exclusive USB claim succeeded, so no other process is driving this
  // adapter: a running MCU here is orphaned by a session that exited uncleanly.
  if (state & 0x80 && (result = recoverAdapter(usb)) < 0) return result;
  result = powerOn(usb);
  if (result < 0) goto teardown;
  // LLT: 256 TX pages, eight reserved (boundary 248), from rtw8821a_hw_spec.
  for (unsigned i = 0; i < 256; i++) {
    unsigned next = i == 247 ? 255 : i == 255 ? 248 : i + 1;
    result = writeReg(usb, 0x1e0, 4, 0x40000000 | i << 8 | next);
    if (result < 0) goto teardown;
    result = pollReg(usb, 0x1e0, 4, 0xc0000000, 0, 100);
    if (result < 0) goto teardown;
  }
  result = updateReg(usb, 0x20c, 4, 0x200, 0x200);
  if (result < 0) goto teardown;
  result = cpuEnable(usb, false);
  if (result < 0) goto teardown;
  result = cpuEnable(usb, true);
  if (result < 0) goto teardown;
  result = updateReg(usb, 0x80, 1, 1, 1);
  if (result < 0) goto teardown;
  result = pollReg(usb, 0x80, 1, 1, 1, 100);
  if (result < 0) goto teardown;
  result = updateReg(usb, 0x80, 4, 0x80000, 0);
  if (result < 0) goto teardown;
  result = updateReg(usb, 0x80, 1, 4, 4); // W1C firmware checksum report
  if (result < 0) goto teardown;
  for (size_t offset = 32; offset < size;) {
    unsigned page = (unsigned)(offset - 32) / 4096;
    result = updateReg(usb, 0x80, 4, 0x70000, page << 16);
    if (result < 0) goto teardown;
    size_t remaining = size - offset;
    if (remaining > 4096) remaining = 4096;
    uint16_t address = 0x1000;
    while (remaining) {
      uint16_t length = remaining >= 196 ? 196 : remaining >= 8 ? 8 : 1;
      int sent = libusb_control_transfer(usb, 0x40, 5, address, 0,
                                         data + offset, length, 1000);
      if (sent != length) {
        result = sent < 0 ? sent : LIBUSB_ERROR_IO;
        fprintf(stderr, "firmware transfer failed at page=%u address=0x%04x\n", page, address);
        goto teardown;
      }
      offset += length;
      address += length;
      remaining -= length;
    }
  }
  result = pollReg(usb, 0x80, 1, 4, 4, 200);
  if (result < 0) goto teardown;
  result = updateReg(usb, 0x80, 1, 1, 0);
  if (result < 0) goto teardown;
  result = updateReg(usb, 0x80, 4, 0x42, 2);
  if (result < 0) goto teardown;
  result = cpuEnable(usb, false);
  if (result < 0) goto teardown;
  result = cpuEnable(usb, true);
  if (result < 0) goto teardown;
  result = pollReg(usb, 0x80, 4, 0xc6, 0xc6, 500);
  if (result < 0) goto teardown;
  result = readReg(usb, 0x80, 4, &state);
  if (result == 0) printf("PASS: hardware firmware checksum and MCU ready; MCUFWDL=0x%08x\n", state);
  if (result == 0) result = setStatusLed(usb, true);
  if (result == 0 && efuse)
    result = radioTest(usb, efuse, ssid, calibrationChannel, associate, pmk, dataMode, monitor);
teardown:;
  int cleanup = powerOff(usb);
  if (cleanup < 0) {
    fputs(cleanup == LIBUSB_ERROR_NO_DEVICE ? "adapter removed; radio teardown unavailable\n" :
      "adapter teardown failed; unplug/replug before the next hardware test\n", stderr);
    result = afterCleanup(result, cleanup);
    if (cleanup == LIBUSB_ERROR_NO_DEVICE && result != LIBUSB_ERROR_INTERRUPTED)
      result = LIBUSB_ERROR_NO_DEVICE; // Physical removal: enter hotplug reopen/wait path.
  } else {
    *poweredDown = true;
    puts("adapter powered down after hardware test");
  }
  return result;
}

static int readEfuse(libusb_device_handle *usb, uint8_t logical[512], bool dump) {
  // Only volatile access/bank/clock registers are changed; never program efuse.
  const struct { uint16_t address; unsigned length; } regs[] = {
    {0xcf, 1}, {2, 2}, {8, 2}, {0x34, 4}
  };
  uint32_t saved[4];
  int result;
  for (unsigned i = 0; i < 4; i++) {
    result = readReg(usb, regs[i].address, regs[i].length, &saved[i]);
    if (result < 0) return result;
  }
  // 8821A cfg_ldo25() is intentionally empty in rtw88; do not copy 8812A's LDO writes.
  uint32_t enabled[] = {0x69, saved[1] | 0x1000, saved[2] | 0x22, saved[3] & ~0x300u};
  for (unsigned i = 0; i < 4; i++) {
    result = writeReg(usb, regs[i].address, regs[i].length, enabled[i]);
    if (result < 0) goto restore;
  }
  uint32_t control;
  result = readReg(usb, 0x30, 4, &control);
  if (result < 0) goto restore;
  uint8_t physical[512];
  for (unsigned address = 0; address < sizeof(physical); address++) {
    // Bit 31 CLEAR starts a READ. Setting it would request programming.
    control = (control & ~0x8003ffffu) | address << 8;
    result = writeReg(usb, 0x30, 4, control);
    if (result < 0) goto restore;
    bool ready = false;
    for (unsigned attempt = 0; attempt < 100; attempt++) {
      usleep(1000);
      result = readReg(usb, 0x30, 4, &control);
      if (result < 0) goto restore;
      if (control & 0x80000000u) { ready = true; break; }
    }
    if (!ready) { result = LIBUSB_ERROR_TIMEOUT; goto restore; }
    physical[address] = control & 0xff;
  }
  if (decodeEfuse(physical, sizeof(physical), logical) != 0) {
    result = LIBUSB_ERROR_IO;
    goto restore;
  }
  if (logical[0x100] != 0x57 || logical[0x101] != 0x23 ||
      logical[0x102] != 0x20 || logical[0x103] != 0x01 ||
      (logical[0x107] & 1) ||
      memcmp(logical + 0x107, "\0\0\0\0\0\0", 6) == 0) {
    fputs("factory identity does not match the expected RTL8821AU USB layout\n", stderr);
    result = LIBUSB_ERROR_NOT_SUPPORTED;
    goto restore;
  }
  printf("factory_mac=%02x:%02x:%02x:%02x:%02x:%02x\n", logical[0x107], logical[0x108],
         logical[0x109], logical[0x10a], logical[0x10b], logical[0x10c]);
  printf("channel_plan=0x%02x crystal=0x%02x thermal=0x%02x board=0x%02x rfe=0x%02x\n",
         logical[0xb8], logical[0xb9], logical[0xba], logical[0xc1], logical[0xca]);
  printf("ht20_power calculated_only=true channel1_index=%d channel36_index=%d; -1=invalid, not programmed\n",
         txPower(logical, 1, POWER_HT20), txPower(logical, 36, POWER_HT20));
  printf("ht40_power calculated_only=true primary36_secondary40_index=%d; -1=invalid, not programmed or RF-qualified\n",
         txPower(logical, 36, POWER_HT40));
  if (dump) {
    printf("efuse_logical=");
    for (unsigned i = 0; i < 512; i++) printf("%02x", logical[i]);
    puts("");
  }
restore:
  // Restore saved access state even when USB reads fail. Report cleanup failures.
  for (int i = 3; i >= 0; i--) {
    int cleanup = writeReg(usb, regs[i].address, regs[i].length, saved[i]);
    result = afterCleanup(result, cleanup);
  }
  if (result == 0) puts("PASS: factory identity/calibration read; access state restored.");
  return result;
}

static int probe(libusb_device_handle *usb) {
  struct libusb_config_descriptor *config = NULL;
  int result = libusb_get_active_config_descriptor(libusb_get_device(usb), &config);
  if (result < 0) return result;
  bool matched = false;
  for (int i = 0; i < config->bNumInterfaces; i++) {
    const struct libusb_interface *interface = &config->interface[i];
    for (int j = 0; j < interface->num_altsetting; j++) {
      const struct libusb_interface_descriptor *alt = &interface->altsetting[j];
      if (alt->bInterfaceNumber != 0 || alt->bAlternateSetting != 0 ||
          alt->bInterfaceClass != 0xff || alt->bInterfaceSubClass != 0xff ||
          alt->bInterfaceProtocol != 0xff) continue;
      printf("interface=%u alternate=%u endpoints=%u\n", alt->bInterfaceNumber,
             alt->bAlternateSetting, alt->bNumEndpoints);
      const uint8_t addresses[] = {0x84, 0x05, 0x06, 0x87, 0x08, 0x09};
      unsigned endpoints = 0;
      for (int k = 0; k < alt->bNumEndpoints; k++) {
        const struct libusb_endpoint_descriptor *ep = &alt->endpoint[k];
        printf("endpoint=0x%02x type=%u packet_size=%u\n", ep->bEndpointAddress,
               ep->bmAttributes & 3, ep->wMaxPacketSize);
        for (unsigned n = 0; n < COUNT(addresses); n++) {
          if (ep->bEndpointAddress == addresses[n] &&
              (ep->bmAttributes & 3) == (n == 3 ? 3 : 2) &&
              ep->wMaxPacketSize == (n == 3 ? 64 : 512)) endpoints |= 1u << n;
        }
      }
      matched = alt->bNumEndpoints == 6 && endpoints == 63;
    }
  }
  libusb_free_config_descriptor(config);
  if (!matched) return LIBUSB_ERROR_NOT_SUPPORTED;
  const struct { uint16_t address; unsigned length; const char *name; } registers[] = {
    {0x0002, 2, "SYS_FUNC_EN"}, {0x0004, 2, "APS_FSMCO"},
    {0x0008, 2, "SYS_CLKR"}, {0x0030, 4, "EFUSE_CTRL"},
    {0x0080, 4, "MCUFWDL"}, {0x00f0, 4, "SYS_CFG1"},
    {0x00fc, 4, "SYS_CFG2"}
  };
  for (unsigned i = 0; i < sizeof(registers) / sizeof(registers[0]); i++) {
    uint32_t value;
    result = readReg(usb, registers[i].address, registers[i].length, &value);
    if (result < 0) return result;
    printf("%s[0x%04x]=0x%08x\n", registers[i].name, registers[i].address, value);
    if (registers[i].address == 0x00f0 && (value == 0 || value == UINT32_MAX)) {
      fprintf(stderr, "invalid chip identity register\n");
      return LIBUSB_ERROR_IO;
    }
  }
  puts("PASS: USB register transport; this probe does not test a Wi-Fi connection.");
  return 0;
}

// Requires *usb == NULL; success returns a claimed handle owned by the caller.
static int openAdapter(libusb_context *context, libusb_device_handle **usb) {
  if (*usb) return LIBUSB_ERROR_BUSY;
  libusb_device **devices = NULL, *device = NULL;
  ssize_t count = libusb_get_device_list(context, &devices);
  if (count < 0) return (int)count;
  int result = LIBUSB_ERROR_NO_DEVICE;
  for (ssize_t i = 0; i < count; i++) {
    struct libusb_device_descriptor desc;
    int read = libusb_get_device_descriptor(devices[i], &desc);
    if (read == LIBUSB_ERROR_NO_DEVICE) continue;
    if (read < 0) { result = read; goto done; }
    if (desc.idVendor != 0x2357 || desc.idProduct != 0x0120) continue;
    if (device) {
      fputs("multiple T2U Plus adapters found; connect only the target\n", stderr);
      result = LIBUSB_ERROR_BUSY; goto done;
    }
    device = devices[i];
  }
  if (device) {
    libusb_device_handle *opened = NULL;
    result = libusb_open(device, &opened);
    if (result == 0) {
      result = libusb_claim_interface(opened, 0);
      if (result == 0) { *usb = opened; removed = false; }
      else libusb_close(opened);
    }
  }
done:
  libusb_free_device_list(devices, 1);
  return result;
}

static int waitForAdapter(libusb_context *context, libusb_device_handle **usb,
                          unsigned timeoutMs) {
  if (*usb || tunnel.control < 0 || tunnel.fd >= 0 || tunnel.requested)
    return LIBUSB_ERROR_IO;
  uint64_t start = monotonicMs();
  while (!interrupted) {
    uint64_t now = monotonicMs();
    if (start == UINT64_MAX || now == UINT64_MAX || now < start) return LIBUSB_ERROR_OTHER;
    if (now - start >= timeoutMs) return LIBUSB_ERROR_TIMEOUT;
    struct pollfd p = {.fd=tunnel.control, .events=POLLIN};
    if (poll(&p, 1, 0) != 0 || send(tunnel.control, "H", 1, 0) != 1)
      return interrupted ? LIBUSB_ERROR_INTERRUPTED : LIBUSB_ERROR_IO;
    int result = openAdapter(context, usb);
    now = monotonicMs();
    int stop = interrupted ? LIBUSB_ERROR_INTERRUPTED :
      (now == UINT64_MAX || now < start) ? LIBUSB_ERROR_OTHER :
      now - start >= timeoutMs ? LIBUSB_ERROR_TIMEOUT : 0;
    if (stop) {
      if (*usb) {
        stop = afterCleanup(stop, libusb_release_interface(*usb, 0));
        libusb_close(*usb); *usb = NULL;
      }
      return stop;
    }
    if (result != LIBUSB_ERROR_NO_DEVICE) return result;
    // No active tunnel while waiting; wake on helper failure or cancellation.
    unsigned remaining = timeoutMs - (unsigned)(now - start);
    int ready = poll(&p, 1, remaining < 250 ? (int)remaining : 250);
    if (ready > 0 || (ready < 0 && errno != EINTR)) return LIBUSB_ERROR_IO;
  }
  return LIBUSB_ERROR_INTERRUPTED;
}

static void printUsage(FILE *stream, const char *program) {
  fprintf(stream, "usage: %s probe|efuse|selftest OR firmware-test FILE OR scan FILE [SSID] OR calibrate|join-test|tx-report-test|wpa-test|data-test|ip-test|renew-test|reconnect-test FILE SSID CHANNEL OR tunnel-test|tunnel-reconnect-test FILE SSID CHANNEL [TEST_IP [SECONDS]] OR monitor FILE CHANNEL SECONDS OUT.pcap ['FILTER' [WIDTH]]\n", program);
  fputs("monitor takes CHANNEL|ch1,ch2|2g|5g|all, SECONDS (0=until Ctrl-C), OUT.pcap|'-', optional BPF filter, width 20|40|40+|40-|80, optional --hop MS, --tsf (pcap timestamps from extended hardware TSF), --rssi-offset N (user reference calibration dBm)\n", stream);
  fputs("survey FILE CHANNELS SECONDS [WIDTH] [--rssi-offset N]: passive read-only FA/CCA/RSSI/IGI channel survey (NDJSON with --json); TX queues paused, no TX\n", stream);
  fputs("monitor-inject FILE CHANNELS OUT.pcap|'none' ['FILTER'] [--tx PCAP|'-'] [--width 20|40|40+|40-|80] [--hop MS] [--seconds S] [--rate R] [--ack]: simultaneous RX+TX with live hopping and Radiotap-in PCAP\n", stream);
  fputs("monitor output '-' streams PCAP to a pipe; keep stderr separate from the capture stream\n", stream);
  fputs("karma FILE CHANNEL [SECONDS]: Probe Request responder (Karma/MANA-style); SECONDS 0=until Ctrl-C; replies with Probe Responses and optional beacons (NDJSON with --json)\n", stream);
  fputs("karma flags: --ssid NAME (override; required to answer wildcard probes), --bssid MAC, --privacy, --beacon [--beacon-interval MS], --max-ssids N (default 32; once N SSIDs are tracked, new SSIDs are dropped without reply or beacon), --rate-limit MS per client+SSID (default 1000), --rate R, --width 20\n", stream);
  fputs("lookalike-ap FILE PCAP [SSID] [CHANNEL]: clone the first Beacon/Probe Response (PCAP DLT 127 radiotap or DLT 105 raw 802.11) and run ap-local with the cloned BSSID/SSID/channel/security\n", stream);
  fputs("Lookalike/AP clone flags: --ap-bssid MAC (unicast, non-zero, not the adapter MAC), --clone-pcap FILE | --clone-hex HEX, --clone-ssid, --clone-bssid, --clone-security, --clone-channel CHANNEL; positional SSID/CHANNEL override cloned values\n", stream);
  fputs("power-off verifies the adapter and runs radio/firmware shutdown without starting a session\n", stream);
  fputs("ap-test FILE NEW_SSID CHANNEL prompts for a private AP password; 120s single-station WPA/local DHCP test, one local reply, no gateway/DNS/internet\n", stream);
  fputs("ap-local FILE NEW_SSID CHANNEL keeps the single-station local AP running until Ctrl-C or session failure; fresh join after explicit disconnect; no gateway/DNS/internet, silent-loss/rekey recovery or sleeping-client buffering\n", stream);
  fputs("ap-share-test FILE NEW_SSID CHANNEL CONTROL_FD: launcher-only native IPv4 sharing; administrator setup and verified host cleanup required\n", stream);
  fputs("inject FILE CHANNEL RAW_MPDU [RATE [COUNT [INTERVAL_MS [WIDTH]]]] [--ack] [--set-ta MAC --set-ra MAC --set-bssid MAC --set-addr4 MAC --set-seq N --set-frag N --set-duration N [--set-seq-fixed]]: direct raw 802.11 TX (no FCS, 10..4056B, COUNT 0=until Ctrl-C; seq increments per frame unless --set-seq-fixed)\n", stream);
  fputs("inject-test FILE SSID CHANNEL RAW_MPDU RATE COUNT [--bssid MAC] [--set-* overrides]: raw 802.11 TX after scanning SSID on CHANNEL; raw file excludes FCS\n", stream);
  fputs("deauth|teardown FILE CHANNEL BSSID TARGET [REASON [COUNT [INTERVAL_MS]]] [--disassoc] [--src MAC] [--rate R] [--width 20|40|40+|40-|80] [--seq N] [--frag N] [--duration N] [--ack|--no-ack]: deauth/disassoc teardown tester (COUNT 0=until Ctrl-C)\n", stream);
  fputs("nav-test FILE CHANNEL DURATION_US [COUNT [INTERVAL_MS]] [--type rts|cts|cts2self] [--ra MAC] [--ta MAC] [--rate R] [--width W]: virtual carrier-sense NAV tester\n", stream);
  fputs("beacon-gen FILE SSID CHANNEL [COUNT [INTERVAL_MS]] [--probe-resp] [--bssid MAC] [--ssid-list FILE] [--sweep] [--hidden] [--privacy] [--rsn] [--channel-ie] [--rate R] [--width W]: beacon/probe-response generator (COUNT 0=until Ctrl-C)\n", stream);
  fputs("auth-stress FILE BSSID CHANNEL [COUNT [INTERVAL_MS]] [--assoc|--both] [--src MAC] [--rotate-mac] [--ssid SSID] [--rate R] [--width W]: auth/association request generator\n", stream);
  fputs("btm-steer FILE CHANNEL CLIENT_MAC AP_BSSID [COUNT [INTERVAL_MS]] [--disassoc-imminent] [--disassoc-timer N] [--valid-interval N] [--candidate BSSID,CHANNEL[,PHY[,OPCLASS]]]...: 802.11v BTM Request steering tester (operating class derives from channel unless OPCLASS is given)\n", stream);
  fputs("eapol-logoff FILE CHANNEL AP_BSSID CLIENT_MAC [COUNT [INTERVAL_MS]] [--src MAC] [--eapol-version N] [--rate R] [--width W]: EAPOL-Logoff frame generator\n", stream);
  fputs("qos-test FILE SSID CHANNEL runs the bounded IP test with negotiated WMM/TID0; no HT rates\n", stream);
  fputs("qos-report-test FILE SSID CHANNEL adds firmware data ACK reports to the legacy-rate QoS test\n", stream);
  fputs("ht-test FILE SSID CHANNEL [MCS] runs the bounded HT20 IP test at MCS 0..7 (default 7); not a throughput benchmark\n", stream);
  fputs("ht-sgi-test FILE SSID CHANNEL [MCS] requests short-GI HT20 TX only to a supporting AP; experimental\n", stream);
  fputs("ht40-test FILE SSID 36..48|149..161 [MCS] requests fixed-MCS long-GI HT40 (default MCS0); experimental\n", stream);
  fputs("ht40-auto-test FILE SSID 36..48|149..161 [MCS] uses ACK-guided HT40 rate selection (default initial MCS0)\n", stream);
  fputs("fw40-rate-test FILE SSID 36..48|149..161 requests firmware-controlled HT40 MCS0..7 with RSSI feedback\n", stream);
  fputs("Global flags: --json (NDJSON telemetry), --mac random|XX:XX:XX:XX:XX:XX (custom MAC), --passphrase-fd N (pipe/socketpair secret input), --hw-crypto (HW AES CAM), --anqp (query ANQP during scan), --passpoint-realm REALM (match ANQP realm/domain), --passpoint-cred FILE (0600 JSON Passpoint credential store; env T2U_PASSPOINT_CRED), --passpoint-allow-fallback (allow explicit-flag fallback if no Passpoint match), --tdls-peer MAC (802.11z TDLS direct peer)\n", stream);
  fputs("anqp-scan FILE CHANNEL BSSID [--passpoint-realm REALM] [--passpoint-cred FILE]: query 802.11u/Passpoint ANQP GAS elements (base 7 + HS 2.0 Operator Friendly Name, WAN Metrics, Connection Capability, Operating Class, HS 2.0 Indication IE) and emit nai_realms (with EAP auth tuples) and an anqp JSON object; with --passpoint-cred also emits passpoint_selection credential id/method/reason\n", stream);
  fputs("Passpoint connect: connect FILE SSID [CHANNEL] --passpoint-cred FILE [--passpoint-realm REALM] [--passphrase-fd N]: queries ANQP on 802.1X candidates, selects credential by realm/domain match and EAP intersection (TLS > PEAP/TTLS > FAST/TEAP > PWD, then priority desc, never silent downgrade), fills secCfg EAP fields unless overridden by explicit --eap/--identity/etc. flags (explicit flags win; --eap restricts method match). Default fails before association if no match; no passwords are stored in FILE (EAP password comes from --passphrase-fd or TTY prompt). Without --passpoint-allow-fallback, non-matching providers are never associated.\n", stream);
  fputs("dpp-bootstrap [CHANNEL]: generate an ephemeral P-256 Wi-Fi Easy Connect (DPP) QR bootstrap URI\n", stream);
  fputs("Onboarding flags: --wps-pbc (WPS push-button), --wps-pin-fd N (read authorized 8-digit WPS PIN from fd >= 3), --dpp-uri URI (Wi-Fi Easy Connect DPP QR URI)\n", stream);
  fputs("PHY tuning flags: --tx-power-cap DBM (0..30, cap-down only), --rts-threshold N (0..2347), --cts-to-self, --retry-limit SHORT:LONG (1..63 each), --short-preamble, --tx-ldpc (gated on AP RX-LDPC), --obss-intolerant\n", stream);
  fputs("Lab override flags: --force-dfs-tx (allow TX on DFS 52-144 ch%4==0 for AP/IBSS/mesh/repeater/inject/STA; no CAC/radar detection; conservative DFS TX power caps apply), --tx-power-override DBM (0..63 dBm fixed power index = min(63, 2*DBM); overrides EFUSE/regional/--tx-power-cap caps; conflicts with --tx-power-cap), --inject-any-addr (inject-test skips SSID/--bssid scan filters, allows broadcast/zero --bssid, bypasses own-MAC address filter and allows mismatched/spoofed frame Addr1..4/BSSID bytes as crafted)\n", stream);
  fputs("Sidecar flags (STA session commands only): --monitor-pcap PATH (DLT 127 Radiotap pcap of STA RX + EAPOL/SW TX, O_CREAT|O_TRUNC|O_NOFOLLOW 0600; never '-') and --keylog PATH (0600 Wireshark 80211_keys UAT file with own-session PMK)\n", stream);
  fputs("AP flags (ap-local/ap-test/ap-share-test/p2p-go): --ap-width 20|40|40+|40-|80 (5G VHT80=433Mbps), --acs (or channel 'auto'), --open, --owe, --owe-transition HIDDEN_SSID, --extra-ssid NAME, --ft (802.11r AP), --wps-registrar [--wps-pin-fd N] (ap-local/ap-test), --anqp-domain DOMAIN (802.11u ANQP), --sta-rate-limit KBPS, --wds, --wpa3, --wpa2-wpa3, --pmf optional|required|off, --csa SECONDS:CHANNEL (announce IE 37 and switch), --dhcp-range START-END, --dhcp-lease SEC, --dhcp-dns IP, --ap-bssid MAC, --clone-pcap FILE|--clone-hex HEX [--clone-ssid|--clone-bssid|--clone-security|--clone-channel CHANNEL], --hw-crypto, --mac\n", stream);
  fputs("WPA3-Enterprise AP (--wpa3-ent on ap-local/ap-test/ap-share-test only): RSN AKM 00-0F-AC:5 (802.1X-SHA256), CCMP-128, PMF required (MFPC|MFPR, BIP-CMAC-128). Requires --eap-server-cert FILE (PEM server cert + chain) and --eap-server-key FILE (PEM private key) plus either --eap-server-ca FILE (client cert CA verification) or --eap-server-no-verify (explicit opt-out of client cert chain verification). Optional: --eap-server-identity ID (exact EAP identity allowlist). Supported EAP method: EAP-TLS only. Conflicts: --wpa3, --wpa2-wpa3, --open, --owe, --owe-transition, --wps-registrar, --ft, --extra-ssid, --passphrase-fd, station --eap/--pmf off|optional, cloned security, p2p-go. 802.11 Open System authentication, EAPOL-Start/EAP, then 4-way handshake; data port stays blocked until 4-way completes; EAPOL-Logoff tears down PTK/PMK.\n", stream);
  fputs("Association commands accept --bssid MAC, --open (open Wi-Fi), --wep (explicit legacy WEP-40/104 opt-in, SW crypto only, broken), --wpa1 (explicit legacy WPA1-TKIP opt-in, SW crypto only), --wpa3 (SAE), --owe (RFC 8110 Enhanced Open), --ft (802.11r Fast BSS Transition), --roam-rssi DBM (active 11k/11v roaming below threshold, -95..-20), --pmf optional|required|off, --hw-crypto (HW AES CAM), and 802.1X: --eap peap|ttls|tls|pwd|fast|teap --identity USER [--anon-identity ID] [--ca-cert PATH|--no-ca-verify] [--eap-domain-match DOMAIN] [--client-cert PATH --private-key PATH] [--pac-file PATH] [--phase2 STR]\n", stream);
  fputs("Tunnel/connect commands also accept --default-route (split /1 IPv4+IPv6 default route) and --dns auto|IP1[,IP2] (session-scoped macOS DNS)\n", stream);
  fputs("ibss FILE SSID CHANNEL [SECONDS]: start an IEEE 802.11 IBSS (Ad-Hoc) network (192.168.78.1 ARP/ICMP responder)\n", stream);
  fputs("mesh FILE MESH_ID CHANNEL [SECONDS] [--mesh-ip IP]: start an IEEE 802.11s Mesh node (non-DFS only, MPM/HWMP/4-addr data, 192.168.80.x ARP/ICMP)\n", stream);
  fputs("p2p-scan FILE [SECONDS]: active Wi-Fi Direct P2P discovery on social channels 1, 6, 11\n", stream);
  fputs("p2p-go FILE SSID_SUFFIX CHANNEL: start a Wi-Fi Direct Group Owner (DIRECT-xx-SUFFIX) with multi-client WPA2/WMM/PS\n", stream);
  fputs("repeater FILE UPSTREAM_SSID LOCAL_SSID [CHANNEL] [--open] [--passphrase-fd N] [--ap-open | --ap-passphrase-fd N] [--wds]: concurrent same-channel dual-VIF AP+STA repeater (non-DFS only, L3 NAT 192.168.79.2..17, proxy-ARP)\n", stream);
  fputs("rekey-test FILE SSID CHANNEL requests one pairwise-only key renewal, then verifies protected DHCP/IP data\n", stream);
  fputs("ht-auto-test FILE SSID CHANNEL [MCS] enables ACK-guided HT20 rate selection (default initial MCS0)\n", stream);
  fputs("fw-tunnel-test|fw-tunnel-reconnect-test FILE SSID CHANNEL [TEST_IP [SECONDS]] enables firmware HT20 rates for one or two tunnel windows\n", stream);
  fputs("fw-connect FILE SSID CHANNEL [TEST_IP] maintains a foreground firmware-HT20 connection with cleanup-gated recovery until Ctrl-C or terminal failure\n", stream);
  fputs("fw40-connect FILE SSID 36..48|149..161 [TEST_IP] uses the same maintained loop with firmware-HT40\n", stream);
  fputs("connect FILE SSID [CHANNEL] picks the access point and the fastest mode (VHT80 to legacy), prints the choice, falls back if setup fails, and then maintains the connection like fw-connect with destination 'all'\n", stream);
  fputs("connect also accepts --dfs-client to join a DFS-channel (52-64, 100-144) AP already radiating beacons (client no-IR); default stays non-DFS. CSA follows the AP channel switch in-station.\n", stream);
  fputs("Station options: --power-save (TIM/Null-PM/PS-Poll), --uapsd (QoS Null triggers), --bg-scan SEC (1..3600 passive off-channel 60ms dwell, emits bg_beacon NDJSON), --frag-threshold N (256..2346 even TX fragmentation)\n", stream);
  fputs("auto-bench takes the fw-bench arguments, with CHANNEL 'auto' for every transmit channel, and measures the mode that connect picks\n", stream);
  fputs("fw-bench FILE SSID CHANNEL PEER_IP|gateway [SECONDS] measures RTT, upload and download through the fw-tunnel-test data loop, without utun or administrator rights; run tests/bench-peer.py on the peer (SECONDS per direction 1..10, default 10)\n", stream);
  fputs("fw40-bench takes the fw-bench arguments and measures firmware-HT40 on channels 36-48 and 149-161\n", stream);
  fputs("vht40-rate-test|vht40-connect|vht40-bench and vht80-* take the fw40-* arguments and use VHT rates at 40 or 80 MHz, or the widest narrower mode the AP offers; experimental\n", stream);
  fputs("Tunnel TEST_IP may be 'all' for interface-bound IPv4 unicast/multicast; system default route and DNS stay unchanged\n", stream);
}

int main(int argc, char **argv) {
  atexit(wpsDppWipeGlobal);
  setvbuf(stdout, NULL, _IOLBF, 0);
  struct sigaction sigAct = {0};
  sigAct.sa_handler = interruptTest;
  sigemptyset(&sigAct.sa_mask);
  sigAct.sa_flags = 0; // No SA_RESTART so blocking reads exit promptly on SIGINT/SIGTERM.
  sigaction(SIGINT, &sigAct, NULL);
  sigaction(SIGTERM, &sigAct, NULL);
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
    printUsage(stdout, argv[0]);
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "selftest") == 0) return selftest();
  char wideCommand[32];
  if (argc >= 2 && (!strncmp(argv[1], "vht40-", 6) || !strncmp(argv[1], "vht80-", 6))) {
    vhtTest = true; vht80Test = argv[1][3] == '8';
    snprintf(wideCommand, sizeof(wideCommand), "fw40-%s", argv[1] + 6);
    argv[1] = wideCommand;
  }
  if ((argc == 2 || argc == 3) && strcmp(argv[1], "monitor-channels") == 0) {
    unsigned width = 20;
    if (argc == 3 && (!parseU32Range(argv[2], 20, 80, &width) ||
                      (width != 20 && width != 40 && width != 80))) return 2;
    bool first = true;
    for (unsigned i = 0; i < COUNT(channels); i++) {
      unsigned center, subchannel;
      if (!capturePlan(channels[i], (unsigned)width, &center, &subchannel)) continue;
      printf("%s%u", first ? "" : " ", channels[i]); first = false;
    }
    putchar('\n');
    return 0;
  }
  int endFlagsAt = INT_MAX;
  injectTestMode = argc >= 2 && !strcmp(argv[1], "inject-test");
  bool cloneSelExplicit = false, cloneSelSsid = false, cloneSelBssid = false, cloneSelSecurity = false;
  unsigned cloneChannelOverride = 0;
  bool cloneChannelOverrideSet = false;
  char *normArgv[8];
  char normSsidBuf[33], normChanBuf[16];
  // Parse global flags anywhere on the command line until "--" (--json, --mac, --passphrase-fd, --ap-width, --wpa2-wpa3, --csa).
  if (argc >= 2 && strcmp(argv[1], "monitor-channels") != 0) {
    int out = 1;
    bool endFlags = false;
    for (int i = 1; i < argc; ) {
      if (!endFlags && !strcmp(argv[i], "--")) {
        endFlags = true; endFlagsAt = out; i++;
      } else if (!endFlags && !strcmp(argv[i], "--json")) {
        jsonOutput = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--mac")) {
        if (i + 1 >= argc || !parseMacOption(argv[i + 1])) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--passphrase-fd")) {
        unsigned fd = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 3, INT_MAX, &fd)) return 2;
        passphraseFd = (int)fd; i += 2;
      } else if (!endFlags && (!strcmp(argv[i], "--monitor-pcap") || !strcmp(argv[i], "--keylog"))) {
        char *dst = !strcmp(argv[i], "--monitor-pcap") ? sidecarPcapPath : sidecarKeylogPath;
        if (i + 1 >= argc || !argv[i + 1][0] || !strcmp(argv[i + 1], "-") ||
            strlen(argv[i + 1]) >= sizeof(sidecarPcapPath) || dst[0]) return 2;
        snprintf(dst, sizeof(sidecarPcapPath), "%s", argv[i + 1]); i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--ap-bssid")) {
        if (i + 1 >= argc || !(responderIsApCommand(argv[1]) || !strcmp(argv[1], "lookalike-ap")) ||
            apCfg.apBssidSet || !responderParseBssidArg(argv[i + 1], apCfg.apBssid)) return 2;
        apCfg.apBssidSet = true; i += 2;
      } else if (!endFlags && (!strcmp(argv[i], "--clone-pcap") || !strcmp(argv[i], "--clone-hex"))) {
        if (i + 1 >= argc || !responderIsApCommand(argv[1]) || apCfg.cloneActive) return 2;
        struct ResponderCloneInfo ci;
        if (!strcmp(argv[i], "--clone-pcap")) {
          char err[192];
          if (responderLoadClonePcap(argv[i + 1], &ci, err, sizeof(err))) {
            fprintf(stderr, "%s\n", err); return 2;
          }
        } else {
          uint8_t raw[8192];
          size_t rawLen = 0;
          if (!responderParseHex(argv[i + 1], raw, sizeof(raw), &rawLen) ||
              responderParseCloneBytes(raw, rawLen, &ci) != 1) {
            fputs("clone: --clone-hex must be a Beacon/Probe Response MPDU or PCAP in hex\n", stderr);
            return 2;
          }
        }
        responderApplyCloneInfo(&apCfg, &ci, true, true, true);
        i += 2;
      } else if (!endFlags && (!strcmp(argv[i], "--clone-ssid") || !strcmp(argv[i], "--clone-bssid") ||
                               !strcmp(argv[i], "--clone-security"))) {
        if (!(responderIsApCommand(argv[1]) || !strcmp(argv[1], "lookalike-ap"))) return 2;
        cloneSelExplicit = true;
        if (!strcmp(argv[i], "--clone-ssid")) cloneSelSsid = true;
        else if (!strcmp(argv[i], "--clone-bssid")) cloneSelBssid = true;
        else cloneSelSecurity = true;
        i++;
      } else if (!endFlags && !strcmp(argv[i], "--clone-channel")) {
        unsigned ch = 0;
        if (i + 1 >= argc || !(responderIsApCommand(argv[1]) || !strcmp(argv[1], "lookalike-ap")) ||
            cloneChannelOverrideSet || !parseU32Range(argv[i + 1], 1, UINT_MAX, &ch) || !apChannel(ch)) return 2;
        cloneChannelOverride = ch; cloneChannelOverrideSet = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--ssid") && !strcmp(argv[1], "karma")) {
        if (i + 1 >= argc || karmaCfg.hasSsidOverride ||
            !argv[i + 1][0] || strlen(argv[i + 1]) > 32) return 2;
        karmaCfg.hasSsidOverride = true;
        karmaCfg.ssidOverrideLen = (uint8_t)strlen(argv[i + 1]);
        memcpy(karmaCfg.ssidOverride, argv[i + 1], karmaCfg.ssidOverrideLen);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--bssid") && !strcmp(argv[1], "karma")) {
        if (i + 1 >= argc || karmaCfg.bssidSet ||
            !responderParseBssidArg(argv[i + 1], karmaCfg.bssid)) return 2;
        karmaCfg.bssidSet = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--privacy") && !strcmp(argv[1], "karma")) {
        karmaCfg.privacy = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--beacon") && !strcmp(argv[1], "karma")) {
        karmaCfg.beacon = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--beacon-interval") && !strcmp(argv[1], "karma")) {
        unsigned ms = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 10, 60000, &ms)) return 2;
        karmaCfg.beacon = true; karmaCfg.beaconIntervalMs = ms; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--max-ssids") && !strcmp(argv[1], "karma")) {
        unsigned n = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 1, KARMA_MAX_SSIDS, &n)) return 2;
        karmaCfg.maxSsids = n; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--rate-limit") && !strcmp(argv[1], "karma")) {
        unsigned ms = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 0, 3600000ul, &ms)) return 2;
        karmaCfg.rateLimitMs = ms; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--width") && !strcmp(argv[1], "karma")) {
        if (i + 1 >= argc) return 2;
        unsigned w = 0; int dir = 0;
        if (!parseWidthSpec(argv[i + 1], &w, &dir) || w != 20 || dir != 0) return 2;
        karmaCfg.width = 20; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--rate") && !strcmp(argv[1], "karma")) {
        unsigned r = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 0, 53, &r)) return 2;
        karmaCfg.rate = r; karmaCfg.rateSet = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--ap-width")) {
        if (i + 1 >= argc || !parseWidthSpec(argv[i + 1], &apCfg.width, &apCfg.secondaryDir)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--wpa2-wpa3")) {
        apCfg.transitionMode = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--wpa3-ent")) {
        if (apCfg.wpa3EntMode) return 2;
        apCfg.wpa3EntMode = true; apCfg.eapServer.enabled = true; i++;
      } else if (!endFlags && (!strcmp(argv[i], "--eap-server-cert") || !strcmp(argv[i], "--eap-server-key") ||
                              !strcmp(argv[i], "--eap-server-ca") || !strcmp(argv[i], "--eap-server-identity"))) {
        if (i + 1 >= argc || !argv[i + 1][0] || !strcmp(argv[i + 1], "-")) return 2;
        char *dst = !strcmp(argv[i], "--eap-server-cert") ? apCfg.eapServer.certPath :
                    !strcmp(argv[i], "--eap-server-key") ? apCfg.eapServer.keyPath :
                    !strcmp(argv[i], "--eap-server-ca") ? apCfg.eapServer.caPath : apCfg.eapServer.identity;
        size_t cap = dst == apCfg.eapServer.identity ? sizeof(apCfg.eapServer.identity) : sizeof(apCfg.eapServer.certPath);
        if (dst[0] || strlen(argv[i + 1]) >= cap) return 2;
        snprintf(dst, cap, "%s", argv[i + 1]); i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--eap-server-no-verify")) {
        if (apCfg.eapServer.noVerify) return 2;
        apCfg.eapServer.noVerify = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--csa")) {
        if (i + 1 >= argc || !parseCsaSpec(argv[i + 1], &apCfg.csaAfter, &apCfg.csaChannel)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--acs")) {
        apCfg.acsMode = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--wds")) {
        apCfg.wdsMode = true; repeaterCfg.wds = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--owe-transition")) {
        if (i + 1 >= argc || !argv[i + 1][0] || strlen(argv[i + 1]) > 32) return 2;
        snprintf(apCfg.oweTransitionSsid, sizeof(apCfg.oweTransitionSsid), "%s", argv[i + 1]);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--extra-ssid")) {
        if (i + 1 >= argc || !argv[i + 1][0] || strlen(argv[i + 1]) > 32) return 2;
        snprintf(apCfg.extraSsid, sizeof(apCfg.extraSsid), "%s", argv[i + 1]);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--anqp-domain")) {
        if (i + 1 >= argc || apCfg.anqpDomain[0] || !apValidAnqpDomain(argv[i + 1])) return 2;
        snprintf(apCfg.anqpDomain, sizeof(apCfg.anqpDomain), "%s", argv[i + 1]);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--wps-registrar")) {
        if (apCfg.wpsRegistrar) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
        apCfg.wpsRegistrar = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--sta-rate-limit")) {
        unsigned kbps = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 0, 1000000ul, &kbps)) return 2;
        apCfg.staRateLimitKbps = kbps; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--dhcp-range")) {
        if (i + 1 >= argc || !parseDhcpRange(argv[i + 1], &apCfg.dhcpStart, &apCfg.dhcpEnd)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--dhcp-lease")) {
        unsigned sec = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 30, 604800ul, &sec)) return 2;
        apCfg.dhcpLeaseSec = sec; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--dhcp-dns")) {
        if (i + 1 >= argc || !parseIpv4Addr(argv[i + 1], &apCfg.dhcpDns)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--dfs-client")) {
        dfsClientOptIn = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--power-save")) {
        psDefragCfg.powerSave = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--uapsd")) {
        psDefragCfg.uapsd = true; psDefragCfg.powerSave = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--bg-scan")) {
        unsigned s = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 1, 3600ul, &s) || !staPsValidBgScanSec(s)) return 2;
        psDefragCfg.bgScanSec = s; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--frag-threshold")) {
        unsigned n = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 256, 2346ul, &n) || !staPsValidFragThreshold(n)) return 2;
        psDefragCfg.fragThreshold = n; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--tx-power-cap")) {
        if (i + 1 >= argc || !phyTuneParseTxPowerCap(argv[i + 1], &phyTuneCfg.txPowerCapDbm)) return 2;
        phyTuneCfg.hasTxPowerCap = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--tx-power-override")) {
        if (i + 1 >= argc || !phyTuneParseTxPowerOverride(argv[i + 1], &phyTuneCfg.txPowerOverrideDbm)) return 2;
        phyTuneCfg.hasTxPowerOverride = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--force-dfs-tx")) {
        forceDfsTx = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--inject-any-addr")) {
        injectAnyAddr = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--rts-threshold")) {
        if (i + 1 >= argc || !phyTuneParseRtsThreshold(argv[i + 1], &phyTuneCfg.rtsThreshold)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--cts-to-self")) {
        phyTuneCfg.ctsToSelf = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--retry-limit")) {
        if (i + 1 >= argc || !phyTuneParseRetryLimit(argv[i + 1], &phyTuneCfg.shortRetryLimit,
                                                     &phyTuneCfg.longRetryLimit)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--short-preamble")) {
        phyTuneCfg.shortPreamble = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--tx-ldpc")) {
        phyTuneCfg.txLdpc = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--obss-intolerant")) {
        phyTuneCfg.obssIntolerant = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--ft")) {
        ftOptIn = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--roam-rssi")) {
        int dbm = 0;
        if (i + 1 >= argc || !parseI32Range(argv[i + 1], -95, -20, &dbm)) return 2;
        roamRssiEnabled = true; roamRssiThreshold = dbm; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--anqp")) {
        anqpScanOptIn = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--passpoint-realm")) {
        if (i + 1 >= argc || passpointRealm[0] || !anqpValidRealmArg(argv[i + 1])) return 2;
        snprintf(passpointRealm, sizeof(passpointRealm), "%s", argv[i + 1]);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--passpoint-cred")) {
        if (i + 1 >= argc || !argv[i + 1][0] || !strcmp(argv[i + 1], "-") ||
            strlen(argv[i + 1]) >= sizeof(ppCredPath) || ppCredPath[0]) return 2;
        snprintf(ppCredPath, sizeof(ppCredPath), "%s", argv[i + 1]);
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--passpoint-allow-fallback")) {
        if (ppAllowFallback) return 2;
        ppAllowFallback = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--tdls-peer")) {
        if (i + 1 >= argc) return 2;
        const char *address = argv[i + 1];
        if (strlen(address) != 17 || hwaddr_aton(address, tdlsCfg.peerMac) ||
            (tdlsCfg.peerMac[0] & 1) || !memcmp(tdlsCfg.peerMac, (const uint8_t[6]){0}, 6)) return 2;
        tdlsCfg.enabled = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--ap-open")) {
        repeaterCfg.apOpen = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--ap-passphrase-fd")) {
        unsigned fd = 0;
        if (i + 1 >= argc || !parseU32Range(argv[i + 1], 3, INT_MAX, &fd)) return 2;
        repeaterCfg.apPassphraseFd = (int)fd; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--mesh-ip")) {
        if (i + 1 >= argc || meshCfg.ip || !parseIpv4Addr(argv[i + 1], &meshCfg.ip)) return 2;
        i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--wps-pbc")) {
        if (wpsDppCfg.wpsPbc) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
        wpsDppCfg.wpsPbc = true; i++;
      } else if (!endFlags && !strcmp(argv[i], "--wps-pin-fd")) {
        unsigned fd = 0;
        if (i + 1 >= argc || wpsDppCfg.wpsPinSet || !parseU32Range(argv[i + 1], 3, INT_MAX, &fd)) {
          wpsDppWipeConfig(&wpsDppCfg); return 2;
        }
        wpsDppCfg.wpsPinFd = (int)fd;
        wpsDppCfg.wpsPinSet = true; i += 2;
      } else if (!endFlags && !strcmp(argv[i], "--dpp-uri")) {
        if (i + 1 >= argc || wpsDppCfg.dppUriSet || !argv[i + 1][0] ||
            strlen(argv[i + 1]) >= sizeof(wpsDppCfg.dppUri)) {
          wpsDppWipeConfig(&wpsDppCfg);
          return 2;
        }
        struct dpp_global *checkDpp = dpp_global_init(NULL);
        int ok = checkDpp ? dppParseQrUri(checkDpp, argv[i + 1], NULL) : -1;
        if (checkDpp) dpp_global_deinit(checkDpp);
        if (ok != 0) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
        snprintf(wpsDppCfg.dppUri, sizeof(wpsDppCfg.dppUri), "%s", argv[i + 1]);
        wpsDppCfg.dppUriSet = true; i += 2;
      } else {
        argv[out++] = argv[i++];
      }
    }
    argc = out;
    if (argc < 2) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
  }
  // Parse optional trailing/interleaved station/AP flags (after command, FILE, SSID).
  if (phyTuneCfg.hasTxPowerCap && phyTuneCfg.hasTxPowerOverride) {
    fputs("--tx-power-cap and --tx-power-override cannot be combined\n", stderr);
    return 2;
  }
  if (argc >= 2 && !strcmp(argv[1], "dpp-bootstrap")) {
    if (argc > 3 || wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet) {
      wpsDppWipeConfig(&wpsDppCfg);
      return 2;
    }
    unsigned dppCh = 0;
    if (argc == 3 && !parseU32Range(argv[2], 1, UINT_MAX, &dppCh)) return 2;
    int rc = dppBootstrapCommand(dppCh, jsonOutput);
    wpsDppWipeConfig(&wpsDppCfg);
    return rc;
  }
  bool labMode = labIsCommand(argv[1]);
  if (labMode) {
    int labRc = labParseCommand(argc, argv, &labCfg);
    if (labRc) { wpsDppWipeConfig(&wpsDppCfg); return labRc; }
  }
  bool anySecFlag = false;
  bool cloneApCmd = apCfg.cloneActive && responderIsApCommand(argv[1]);
  if ((argc >= 5 || (cloneApCmd && argc >= 3)) && !labMode && strcmp(argv[1], "monitor") != 0 &&
      strcmp(argv[1], "survey") != 0 &&
      strcmp(argv[1], "monitor-inject") != 0 && strcmp(argv[1], "inject") != 0 &&
      strcmp(argv[1], "anqp-scan") != 0) {
    int out = cloneApCmd ? 3 : 4;
    for (int i = out; i < argc; ) {
      if (i >= endFlagsAt) {
        argv[out++] = argv[i++];
      } else if (!strcmp(argv[i], "--bssid")) {
        if (i + 1 >= argc) return 2;
        const char *address = argv[i + 1];
        if (strlen(address) != 17 || hwaddr_aton(address, selectedBssid) ||
            (!(injectAnyAddr && injectTestMode) && ((selectedBssid[0] & 1) || !memcmp(selectedBssid, (const uint8_t[6]){0}, 6)))) return 2;
        bssidSelected = true; i += 2;
      } else if (!strcmp(argv[i], "--open")) {
        secCfg.openMode = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--wpa1")) {
        secCfg.wpa1Mode = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--wep")) {
        secCfg.wepMode = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--wpa3")) {
        secCfg.wpa3Mode = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--owe")) {
        secCfg.oweMode = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--no-ca-verify")) {
        secCfg.eapNoCaVerify = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--hw-crypto")) {
        hwCryptoCfg.enabled = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--default-route")) {
        tunnel.defaultRoute = true; anySecFlag = true; i++;
      } else if (!strcmp(argv[i], "--dns") && i + 1 < argc) {
        if (!argv[i + 1][0] || strlen(argv[i + 1]) >= sizeof(tunnel.dnsSpec)) return 2;
        snprintf(tunnel.dnsSpec, sizeof(tunnel.dnsSpec), "%s", argv[i + 1]);
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--pmf") && i + 1 < argc) {
        if (!strcmp(argv[i + 1], "optional")) secCfg.pmfMode = PMF_OPTIONAL;
        else if (!strcmp(argv[i + 1], "required")) secCfg.pmfMode = PMF_REQUIRED;
        else if (!strcmp(argv[i + 1], "off")) secCfg.pmfMode = PMF_OFF;
        else return 2;
        secCfg.pmfExplicit = true;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--eap") && i + 1 < argc) {
        if (!strcmp(argv[i + 1], "peap")) secCfg.eapMode = EAP_MODE_PEAP;
        else if (!strcmp(argv[i + 1], "ttls")) secCfg.eapMode = EAP_MODE_TTLS;
        else if (!strcmp(argv[i + 1], "tls")) secCfg.eapMode = EAP_MODE_TLS;
        else if (!strcmp(argv[i + 1], "pwd")) secCfg.eapMode = EAP_MODE_PWD;
        else if (!strcmp(argv[i + 1], "fast")) secCfg.eapMode = EAP_MODE_FAST;
        else if (!strcmp(argv[i + 1], "teap")) secCfg.eapMode = EAP_MODE_TEAP;
        else return 2;
        ppExplicitFlags |= PP_EXP_EAP;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--identity") && i + 1 < argc) {
        if (!argv[i + 1][0] || strlen(argv[i + 1]) >= sizeof(secCfg.eapIdentity)) return 2;
        snprintf(secCfg.eapIdentity, sizeof(secCfg.eapIdentity), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_IDENTITY;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--anon-identity") && i + 1 < argc) {
        if (strlen(argv[i + 1]) >= sizeof(secCfg.eapAnonIdentity)) return 2;
        snprintf(secCfg.eapAnonIdentity, sizeof(secCfg.eapAnonIdentity), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_ANON_IDENTITY;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--ca-cert") && i + 1 < argc) {
        if (strlen(argv[i + 1]) >= sizeof(secCfg.eapCaCert)) return 2;
        snprintf(secCfg.eapCaCert, sizeof(secCfg.eapCaCert), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_CA_CERT;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--eap-domain-match") && i + 1 < argc) {
        if (!argv[i + 1][0] || strlen(argv[i + 1]) >= sizeof(secCfg.eapDomainSuffix) ||
            !anqpValidRealmArg(argv[i + 1])) return 2;
        snprintf(secCfg.eapDomainSuffix, sizeof(secCfg.eapDomainSuffix), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_DOMAIN_MATCH;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--client-cert") && i + 1 < argc) {
        if (strlen(argv[i + 1]) >= sizeof(secCfg.eapClientCert)) return 2;
        snprintf(secCfg.eapClientCert, sizeof(secCfg.eapClientCert), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_CLIENT_CERT;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--private-key") && i + 1 < argc) {
        if (strlen(argv[i + 1]) >= sizeof(secCfg.eapPrivateKey)) return 2;
        snprintf(secCfg.eapPrivateKey, sizeof(secCfg.eapPrivateKey), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_PRIVATE_KEY;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--phase2") && i + 1 < argc) {
        if (strlen(argv[i + 1]) >= sizeof(secCfg.eapPhase2)) return 2;
        snprintf(secCfg.eapPhase2, sizeof(secCfg.eapPhase2), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_PHASE2;
        anySecFlag = true; i += 2;
      } else if (!strcmp(argv[i], "--pac-file") && i + 1 < argc) {
        if (secCfg.eapPacFile[0] || !argv[i + 1][0] ||
            !strcmp(argv[i + 1], "-") || !strncmp(argv[i + 1], "blob://", 7) ||
            strlen(argv[i + 1]) >= sizeof(secCfg.eapPacFile)) {
          wpsDppWipeConfig(&wpsDppCfg);
          return 2;
        }
        snprintf(secCfg.eapPacFile, sizeof(secCfg.eapPacFile), "%s", argv[i + 1]);
        ppExplicitFlags |= PP_EXP_PAC_FILE;
        anySecFlag = true; i += 2;
      } else {
        argv[out++] = argv[i++];
      }
    }
    argc = out;
  }
  // Normalize lookalike-ap and clone-enabled AP commands into the regular
  // ap-local/ap-test/ap-share-test/p2p-go positional form. Clone flags may
  // omit SSID/CHANNEL; explicit positional values override cloned ones.
  if (cloneSelExplicit) {
    apCfg.cloneUseSsid = cloneSelSsid;
    apCfg.cloneUseBssid = cloneSelBssid;
    apCfg.cloneUseSecurity = cloneSelSecurity;
  }
  if ((cloneSelExplicit || cloneChannelOverrideSet) && !apCfg.cloneActive &&
      !(argc >= 2 && !strcmp(argv[1], "lookalike-ap"))) return 2;
  if (argc >= 2 && !strcmp(argv[1], "lookalike-ap")) {
    if (argc < 4 || argc > 6) return 2;
    struct ResponderCloneInfo ci;
    char err[192];
    if (responderLoadClonePcap(argv[3], &ci, err, sizeof(err))) {
      fprintf(stderr, "%s\n", err); return 2;
    }
    responderApplyCloneInfo(&apCfg, &ci, true, true, true);
    if (cloneSelExplicit) {
      apCfg.cloneUseSsid = cloneSelSsid;
      apCfg.cloneUseBssid = cloneSelBssid;
      apCfg.cloneUseSecurity = cloneSelSecurity;
    }
    const char *ssidArg = argc >= 5 ? argv[4] : NULL;
    if (!ssidArg && apCfg.cloneUseSsid && apCfg.cloneSsidLen) {
      memcpy(normSsidBuf, apCfg.cloneSsid, apCfg.cloneSsidLen);
      normSsidBuf[apCfg.cloneSsidLen] = 0;
      ssidArg = normSsidBuf;
    }
    if (!ssidArg || !*ssidArg || strlen(ssidArg) > 32) {
      fputs("lookalike-ap: clone source has no usable SSID; pass SSID\n", stderr); return 2;
    }
    unsigned channel = 0;
    if (argc >= 6) {
      if (!parseU32Range(argv[5], 1, UINT_MAX, &channel) || !apChannel(channel)) return 2;
    } else if (cloneChannelOverrideSet) channel = cloneChannelOverride;
    else channel = apCfg.cloneChannel;
    if (!apChannel(channel)) {
      fputs("lookalike-ap: clone source has no valid channel; pass CHANNEL\n", stderr); return 2;
    }
    snprintf(normChanBuf, sizeof(normChanBuf), "%u", channel);
    normArgv[0] = argv[0]; normArgv[1] = (char *)"ap-local"; normArgv[2] = argv[2];
    normArgv[3] = (char *)ssidArg; normArgv[4] = normChanBuf;
    argv = normArgv; argc = 5;
  } else if (argc >= 2 && responderIsApCommand(argv[1]) && apCfg.cloneActive) {
    const char *cmd = argv[1];
    bool share = !strcmp(cmd, "ap-share-test");
    if (argc < (share ? 4 : 3) || argc > 6) return 2;
    const char *ssidArg = NULL, *chanArg = NULL, *extraArg = NULL;
    if (share) {
      if (argc == 6) { ssidArg = argv[3]; chanArg = argv[4]; extraArg = argv[5]; }
      else if (argc == 5) { ssidArg = argv[3]; extraArg = argv[4]; }
      else extraArg = argv[3];
    } else {
      if (argc >= 4) ssidArg = argv[3];
      if (argc >= 5) chanArg = argv[4];
      if (argc == 6) extraArg = argv[5];
    }
    if (!ssidArg && apCfg.cloneUseSsid && apCfg.cloneSsidLen) {
      memcpy(normSsidBuf, apCfg.cloneSsid, apCfg.cloneSsidLen);
      normSsidBuf[apCfg.cloneSsidLen] = 0;
      ssidArg = normSsidBuf;
    }
    if (!ssidArg || !*ssidArg || strlen(ssidArg) > 32) {
      fputs("clone: no SSID supplied by clone source; pass SSID\n", stderr); return 2;
    }
    unsigned channel = 0;
    if (chanArg) {
      if (!parseU32Range(chanArg, 1, UINT_MAX, &channel) || !apChannel(channel)) return 2;
    } else if (cloneChannelOverrideSet) channel = cloneChannelOverride;
    else channel = apCfg.cloneChannel;
    if (!apChannel(channel)) {
      fputs("clone: no valid channel supplied by clone source; pass CHANNEL\n", stderr); return 2;
    }
    snprintf(normChanBuf, sizeof(normChanBuf), "%u", channel);
    normArgv[0] = argv[0]; normArgv[1] = argv[1]; normArgv[2] = argv[2];
    normArgv[3] = (char *)ssidArg; normArgv[4] = normChanBuf;
    normArgv[5] = (char *)extraArg;
    argv = normArgv; argc = extraArg ? 6 : 5;
  } else if ((cloneSelExplicit || cloneChannelOverrideSet) && !apCfg.cloneActive) {
    return 2;
  }
  if (secCfg.wpa1Mode && (secCfg.openMode || secCfg.wepMode || secCfg.wpa3Mode || secCfg.oweMode || ftOptIn ||
      roamRssiEnabled || secCfg.eapMode != EAP_MODE_NONE || secCfg.pmfMode == PMF_REQUIRED ||
      psDefragCfg.fragThreshold || hwCryptoCfg.enabled)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.wepMode && (secCfg.openMode || secCfg.wpa1Mode || secCfg.wpa3Mode || secCfg.oweMode || ftOptIn ||
      roamRssiEnabled || repeaterCfg.wds || sidecarKeylogPath[0] ||
      secCfg.eapMode != EAP_MODE_NONE || secCfg.pmfMode == PMF_REQUIRED ||
      psDefragCfg.fragThreshold || hwCryptoCfg.enabled ||
      wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  const char *ppCmd = argc > 1 ? argv[1] : "";
  bool ppScanCmd = !strcmp(ppCmd, "scan");
  bool ppAnqpCmd = !strcmp(ppCmd, "anqp-scan");
  bool ppStaCmd = !strcmp(ppCmd, "connect") || !strcmp(ppCmd, "fw-connect") || !strcmp(ppCmd, "fw40-connect") ||
    !strcmp(ppCmd, "fw-tunnel-test") || !strcmp(ppCmd, "fw-tunnel-reconnect-test") ||
    !strcmp(ppCmd, "ip-test") || !strcmp(ppCmd, "tunnel-test") || !strcmp(ppCmd, "tunnel-reconnect-test") ||
    !strcmp(ppCmd, "data-test") || !strcmp(ppCmd, "wpa-test") || !strcmp(ppCmd, "renew-test") ||
    !strcmp(ppCmd, "reconnect-test") || !strcmp(ppCmd, "rekey-test") || !strcmp(ppCmd, "qos-test") ||
    !strcmp(ppCmd, "ht-test") || !strcmp(ppCmd, "ht-auto-test") || !strcmp(ppCmd, "ht40-test") ||
    !strcmp(ppCmd, "ht40-auto-test") || !strcmp(ppCmd, "vht40-connect") || !strcmp(ppCmd, "vht80-connect");
  const char *ppEnvPath = getenv("T2U_PASSPOINT_CRED");
  // Env var applies only to Passpoint-capable commands and never turns passive scan into active TX.
  const char *ppStorePath = ppCredPath[0] ? ppCredPath :
    (ppEnvPath && *ppEnvPath && (ppAnqpCmd || ppStaCmd || (ppScanCmd && anqpScanOptIn)) ? ppEnvPath : NULL);
  bool passpointCredEnabled = ppStorePath && *ppStorePath;
  if (ppAllowFallback && !passpointCredEnabled) return 2;
  if (passpointCredEnabled) {
    if (!(ppScanCmd || ppAnqpCmd || ppStaCmd)) {
      fputs("--passpoint-cred is only valid with connect, station association tests, scan --anqp, or anqp-scan\n", stderr);
      return 2;
    }
    if (secCfg.openMode || secCfg.wepMode || secCfg.wpa1Mode || secCfg.wpa3Mode || secCfg.oweMode) {
      fputs("--passpoint-cred cannot be combined with --open/--wep/--wpa1/--wpa3/--owe\n", stderr);
      return 2;
    }
    if (apCfg.wpsRegistrar || wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet) return 2;
    char err[256];
    if (ppLoadCredentialStore(ppStorePath, &ppActiveStore, err, sizeof(err))) {
      fprintf(stderr, "passpoint-cred: %s\n", err);
      forced_memzero(&ppActiveStore, sizeof(ppActiveStore));
      return 2;
    }
    ppStoreLoaded = true;
    ppBaseSecCfg = secCfg;
    if (ppScanCmd) anqpScanOptIn = true; // explicit scan --passpoint-cred implies ANQP queries.
  }
  if (secCfg.eapPacFile[0] && secCfg.eapMode != EAP_MODE_FAST &&
      !(passpointCredEnabled && !(ppExplicitFlags & PP_EXP_EAP))) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.eapMode == EAP_MODE_FAST && !secCfg.eapPacFile[0] &&
      !(passpointCredEnabled && !(ppExplicitFlags & PP_EXP_EAP))) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.openMode && (secCfg.wpa3Mode || secCfg.oweMode || secCfg.eapMode != EAP_MODE_NONE)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (ftOptIn && (secCfg.openMode || secCfg.oweMode)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.wpa3Mode && (secCfg.oweMode || secCfg.eapMode != EAP_MODE_NONE || secCfg.pmfMode == PMF_OFF)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.oweMode && (secCfg.eapMode != EAP_MODE_NONE || secCfg.pmfMode == PMF_OFF)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.eapMode != EAP_MODE_NONE && !passpointCredEnabled) {
    if (!secCfg.eapIdentity[0]) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
    if (secCfg.eapMode == EAP_MODE_TLS && (!secCfg.eapClientCert[0] || !secCfg.eapPrivateKey[0])) {
      wpsDppWipeConfig(&wpsDppCfg);
      return 2;
    }
  }
  if ((wpsDppCfg.wpsPbc && wpsDppCfg.wpsPinSet) ||
      ((wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet) && wpsDppCfg.dppUriSet) ||
      (wpsDppCfg.wpsPinSet && passphraseFd >= 3 && wpsDppCfg.wpsPinFd == passphraseFd) ||
      (apCfg.wpsRegistrar && (wpsDppCfg.wpsPbc || wpsDppCfg.dppUriSet || secCfg.wpa3Mode ||
                              apCfg.transitionMode || ftOptIn || secCfg.pmfMode == PMF_REQUIRED ||
                              apCfg.extraSsid[0] || secCfg.openMode || secCfg.oweMode ||
                              secCfg.wpa1Mode || secCfg.wepMode ||
                              secCfg.eapMode != EAP_MODE_NONE)) ||
      (wpsDppCfg.dppUriSet && (secCfg.wpa3Mode || ftOptIn || secCfg.pmfMode == PMF_OFF ||
                               hwCryptoCfg.enabled || bssidSelected || passphraseFd >= 3)) ||
      ((wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet) &&
       (secCfg.wpa3Mode || ftOptIn ||
        (!apCfg.wpsRegistrar && (secCfg.pmfMode == PMF_REQUIRED || hwCryptoCfg.enabled ||
                                 bssidSelected || passphraseFd >= 3)))) ||
      ((wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet) &&
       (secCfg.openMode || secCfg.oweMode || secCfg.eapMode != EAP_MODE_NONE))) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  char *connectArgs[7] = {0};
  if ((argc == 4 || argc == 5) && !strcmp(argv[1], "connect")) {
    char *arguments[] = {argv[0], "fw40-connect", argv[2], argv[3], argc == 5 ? argv[4] : "auto", "all"};
    memcpy(connectArgs, arguments, sizeof(arguments));
    argv = connectArgs; argc = 6; autoTest = true;
  } else if ((argc == 6 || argc == 7) && !strcmp(argv[1], "auto-bench")) {
    argv[1] = "fw40-bench"; autoTest = true;
  }
  if (anqpScanOptIn && strcmp(argv[1], "scan") != 0 && strcmp(argv[1], "anqp-scan") != 0)
    return 2;
  if (passpointRealm[0] &&
      !((!strcmp(argv[1], "scan") && anqpScanOptIn) || !strcmp(argv[1], "anqp-scan") ||
        (passpointCredEnabled && strcmp(argv[1], "scan") != 0)))
    return 2;
  if (tdlsCfg.enabled) {
    const char *cmd = argv[1];
    bool tdlsOk = !strcmp(cmd, "wpa-test") || !strcmp(cmd, "data-test") || !strcmp(cmd, "ip-test") ||
      !strcmp(cmd, "renew-test") || !strcmp(cmd, "reconnect-test") || !strcmp(cmd, "tunnel-test") ||
      !strcmp(cmd, "tunnel-reconnect-test") || !strcmp(cmd, "fw-tunnel-test") ||
      !strcmp(cmd, "fw-tunnel-reconnect-test") || !strcmp(cmd, "fw-connect") ||
      !strcmp(cmd, "fw40-connect") || !strcmp(cmd, "connect") || !strcmp(cmd, "qos-test") ||
      !strcmp(cmd, "qos-report-test") || !strcmp(cmd, "ht-test") || !strcmp(cmd, "ht-auto-test") ||
      !strcmp(cmd, "ht-sgi-test") || !strcmp(cmd, "ht40-test") || !strcmp(cmd, "ht40-auto-test") ||
      !strcmp(cmd, "fw-rate-test") || !strcmp(cmd, "fw40-rate-test") || !strcmp(cmd, "rekey-test") ||
      !strcmp(cmd, "fw-bench") || !strcmp(cmd, "fw40-bench");
    if (!tdlsOk || secCfg.openMode || secCfg.wepMode || secCfg.wpa1Mode) {
      wpsDppWipeConfig(&wpsDppCfg);
      return 2;
    }
  }
  anqpScanCmd = argc == 5 && !strcmp(argv[1], "anqp-scan");
  unsigned anqpChannel = 0;
  if (argc >= 2 && !strcmp(argv[1], "anqp-scan")) {
    if (!anqpScanCmd) return 2;
    if (!parseU32Range(argv[3], 1, UINT_MAX, &anqpChannel) || !stationTxChannel(anqpChannel)) return 2;
    if (strlen(argv[4]) != 17 || hwaddr_aton(argv[4], anqpScanBssid) ||
        (anqpScanBssid[0] & 1) || !memcmp(anqpScanBssid, (const uint8_t[6]){0}, 6)) return 2;
  }
  // --dfs-client / PS / bg-scan / frag-threshold are station-only.
  if (dfsClientOptIn || psDefragCfg.powerSave || psDefragCfg.uapsd ||
      psDefragCfg.bgScanSec || psDefragCfg.fragThreshold) {
    const char *cmd = argv[1];
    bool staCmd = !strcmp(cmd, "connect") || !strcmp(cmd, "fw-connect") || !strcmp(cmd, "fw40-connect") ||
      !strcmp(cmd, "fw-tunnel-test") || !strcmp(cmd, "ip-test") || !strcmp(cmd, "tunnel-test");
    if (dfsClientOptIn && !staCmd) return 2;
    if (!staCmd) {
      staCmd = !strcmp(cmd, "fw-tunnel-reconnect-test") || !strcmp(cmd, "tunnel-reconnect-test") ||
               !strcmp(cmd, "data-test") || !strcmp(cmd, "renew-test") || !strcmp(cmd, "reconnect-test") ||
               !strcmp(cmd, "qos-test") || !strcmp(cmd, "qos-report-test") || !strcmp(cmd, "ht-test") ||
               !strcmp(cmd, "ht-auto-test") || !strcmp(cmd, "ht-sgi-test") || !strcmp(cmd, "ht40-test") ||
               !strcmp(cmd, "ht40-auto-test") || !strcmp(cmd, "fw-rate-test") || !strcmp(cmd, "fw40-rate-test") ||
               !strcmp(cmd, "rekey-test");
      if (!staCmd) return 2;
    }
  }
  if (ftOptIn || roamRssiEnabled) {
    const char *cmd = argv[1];
    bool staCmd = !strcmp(cmd, "connect") || !strcmp(cmd, "fw-connect") || !strcmp(cmd, "fw40-connect") ||
      !strcmp(cmd, "fw-tunnel-test") || !strcmp(cmd, "fw-tunnel-reconnect-test") ||
      !strcmp(cmd, "ip-test") || !strcmp(cmd, "tunnel-test") || !strcmp(cmd, "tunnel-reconnect-test") ||
      !strcmp(cmd, "data-test") || !strcmp(cmd, "wpa-test") || !strcmp(cmd, "renew-test") ||
      !strcmp(cmd, "reconnect-test") || !strcmp(cmd, "rekey-test") || !strcmp(cmd, "qos-test") ||
      !strcmp(cmd, "ht-test");
    bool apFtCmd = ftOptIn && !roamRssiEnabled &&
      (!strcmp(cmd, "ap-local") || !strcmp(cmd, "ap-test") || !strcmp(cmd, "ap-share-test"));
    if (!staCmd && !apFtCmd) return 2;
  }
  bool isRepeater = argc >= 2 && !strcmp(argv[1], "repeater");
  if ((repeaterCfg.apOpen || repeaterCfg.apPassphraseFd >= 3) && !isRepeater) return 2;
  if (repeaterCfg.apOpen && repeaterCfg.apPassphraseFd >= 3) return 2;
  if (repeaterCfg.apPassphraseFd >= 3 && passphraseFd >= 3 &&
      repeaterCfg.apPassphraseFd == passphraseFd) return 2;
  if (repeaterCfg.wds) {
    const char *cmd = argv[1];
    bool wdsCmd = isRepeater || !strcmp(cmd, "ap-test") || !strcmp(cmd, "ap-local") ||
      !strcmp(cmd, "ap-share-test") || !strcmp(cmd, "p2p-go") ||
      !strcmp(cmd, "wpa-test") || !strcmp(cmd, "data-test") ||
      !strcmp(cmd, "ip-test") || !strcmp(cmd, "renew-test") || !strcmp(cmd, "reconnect-test") ||
      !strcmp(cmd, "tunnel-test") || !strcmp(cmd, "tunnel-reconnect-test") ||
      !strcmp(cmd, "qos-test") || !strcmp(cmd, "qos-report-test") ||
      !strcmp(cmd, "ht-test") || !strcmp(cmd, "ht-auto-test") || !strcmp(cmd, "ht-sgi-test") ||
      !strcmp(cmd, "ht40-test") || !strcmp(cmd, "ht40-auto-test") ||
      !strcmp(cmd, "fw-rate-test") || !strcmp(cmd, "fw40-rate-test") || !strcmp(cmd, "rekey-test") ||
      !strcmp(cmd, "fw-tunnel-test") || !strcmp(cmd, "fw-tunnel-reconnect-test") ||
      !strcmp(cmd, "fw-connect") || !strcmp(cmd, "fw40-connect") ||
      !strcmp(cmd, "fw-bench") || !strcmp(cmd, "fw40-bench");
    if (!wdsCmd) return 2;
  }
  if (isRepeater) {
    if (argc != 5 && argc != 6) return 2;
    if (!argv[3][0] || strlen(argv[3]) > 32 || !argv[4][0] || strlen(argv[4]) > 32) return 2;
    if (secCfg.eapMode != EAP_MODE_NONE || secCfg.oweMode || secCfg.wpa3Mode ||
        apCfg.transitionMode || apCfg.csaAfter || apCfg.csaChannel)
      return 2;
    repeaterCfg.active = true;
    snprintf(repeaterCfg.localSsid, sizeof(repeaterCfg.localSsid), "%s", argv[4]);
  }
  if (argc >= 2 && (!strcmp(argv[1], "inject") || !strcmp(argv[1], "inject-test"))) {
    int injArgc = argc;
    if (labParseInjectOverrides(argc, argv, &injArgc, &injectionOverrides)) return 2;
    argc = injArgc;
    if (injectionOverrides.seqFixed && !injectionOverrides.hasSeq) return 2;
  }
  if (argc >= 5 && !strcmp(argv[1], "inject") && !strcmp(argv[argc - 1], "--ack")) {
    injection.ack = true;
    argc--;
  }
  bool monInject = argc >= 5 && !strcmp(argv[1], "monitor-inject");
  if (monInject) {
    monTxConfig = (struct MonTxConfig){.active=true, .width=20, .outPath=argv[4], .filter=""};
    int idx = 5;
    if (idx < argc && argv[idx][0] != '-') monTxConfig.filter = argv[idx++];
    while (idx < argc) {
      if (!strcmp(argv[idx], "--ack")) { monTxConfig.ack = true; idx++; }
      else if (!strcmp(argv[idx], "--tx") && idx + 1 < argc) { monTxConfig.txPath = argv[idx + 1]; idx += 2; }
      else if (!strcmp(argv[idx], "--width") && idx + 1 < argc) {
        if (!parseWidthSpec(argv[idx + 1], &monTxConfig.width, &monTxConfig.secondaryDir)) return 2;
        idx += 2;
      } else if (!strcmp(argv[idx], "--hop") && idx + 1 < argc) {
        unsigned ms = 0;
        if (!parseU32Range(argv[idx + 1], 10, 3600000, &ms)) return 2;
        monTxConfig.hop.intervalMs = ms; idx += 2;
      } else if (!strcmp(argv[idx], "--seconds") && idx + 1 < argc) {
        unsigned s = 0;
        if (!parseU32Range(argv[idx + 1], 0, UINT_MAX, &s)) return 2;
        monTxConfig.seconds = s; idx += 2;
      } else if (!strcmp(argv[idx], "--rate") && idx + 1 < argc) {
        unsigned r = 0;
        if (!parseU32Range(argv[idx + 1], 0, 53, &r)) return 2;
        monTxConfig.hasDefaultRate = true; monTxConfig.defaultRate = r; idx += 2;
      } else return 2;
    }
    if (!parseChannelSpec(argv[3], monTxConfig.width, monTxConfig.secondaryDir, &monTxConfig.hop)) return 2;
    if (monTxConfig.hop.count > 1 && !monTxConfig.hop.intervalMs) monTxConfig.hop.intervalMs = 250;
  }
  bool directInject = argc >= 5 && argc <= 9 && !strcmp(argv[1], "inject");
  unsigned monitorHopMs = 0;
  bool monitorTsf = false, surveying = false;
  // Interleaved monitor options anywhere after argv[4] (and --tsf / --rssi-offset N).
  if (argc >= 5 && (!strcmp(argv[1], "monitor") || !strcmp(argv[1], "survey"))) {
    int out = 5;
    for (int i = 5; i < argc;) {
      if (!strcmp(argv[i], "--tsf") && !strcmp(argv[1], "monitor")) { monitorTsf = true; i++; }
      else if (!strcmp(argv[i], "--rssi-offset") && i + 1 < argc) {
        int off = 0;
        if (!parseI32Range(argv[i + 1], -60, 60, &off)) return 2;
        rssiOffsetDbm = off; i += 2;
      } else if (!strcmp(argv[i], "--hop") && i + 1 < argc && !strcmp(argv[1], "monitor")) {
        unsigned ms = 0;
        if (!parseU32Range(argv[i + 1], 10, 3600000, &ms)) return 2;
        monitorHopMs = ms; i += 2;
      } else if (argv[i][0] == '-' && argv[i][1] == '-') {
        return 2; // Unknown or incomplete monitor/survey option.
      } else {
        argv[out++] = argv[i++];
      }
    }
    argc = out;
  }
  bool monitoring = argc >= 6 && argc <= 8 && strcmp(argv[1], "monitor") == 0;
  bool injecting = argc == 8 && !strcmp(argv[1], "inject-test");
  if (directInject || injecting) {
    unsigned channel = 0;
    if (!parseU32Range(directInject ? argv[3] : argv[4], 1, UINT_MAX, &channel) || !managedChannel(channel)) return 2;
    const char *rawPath = directInject ? argv[4] : argv[5];
    unsigned rate = band24(channel) ? 0u : 4u;
    unsigned count = 1, intervalMs = 0;
    unsigned width = 20;
    int secondaryDir = 0;
    if (directInject) {
      if (argc >= 6 && !parseU32Range(argv[5], 0, 255, &rate)) return 2;
      if (argc >= 7 && !parseU32Range(argv[6], 0, UINT_MAX, &count)) return 2;
      if (argc >= 8 && !parseU32Range(argv[7], 0, 3600000, &intervalMs)) return 2;
      if (argc >= 9) {
        if (!parseWidthSpec(argv[8], &width, &secondaryDir)) return 2;
      }
    } else {
      if (!parseU32Range(argv[6], 0, 255, &rate)) return 2;
      if (!parseU32Range(argv[7], 1, UINT_MAX, &count)) return 2;
    }
    unsigned checkCenter, checkSub;
    if (!capturePlanEx(channel, width, secondaryDir, &checkCenter, &checkSub) ||
        !validInjectionRate(channel, width, rate)) return 2;
    int fd = open(rawPath, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { perror("raw frame"); return 2; }
    struct stat info;
    bool valid = !fstat(fd, &info) && S_ISREG(info.st_mode) &&
      info.st_size >= 10 && info.st_size <= (off_t)sizeof(injection.frame);
    size_t total = 0;
    while (valid && total < (size_t)info.st_size) {
      ssize_t got = read(fd, injection.frame + total, (size_t)info.st_size - total);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) { valid = false; break; }
      total += (size_t)got;
    }
    int closed = close(fd);
    if (!valid || total != (size_t)info.st_size || closed) return 2;
    injection.length = total; injection.rate = (unsigned)rate;
    injection.count = (unsigned)count; injection.width = width;
    injection.secondaryDir = secondaryDir;
    injection.intervalMs = (unsigned)intervalMs; injection.direct = directInject;
  }
  bool surveyCmd = argc >= 2 && !strcmp(argv[1], "survey");
  unsigned surveySeconds = 0, surveyWidth = 20, surveyHopCount = 0;
  int surveyDir = 0;
  uint8_t surveyHopChannels[COUNT(channels)] = {0};
  if (surveyCmd) {
    // survey FILE CHANNELS SECONDS [WIDTH] -> map onto Monitor fields, output file "none" (no pcap).
    if (argc < 5 || argc > 6) return 2;
    surveying = true;
    if (!parseU32Range(argv[4], 0, UINT_MAX, &surveySeconds)) return 2;
    if (argc == 6) {
      if (!parseWidthSpec(argv[5], &surveyWidth, &surveyDir)) return 2;
    }
    struct HopList sh;
    if (!parseChannelSpec(argv[3], surveyWidth, surveyDir, &sh)) return 2;
    surveyHopCount = sh.count;
    memcpy(surveyHopChannels, sh.channels, sh.count);
    // Reuses monitor firmware path: firmwareTest opens argv[2] (FILE) and monitor->survey dispatches surveyRadio.
  }
  struct Monitor monitor = {.width=20};
  monitor.tsfTime = monitorTsf;
  if (surveying) {
    monitor.seconds = surveySeconds; monitor.width = surveyWidth; monitor.secondaryDir = surveyDir;
    monitor.hopCount = surveyHopCount;
    memcpy(monitor.hopChannels, surveyHopChannels, surveyHopCount);
    monitor.channel = surveyHopChannels[0]; monitor.survey = true;
    if (!capturePlanEx(monitor.channel, monitor.width, monitor.secondaryDir, &monitor.center, &monitor.subchannel)) return 2;
  }
  monitorOnly = monitoring || surveying;
  if ((monitorOnly || labMode) && (phyTuneCfg.hasTxPowerCap || phyTuneCfg.hasTxPowerOverride || phyTuneCfg.rtsThreshold != PHY_RTS_THRESHOLD_MAX ||
      phyTuneCfg.ctsToSelf || phyTuneCfg.shortRetryLimit != 0x30 || phyTuneCfg.longRetryLimit != 0x30 ||
      phyTuneCfg.shortPreamble || phyTuneCfg.txLdpc || phyTuneCfg.obssIntolerant))
    return 2;
  const char *monitorFilter = "";
  if (monitoring) {
    unsigned seconds = 0;
    if (!parseU32Range(argv[4], 0, UINT_MAX, &seconds)) return 2;
    monitor.seconds = seconds;
    if (argc >= 7) monitorFilter = argv[6];
    if (argc == 8) {
      if (!parseWidthSpec(argv[7], &monitor.width, &monitor.secondaryDir)) return 2;
    }
    struct HopList hop;
    if (!parseChannelSpec(argv[3], monitor.width, monitor.secondaryDir, &hop)) return 2;
    monitor.channel = hop.channels[0];
    memcpy(monitor.hopChannels, hop.channels, hop.count);
    monitor.hopCount = hop.count;
    monitor.hopMs = monitorHopMs ? monitorHopMs : (hop.count > 1 ? 250u : 0u);
    if (!capturePlanEx(monitor.channel, monitor.width, monitor.secondaryDir,
                       &monitor.center, &monitor.subchannel)) return 2;
  }
  if (monInject) {
    monitor.channel = monTxConfig.hop.channels[0];
    monitor.width = monTxConfig.width;
    monitor.secondaryDir = monTxConfig.secondaryDir;
    monitor.seconds = monTxConfig.seconds;
    monitorFilter = monTxConfig.filter;
    if (!capturePlanEx(monitor.channel, monitor.width, monitor.secondaryDir,
                       &monitor.center, &monitor.subchannel)) return 2;
  }
  bool fwConnect = (argc == 5 || argc == 6) &&
    (!strcmp(argv[1], "fw-connect") || !strcmp(argv[1], "fw40-connect"));
  if (fwConnect) tunnel.seconds = 0;
  bool fwReconnect = (argc >= 5 && argc <= 7) && !strcmp(argv[1], "fw-tunnel-reconnect-test");
  tunnel.reuse = fwConnect || fwReconnect || ((argc >= 5 && argc <= 7) && !strcmp(argv[1], "tunnel-reconnect-test"));
  tunnel.bench = (argc == 6 || argc == 7) &&
    (!strcmp(argv[1], "fw-bench") || !strcmp(argv[1], "fw40-bench"));
  bool fwTunnel = tunnel.bench || fwConnect || fwReconnect || ((argc >= 5 && argc <= 7) && !strcmp(argv[1], "fw-tunnel-test"));
  bool tunnelMode = fwTunnel || tunnel.reuse || ((argc >= 5 && argc <= 7) && !strcmp(argv[1], "tunnel-test"));
  if (tunnelMode && argc >= 6) {
    struct in_addr address;
    if (tunnel.bench && !strcmp(argv[5], "gateway")) tunnel.gateway = true;
    else if (!tunnel.bench && !strcmp(argv[5], "all")) tunnel.remote = 0;
    else {
      if (inet_pton(AF_INET, argv[5], &address) != 1 || !unicastIp(ntohl(address.s_addr))) return 2;
      tunnel.remote = ntohl(address.s_addr);
    }
  }
  if (tunnelMode && argc == 7) {
    unsigned seconds = 0;
    // The bench overloads the link on purpose; it must end before the 60 s ARP refresh.
    if (!parseU32Range(argv[6], 1, tunnel.bench ? 10 : 3600, &seconds)) return 2;
    tunnel.seconds = seconds;
    bench.durationUs = (uint64_t)seconds * 1000000;
  }
  if (tunnel.bench) tunnel.seconds = 0; // The generator thread ends the session.
  bool reconnectMode = tunnel.reuse || (argc == 5 && !strcmp(argv[1], "reconnect-test"));
  htAutoTest = (argc == 5 || argc == 6) &&
    (!strcmp(argv[1], "ht-auto-test") || !strcmp(argv[1], "ht40-auto-test"));
  fwRateTest = fwTunnel || (argc == 5 &&
    (!strcmp(argv[1], "fw-rate-test") || !strcmp(argv[1], "fw40-rate-test")));
  htSgiTest = (argc == 5 || argc == 6) && !strcmp(argv[1], "ht-sgi-test");
  ht40Test = (argc == 5 || argc == 6) &&
    (!strcmp(argv[1], "ht40-test") || !strcmp(argv[1], "ht40-auto-test"));
  ht40Test = ht40Test || (argc == 5 && !strcmp(argv[1], "fw40-rate-test")) ||
    (fwConnect && !strcmp(argv[1], "fw40-connect")) || (tunnel.bench && !strcmp(argv[1], "fw40-bench"));
  htTest = fwRateTest || htAutoTest || htSgiTest || ht40Test || ((argc == 5 || argc == 6) && !strcmp(argv[1], "ht-test"));
  if (ht40Test) htMcs = 0;
  if (autoTest) ht40Test = false; // Chosen per access point.
  if (fwRateTest) htMcs = 0;
  if (htAutoTest) htMcs = 0;
  if (htTest && !fwRateTest && argc == 6) {
    unsigned mcs = 0;
    if (!parseU32Range(argv[5], 0, 7, &mcs)) return 2;
    htMcs = mcs;
  }
  qosReportTest = argc == 5 && !strcmp(argv[1], "qos-report-test");
  qosTest = htTest || qosReportTest || (argc == 5 && !strcmp(argv[1], "qos-test"));
  pairwiseRekeyTest = argc == 5 && !strcmp(argv[1], "rekey-test");
  unsigned dataMode = tunnelMode ? 3 : (reconnectMode || qosTest || pairwiseRekeyTest) ? 2 : argc != 5 ? 0 : !strcmp(argv[1], "ip-test") ? 2 :
                                    !strcmp(argv[1], "renew-test") ? 4 : !strcmp(argv[1], "data-test") ? 1 : 0;
  apLocalMode = (argc == 5 || argc == 6) && !strcmp(argv[1], "ap-local");
  apShareMode = argc == 6 && !strcmp(argv[1], "ap-share-test");
  if (apShareMode) {
    unsigned fd = 0;
    if (geteuid() == 0 || !parseU32Range(argv[5], 3, INT_MAX, &fd)) return 2;
    uid_t uid; gid_t gid; int type; socklen_t length = sizeof(type);
    struct timeval timeout = {.tv_sec=5};
    if (getpeereid((int)fd, &uid, &gid) || uid != 0 ||
        getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_STREAM ||
        fcntl((int)fd, F_SETFD, FD_CLOEXEC) ||
        setsockopt((int)fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt((int)fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return 2;
    apShare.control = (int)fd;
    signal(SIGPIPE, SIG_IGN);
  }
  modesCfg.ibss = (argc == 5 || argc == 6) && !strcmp(argv[1], "ibss");
  meshCfg.active = (argc == 5 || argc == 6) && !strcmp(argv[1], "mesh");
  if (meshCfg.ip && !meshCfg.active) return 2;
  modesCfg.p2pScan = (argc == 3 || argc == 4) && !strcmp(argv[1], "p2p-scan");
  modesCfg.p2pGo = (argc == 5 || argc == 6) && !strcmp(argv[1], "p2p-go");
  if ((apLocalMode || modesCfg.p2pGo) && argc == 6) {
    unsigned s = 0;
    if (!parseU32Range(argv[5], 0, 86400, &s)) return 2;
    apCfg.seconds = s;
  }
  if (modesCfg.ibss && argc == 6) {
    unsigned s = 0;
    if (!parseU32Range(argv[5], 0, 86400, &s)) return 2;
    modesCfg.seconds = s;
  }
  if (meshCfg.active && argc == 6) {
    unsigned s = 0;
    if (!parseU32Range(argv[5], 0, 86400, &s)) return 2;
    meshCfg.seconds = s;
  }
  if (modesCfg.p2pScan && argc == 4) {
    unsigned s = 0;
    if (!parseU32Range(argv[3], 1, 3600, &s)) return 2;
    modesCfg.seconds = s;
  }
  apTestMode = apShareMode || apLocalMode || modesCfg.p2pGo || (argc == 5 && !strcmp(argv[1], "ap-test"));
  bool karmaCmd = argc >= 2 && !strcmp(argv[1], "karma");
  if (karmaCmd) {
    if (argc < 4 || argc > 5) return 2;
    unsigned ch = 0, secs = 0;
    if (!parseU32Range(argv[3], 1, UINT_MAX, &ch) || !apChannel(ch)) return 2;
    if (argc == 5 && !parseU32Range(argv[4], 0, 86400, &secs)) return 2;
    if (!karmaCfg.bssidSet) karmaDefaultBssid(ch, karmaCfg.bssid);
    unsigned rate = karmaCfg.rateSet ? karmaCfg.rate : (band24(ch) ? 0u : 4u);
    if (!validInjectionRate(ch, 20, rate)) return 2;
    karmaCfg.active = true;
    karmaCfg.channel = ch;
    karmaCfg.seconds = secs;
  }
  bool authenticate = apTestMode || repeaterCfg.active || dataMode || (argc == 5 && strcmp(argv[1], "wpa-test") == 0);
  txReportTest = argc == 5 && strcmp(argv[1], "tx-report-test") == 0;
  bool associate = injecting || authenticate || txReportTest || modesCfg.ibss || meshCfg.active || (argc == 5 && strcmp(argv[1], "join-test") == 0);
  bool calibrate = associate || (argc == 5 && strcmp(argv[1], "calibrate") == 0);
  unsigned calibrationChannel = 0;
  if (karmaCmd) {
    calibrationChannel = karmaCfg.channel;
  } else if (directInject) {
    if (!parseU32Range(argv[3], 1, UINT_MAX, &calibrationChannel)) return 2;
  } else if (apTestMode && !strcmp(argv[4], "auto")) {
    apCfg.acsMode = true;
    calibrationChannel = 0;
  } else if (anqpScanCmd) {
    calibrationChannel = anqpChannel;
  } else if (repeaterCfg.active) {
    if (argc == 6) {
      unsigned channel = 0;
      if (!parseU32Range(argv[5], 1, UINT_MAX, &channel) || !repeaterChannelAllowed(channel)) {
        fputs("repeater: CHANNEL must be a legal non-DFS channel (1-13, 36-48, 149-165)\n", stderr);
        return 2;
      }
      calibrationChannel = channel;
    }
  } else if (labMode) {
    calibrationChannel = labCfg.channel;
  } else if (calibrate && !(autoTest && !strcmp(argv[4], "auto"))) {
    unsigned channel = 0;
    if (!parseU32Range(argv[4], 1, UINT_MAX, &channel) || !stationTxChannel(channel) ||
        ((apTestMode || modesCfg.ibss || meshCfg.active) && !apChannel(channel))) return 2;
    calibrationChannel = channel;
    if (injecting) {
      uint8_t prepared[4096];
      if (!injectionFrame(prepared, injection.frame, injection.length, calibrationChannel,
                          injection.width ? injection.width : 20, injection.rate, 4)) return 2;
    }
    unsigned center, side;
    if (ht40Test && (!capturePlan(calibrationChannel, 40, &center, &side) ||
                     (vhtTest && band24(calibrationChannel)))) return 2;
  }
  bool scan = monitoring || surveying || monInject || directInject || labMode || modesCfg.p2pScan || anqpScanCmd || calibrate || karmaCmd || ((argc == 3 || argc == 4) && strcmp(argv[1], "scan") == 0);
  const char *ssid = !monitoring && !surveying && !monInject && !directInject && !labMode && !modesCfg.p2pScan && !anqpScanCmd && !karmaCmd && scan && argc >= 4 ? argv[3] : NULL;
  if (ssid && (!strlen(ssid) || strlen(ssid) > 32)) return 2;
  if (modesCfg.p2pGo && (!ssid || strlen(ssid) > 22)) return 2; // DIRECT-XX- (10B) + <=22B <= 32B.
  if (monitoring && jsonOutput && !strcmp(argv[5], "-")) return 2; // Keep PCAP pipe binary-clean.
  bool anyAdvApFlag = apCfg.acsMode || apCfg.oweTransitionSsid[0] ||
                      apCfg.extraSsid[0] || apCfg.staRateLimitKbps ||
                      apCfg.wpsRegistrar || apCfg.anqpDomain[0] ||
                      apCfg.dhcpStart || apCfg.dhcpEnd || apCfg.dhcpLeaseSec || apCfg.dhcpDns;
  bool anyDhcpFlag = apCfg.dhcpStart || apCfg.dhcpEnd || apCfg.dhcpLeaseSec || apCfg.dhcpDns;
  if (apTestMode && apCfg.cloneActive && apCfg.cloneUseSecurity) {
    bool userSecurity = apCfg.wpa3EntMode || secCfg.openMode || secCfg.wpa3Mode || secCfg.oweMode ||
                        apCfg.transitionMode || secCfg.wpa1Mode || secCfg.wepMode ||
                        secCfg.eapMode != EAP_MODE_NONE;
    if (userSecurity) {
      apCfg.cloneUseSecurity = false; // Explicit security flags override cloned RSN/capability IEs.
    } else {
      int cloneSec = apCfg.cloneWpaIeLen ? -1 : responderCloneSecurityFromRsn(apCfg.cloneRsn, apCfg.cloneRsnLen);
      if (cloneSec < 0) {
        fputs("clone: unsupported or malformed target RSN/WPA security; refusing to fall back to Open/WPA2\n", stderr);
        return 2;
      }
      switch (cloneSec) {
      case RESPONDER_SEC_OPEN: secCfg.openMode = true; break;
      case RESPONDER_SEC_WPA3_SAE: secCfg.wpa3Mode = true; break;
      case RESPONDER_SEC_WPA2_WPA3: apCfg.transitionMode = true; break;
      case RESPONDER_SEC_OWE: secCfg.oweMode = true; break;
      default: break; // WPA2-PSK (passphrase still comes from --passphrase-fd or the prompt).
      }
    }
  }
  if (apTestMode) {
    apCfg.openMode = secCfg.openMode;
    apCfg.wpa3Mode = secCfg.wpa3Mode;
    apCfg.oweMode = secCfg.oweMode;
    apCfg.ftMode = ftOptIn;
    if (apCfg.openMode && (apCfg.wpa3Mode || apCfg.transitionMode || apCfg.oweMode)) return 2;
    if (apCfg.openMode && secCfg.pmfExplicit && secCfg.pmfMode != PMF_OFF) return 2;
    if ((apCfg.wpa3Mode || apCfg.transitionMode || apCfg.oweMode) && secCfg.pmfExplicit && secCfg.pmfMode == PMF_OFF) return 2;
    if (apCfg.wpa3Mode && apCfg.transitionMode) return 2;
    if (apCfg.oweMode && (apCfg.wpa3Mode || apCfg.transitionMode)) return 2;
    if (apCfg.ftMode && (modesCfg.p2pGo || apCfg.openMode || apCfg.oweMode || secCfg.wpa1Mode)) return 2;
    if (apCfg.wpsRegistrar && (apShareMode || modesCfg.p2pGo || apCfg.openMode || apCfg.oweMode ||
                               apCfg.wpa3Mode || apCfg.transitionMode || apCfg.ftMode ||
                               secCfg.pmfMode == PMF_REQUIRED || apCfg.extraSsid[0] ||
                               secCfg.wpa1Mode || secCfg.wepMode)) {
      wpsDppWipeConfig(&wpsDppCfg); return 2;
    }
    if (apCfg.anqpDomain[0] && modesCfg.p2pGo) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
    if (apCfg.oweTransitionSsid[0] && !apCfg.openMode) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
    if (apCfg.oweTransitionSsid[0] && ssid && !strcmp(apCfg.oweTransitionSsid, ssid)) return 2;
    if (apCfg.oweTransitionSsid[0] && hwCryptoCfg.enabled) return 2;
    if (apCfg.extraSsid[0] && ssid && !strcmp(apCfg.extraSsid, ssid)) return 2;
    if (apCfg.extraSsid[0] && hwCryptoCfg.enabled) return 2;
    if (apCfg.extraSsid[0] && apCfg.oweTransitionSsid[0]) return 2;
    if (anyDhcpFlag && apShareMode) return 2;
    if (apCfg.width == 80 && calibrationChannel && band24(calibrationChannel)) return 2;
    if (apCfg.width > 20 && calibrationChannel) {
      unsigned cc, cs;
      if (!capturePlanEx(calibrationChannel, apCfg.width, apCfg.secondaryDir, &cc, &cs)) return 2;
    }
    if (apCfg.csaChannel) {
      unsigned cc, cs;
      if (calibrationChannel &&
          (apCfg.csaChannel == calibrationChannel ||
           band24(apCfg.csaChannel) != band24(calibrationChannel))) return 2;
      if (apCfg.width > 20 && !capturePlanEx(apCfg.csaChannel, apCfg.width, apCfg.secondaryDir, &cc, &cs)) return 2;
    }
  } else if (apCfg.width != 20 || apCfg.transitionMode || apCfg.csaAfter || apCfg.csaChannel || anyAdvApFlag) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (apCfg.wpa3EntMode) {
    if (!apWpa3EntValidateConfig(&apCfg.eapServer, &apCfg, &secCfg, passphraseFd >= 3, ftOptIn,
                                 argv[1]) ||
        (secCfg.pmfExplicit && secCfg.pmfMode != PMF_REQUIRED) ||
        (apCfg.cloneActive && apCfg.cloneUseSecurity) ||
        !responderIsApCommand(argv[1]) || modesCfg.p2pGo) {
      wpsDppWipeConfig(&wpsDppCfg);
      fputs("--wpa3-ent: invalid mode combination or missing cert/key/CA flags (need --eap-server-cert, --eap-server-key and --eap-server-ca or --eap-server-no-verify)\n", stderr);
      return 2;
    }
    if (!apEapPathReadable(apCfg.eapServer.certPath) ||
        !apEapPathReadable(apCfg.eapServer.keyPath) ||
        (apCfg.eapServer.caPath[0] && !apEapPathReadable(apCfg.eapServer.caPath))) {
      fputs("--wpa3-ent: certificate, key or CA file is not a readable regular file\n", stderr);
      return 2;
    }
    void *preflightTls = apEapInitTlsCtx(&apCfg.eapServer);
    if (!preflightTls) {
      fputs("--wpa3-ent: failed to load server certificate/private key or CA certificate (or key mismatch)\n", stderr);
      return 2;
    }
    tls_deinit(preflightTls);
  } else {
    // Any --eap-server-* flag without --wpa3-ent is an invalid CLI combination.
    if (apCfg.eapServer.certPath[0] || apCfg.eapServer.keyPath[0] || apCfg.eapServer.caPath[0] ||
        apCfg.eapServer.identity[0] || apCfg.eapServer.noVerify) return 2;
  }
  if (apTestMode && apCfg.cloneActive) {
    uint8_t summaryBssid[6] = {0};
    if (apCfg.apBssidSet) memcpy(summaryBssid, apCfg.apBssid, 6);
    else if (apCfg.cloneUseBssid) memcpy(summaryBssid, apCfg.cloneBssid, 6);
    const char *securityName;
    if (apCfg.cloneUseSecurity)
      securityName = responderCloneSecurityName(responderCloneSecurityFromRsn(apCfg.cloneRsn, apCfg.cloneRsnLen));
    else if (apCfg.openMode) securityName = "Open";
    else if (apCfg.oweMode) securityName = "OWE";
    else if (apCfg.wpa3Mode) securityName = "WPA3-SAE";
    else if (apCfg.transitionMode) securityName = "WPA2/WPA3";
    else securityName = "WPA2-PSK";
    char summary[256];
    if (responderFormatSummary(summary, sizeof(summary), summaryBssid,
                               (const uint8_t *)(ssid ? ssid : ""),
                               ssid ? (uint8_t)strlen(ssid) : 0,
                               calibrationChannel, securityName) > 0)
      printf("%s\n", summary);
  }
  if ((tunnel.defaultRoute || tunnel.dnsSpec[0]) && !tunnelMode) return 2;
  if (sidecarPcapPath[0] || sidecarKeylogPath[0]) {
    const char *c = argv[1];
    bool sidecarOk = !apTestMode && (dataMode || !strcmp(c, "wpa-test"));
    if (!sidecarOk) { fputs("--monitor-pcap/--keylog need a STA session command\n", stderr); return 2; }
    if (sidecarPcapPath[0] && sidecarKeylogPath[0] && !strcmp(sidecarPcapPath, sidecarKeylogPath)) {
      fputs("--monitor-pcap and --keylog must be different files\n", stderr);
      return 2;
    }
  }
  if (labMode && (bssidSelected || anySecFlag || passphraseFd >= 3 || tdlsCfg.enabled || anqpScanOptIn))
    return 2;
  if ((bssidSelected || (anySecFlag && !(injectAnyAddr && injectTestMode))) && ((!apTestMode && (directInject || monInject || modesCfg.ibss || meshCfg.active || modesCfg.p2pScan || anqpScanCmd || !calibrate || !ssid)) ||
      (apTestMode && (bssidSelected || secCfg.eapMode != EAP_MODE_NONE)))) return 2;
  if ((wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet) &&
      (!authenticate || repeaterCfg.active || !ssid ||
       (apTestMode && (!apCfg.wpsRegistrar || wpsDppCfg.wpsPbc || wpsDppCfg.dppUriSet)))) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  bool firmware = (argc == 3 && strcmp(argv[1], "firmware-test") == 0) || scan;
  bool shutdownOnly = argc == 2 && !strcmp(argv[1], "power-off");
  if (!firmware && !shutdownOnly && (argc != 2 || (strcmp(argv[1], "probe") != 0 &&
                                strcmp(argv[1], "efuse") != 0))) {
    wpsDppWipeConfig(&wpsDppCfg);
    printUsage(stderr, argv[0]);
    return 2;
  }
  if (phyTuneCfg.hasTxPowerOverride)
    fprintf(stderr, "tx-power-override: setting all rate power entries to %u dBm (TXAGC index %d), ignoring EFUSE/regional caps\n",
            phyTuneCfg.txPowerOverrideDbm, phyTuneOverridePowerIndex(phyTuneCfg.txPowerOverrideDbm));
  if (injectAnyAddr)
    fputs("inject-any-addr: injection address/BSSID restrictions and target SSID/BSSID filters disabled\n", stderr);
  uint8_t pmk[32] = {0}, apPmk[32] = {0};
  if (authenticate || monitoring || surveying || monInject || injecting || directInject || labMode || karmaCmd) {
    struct rlimit noCore = {0,0};
    if (setrlimit(RLIMIT_CORE, &noCore)) { perror("disable core dump"); wpsDppWipeConfig(&wpsDppCfg); return 1; }
  }
  bool onboardingMode = !apTestMode && (wpsDppCfg.wpsPbc || wpsDppCfg.wpsPinSet || wpsDppCfg.dppUriSet);
  if (secCfg.wpa1Mode && (apTestMode || isRepeater || modesCfg.ibss || modesCfg.p2pGo || meshCfg.active || onboardingMode)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (secCfg.wpa1Mode && !ssid) { wpsDppWipeConfig(&wpsDppCfg); return 2; }
  if (secCfg.wepMode && (apTestMode || isRepeater || modesCfg.ibss || modesCfg.p2pGo || meshCfg.active || onboardingMode || !ssid)) {
    wpsDppWipeConfig(&wpsDppCfg);
    return 2;
  }
  if (wpsDppCfg.wpsPinSet) {
    char pinBuf[32];
    int pinRc = readPassphraseFromFd(wpsDppCfg.wpsPinFd, pinBuf, sizeof(pinBuf));
    bool ok = (pinRc == 0) && wpsPinValid(pinBuf);
    if (ok) snprintf(wpsDppCfg.wpsPin, sizeof(wpsDppCfg.wpsPin), "%s", pinBuf);
    forced_memzero(pinBuf, sizeof(pinBuf));
    if (!ok) {
      wpsDppWipeConfig(&wpsDppCfg);
      fputs("WPS: invalid or unreadable 8-digit PIN from --wps-pin-fd\n", stderr);
      return 1;
    }
  }
  if (secCfg.wpa1Mode && authenticate)
    puts("WARNING: legacy WPA1-TKIP mode enabled by explicit --wpa1 opt-in");
  if (secCfg.wepMode && authenticate)
    puts("WARNING: legacy WEP mode enabled by explicit --wep opt-in (cryptographically broken)");
  bool needPmk = authenticate && !passpointCredEnabled && !secCfg.openMode && !secCfg.wepMode &&
                 !secCfg.oweMode && !apCfg.wpa3EntMode && secCfg.eapMode == EAP_MODE_NONE && !onboardingMode;
  if (authenticate && secCfg.wepMode) {
    char keyBuf[256];
    char *read = NULL;
    if (passphraseFd >= 3) {
      if (readPassphraseFromFd(passphraseFd, keyBuf, sizeof(keyBuf)) == 0) read = keyBuf;
    } else {
      read = readpassphrase("WEP-40/WEP-104 key (5/13 ASCII or 10/26 hex, hidden, not saved): ",
                            keyBuf, sizeof(keyBuf), RPP_REQUIRE_TTY);
    }
    int parsed = read && !interrupted ? wepParseKey(keyBuf, secCfg.wepKey, &secCfg.wepKeyLen) : -1;
    forced_memzero(keyBuf, sizeof(keyBuf));
    if (parsed) {
      if (read && !interrupted)
        fputs("WEP key must be 5 or 13 ASCII characters, or 10 or 26 hex digits\n", stderr);
      forced_memzero(&secCfg, sizeof(secCfg));
      return 1;
    }
  } else if (needPmk) {
    if (!ssid) return 2;
    char passphrase[256];
    char *read = NULL;
    if (passphraseFd >= 3) {
      if (readPassphraseFromFd(passphraseFd, passphrase, sizeof(passphrase)) == 0) read = passphrase;
    } else {
      read = readpassphrase(apTestMode ? "New test AP password or hex key (hidden, not saved): " :
                            "Wi-Fi password or hex key (hidden, not saved): ", passphrase,
                            sizeof(passphrase), RPP_REQUIRE_TTY);
    }
    int derived = read && !interrupted ? wifiPmk(ssid, read, pmk) : -1;
    if (!derived && strlen(passphrase) >= 8 && strlen(passphrase) <= 63) {
      snprintf(secCfg.passphrase, sizeof(secCfg.passphrase), "%s", passphrase);
      secCfg.hasPassphrase = true;
    }
    forced_memzero(passphrase, sizeof(passphrase));
    if (derived) { forced_memzero(pmk, sizeof(pmk)); forced_memzero(&secCfg, sizeof(secCfg)); return 1; }
  } else if (authenticate && !passpointCredEnabled &&
             secCfg.eapMode != EAP_MODE_NONE && secCfg.eapMode != EAP_MODE_TLS) {
    if (!ssid) return 2;
    char *read = NULL;
    if (passphraseFd >= 3) {
      if (readPassphraseFromFd(passphraseFd, secCfg.eapPassword, sizeof(secCfg.eapPassword)) == 0)
        read = secCfg.eapPassword;
    } else {
      read = readpassphrase("802.1X EAP password (hidden, not saved): ",
                            secCfg.eapPassword, sizeof(secCfg.eapPassword), RPP_REQUIRE_TTY);
    }
    if (!read || interrupted || !secCfg.eapPassword[0]) {
      forced_memzero(&secCfg, sizeof(secCfg));
      return 1;
    }
  }
  if (repeaterCfg.active && !repeaterCfg.apOpen) {
    char apPass[256];
    char *read = NULL;
    if (repeaterCfg.apPassphraseFd >= 3) {
      if (readPassphraseFromFd(repeaterCfg.apPassphraseFd, apPass, sizeof(apPass)) == 0) read = apPass;
    } else {
      read = readpassphrase("New repeater AP password or hex key (hidden, not saved): ", apPass,
                            sizeof(apPass), RPP_REQUIRE_TTY);
    }
    int derived = read && !interrupted ? wifiPmk(repeaterCfg.localSsid, read, apPmk) : -1;
    if (!derived && strlen(apPass) >= 8 && strlen(apPass) <= 63) {
      snprintf(repeaterCfg.apPassphrase, sizeof(repeaterCfg.apPassphrase), "%s", apPass);
      repeaterCfg.hasApPassphrase = true;
    }
    forced_memzero(apPass, sizeof(apPass));
    if (derived) {
      forced_memzero(pmk, sizeof(pmk)); forced_memzero(apPmk, sizeof(apPmk));
      forced_memzero(&secCfg, sizeof(secCfg)); forced_memzero(&repeaterCfg, sizeof(repeaterCfg));
      return 1;
    }
  }
  if (repeaterCfg.active && !repeaterCfg.apOpen) activeApPmk = apPmk;
  libusb_context *context = NULL;
  int result = 0;
  bool openCapture = monitoring || (monInject && strcmp(monTxConfig.outPath, "none") != 0); // survey writes NDJSON, never a pcap
  bool sidecarOpened = false;
  if (sidecarPcapPath[0] && sidecarKeylogPath[0]) {
    struct stat lsPcap, lsKey;
    if (lstat(sidecarPcapPath, &lsPcap) == 0 && lstat(sidecarKeylogPath, &lsKey) == 0 &&
        lsPcap.st_dev == lsKey.st_dev && lsPcap.st_ino == lsKey.st_ino) {
      fputs("sidecar: --monitor-pcap and --keylog must be different files\n", stderr);
      result = SESSION_SETUP_FAILED; goto done;
    }
  }
  if (authenticate && secCfg.eapMode == EAP_MODE_FAST &&
      validateAndPreparePacFile(secCfg.eapPacFile) != 0) {
    perror("EAP-FAST --pac-file");
    result = SESSION_SETUP_FAILED;
    goto done;
  }
  if (sidecarPcapPath[0]) {
    sidecar.fd = sidecarOpenOutput(sidecarPcapPath);
    if (sidecar.fd < 0) {
      perror("sidecar --monitor-pcap"); result = SESSION_SETUP_FAILED; goto done;
    }
  }
  if (sidecarKeylogPath[0]) {
    sidecarKeylogFd = sidecarOpenOutput(sidecarKeylogPath);
    if (sidecarKeylogFd < 0) {
      perror("sidecar --keylog"); result = SESSION_SETUP_FAILED; goto done;
    }
  }
  if (sidecar.fd >= 0 && sidecarKeylogFd >= 0) {
    struct stat stPcap, stKey;
    if (fstat(sidecar.fd, &stPcap) || fstat(sidecarKeylogFd, &stKey) ||
        (stPcap.st_dev == stKey.st_dev && stPcap.st_ino == stKey.st_ino)) {
      fputs("sidecar: --monitor-pcap and --keylog must be different files\n", stderr);
      result = SESSION_SETUP_FAILED; goto done;
    }
  }
  if (sidecar.fd >= 0) {
    if (sidecarPcapInitFd(sidecar.fd)) {
      perror("sidecar --monitor-pcap"); result = SESSION_SETUP_FAILED; goto done;
    }
    sidecarOpened = true;
  }
  if (dataMode == 3 && tunnelStart()) { result = LIBUSB_ERROR_ACCESS; goto done; }
  if (openCapture && captureOpen(&monitor, monInject ? monTxConfig.outPath : argv[5], monitorFilter)) {
    result = SESSION_SETUP_FAILED;
    goto done;
  }
  result = libusb_init(&context);
  if (result < 0) goto done;
  usbContext = context;
  libusb_device_handle *usb = NULL;
  result = openAdapter(context, &usb);
  if (result == 0) {
    puts("device=2357:0120 interface_claimed=true");
    result = probe(usb);
    uint8_t efuse[512];
    if (result == 0 && (strcmp(argv[1], "efuse") == 0 || scan || shutdownOnly))
      result = readEfuse(usb, efuse, !scan && !shutdownOnly);
    if (result == 0 && shutdownOnly) {
      uint32_t mcu;
      result = readReg(usb, 0x80, 4, &mcu);
      if (result == 0 && !(mcu & 0x80)) {
        puts("PASS: adapter firmware already stopped; no session started");
      } else if (result == 0) {
        result = recoverAdapter(usb);
        if (result == 0) puts("PASS: adapter radio/firmware powered down; no session started");
      }
    }
    if (result == 0 && firmware) {
      unsigned attempts = 0, successes = 0;
      do {
        if (interrupted) { result = LIBUSB_ERROR_INTERRUPTED; break; }
        if (dataMode == 3 && tunnel.control >= 0) {
          struct pollfd p = {.fd=tunnel.control, .events=POLLIN};
          if (poll(&p, 1, 0) != 0 || send(tunnel.control, "H", 1, 0) != 1) {
            result = LIBUSB_ERROR_IO; break;
          }
        }
        bool poweredDown;
        sessionReadyAt = 0; memset(autoChosen, 0, sizeof(autoChosen));
        result = firmwareTest(usb, argv[2], scan ? efuse : NULL, ssid, calibrationChannel, associate,
                               needPmk ? pmk : NULL, dataMode, (monitoring || surveying || monInject) ? &monitor : NULL,
                               &poweredDown);
        result = afterCancellation(result, interrupted);
        if (attempts < UINT_MAX) attempts++;
        if (result == 0 && successes < UINT_MAX) successes++;
        if (autoTest && !onboardingMode && !interrupted && autoFallback(result, poweredDown, monotonicMs())) {
          puts("connect: setup failed; trying again with a simpler mode or another access point");
          continue;
        }
        if (result == SESSION_ROAM_REQUESTED && poweredDown && !interrupted && fwConnect) {
          puts("connect: roaming to selected 11k/11v candidate");
          continue;
        }
        if (!reconnectMode) break;
        printf("reconnect progress: attempt=%u successful_sessions=%u mode=%s result=%d powered_down=%s\n",
               attempts, successes, fwConnect ? "maintained" : "two-session-test", result, poweredDown ? "yes" : "no");
        if (!reconnectAgain(result, poweredDown, attempts, successes, interrupted,
                            fwConnect || fwReconnect, fwConnect)) break;
        if (result == LIBUSB_ERROR_NO_DEVICE) {
          // Removal prevents radio teardown; host cleanup is still mandatory.
          result = afterCleanup(result, tunnelRelease(true));
          if (result == SESSION_CLEANUP_FAILED) break;
          int release = libusb_release_interface(usb, 0);
          libusb_close(usb); usb = NULL;
          if (release < 0 && release != LIBUSB_ERROR_NO_DEVICE) { result = release; break; }
          puts(fwConnect ? "USB adapter disconnected; tunnel removed; waiting for the same adapter (Ctrl-C stops)" :
                          "USB adapter disconnected; tunnel removed; waiting up to 30s for the same adapter");
          for (;;) {
            do {
              result = waitForAdapter(context, &usb, 30000);
            } while (fwConnect && result == LIBUSB_ERROR_TIMEOUT && !interrupted);
            if (result == 0) result = probe(usb);
            uint8_t replacement[512];
            if (result == 0) result = readEfuse(usb, replacement, false);
            if (fwConnect && result == LIBUSB_ERROR_NO_DEVICE && !interrupted) {
              int release = libusb_release_interface(usb, 0);
              libusb_close(usb); usb = NULL;
              if (release < 0 && release != LIBUSB_ERROR_NO_DEVICE) { result = release; break; }
              puts("USB adapter vanished during reopen probe; continuing to wait");
              continue;
            }
            if (result == 0 && memcmp(efuse, replacement, sizeof(efuse))) {
              fputs("replacement factory map differs; refusing to initialize another adapter\n", stderr);
              result = LIBUSB_ERROR_ACCESS;
            }
            break;
          }
          if (result < 0) break;
          puts("USB adapter reopened and original factory map verified; starting fresh session");
          continue;
        }
        uint64_t jitter = 0;
        if (os_get_random((uint8_t *)&jitter, sizeof(jitter))) jitter = monotonicMs();
        unsigned delayMs = reconnectBackoffMs(attempts, jitter);
        struct timespec remaining = {.tv_sec = delayMs / 1000u,
                                     .tv_nsec = (long)(delayMs % 1000u) * 1000000L};
        printf("Waiting %ums before fresh association; Ctrl-C stops reconnect\n", delayMs);
        while (!interrupted && nanosleep(&remaining, &remaining)) {
          if (errno != EINTR) { result = LIBUSB_ERROR_OTHER; break; }
        }
        if (interrupted) { result = LIBUSB_ERROR_INTERRUPTED; break; }
        if (result == LIBUSB_ERROR_OTHER) break;
      } while (true);
      if (reconnectMode && !fwConnect) {
        if (result == 0 && successes != 2) result = LIBUSB_ERROR_TIMEOUT;
        if (result == 0) puts(tunnel.reuse ?
          "PASS: two fresh WPA/DHCP/tunnel traffic windows completed in one process" :
          "PASS: two fresh WPA/DHCP/USB DNS sessions completed in one process");
      }
    }
    if (usb) {
      int release = libusb_release_interface(usb, 0);
      result = afterCleanup(result, release);
    }
  }
  if (usb) libusb_close(usb);
  libusb_exit(context);
done:
  if (sidecarOpened)
    fprintf(stderr, "sidecar: saved=%llu skipped=%llu write_errors=%llu\n",
            (unsigned long long)sidecar.saved, (unsigned long long)sidecar.skipped,
            (unsigned long long)sidecar.writeErrors);
  if (sidecarClose(&sidecar) && result >= 0) result = LIBUSB_ERROR_IO;
  sidecarKeylogClose();
  if (dataMode == 3) result = afterCleanup(result, tunnelClose());
  if (apShareMode) result = afterCleanup(result, apShareClose());
  if (openCapture) result = afterCleanup(result, captureClose(&monitor));
  pmksaCacheClear();
  oweClearPending();
  ftCacheClear(&activeFtCache);
  forced_memzero(lastAssocRespIes, sizeof(lastAssocRespIes));
  lastAssocRespIesLen = 0;
  tdClear();
  forced_memzero(pmk, sizeof(pmk));
  forced_memzero(apPmk, sizeof(apPmk));
  activeApPmk = NULL;
  forced_memzero(&secCfg, sizeof(secCfg));
  forced_memzero(&ppBaseSecCfg, sizeof(ppBaseSecCfg));
  forced_memzero(ppCachedEapPassword, sizeof(ppCachedEapPassword));
  ppCachedEapPasswordSet = false;
  forced_memzero(&ppActiveStore, sizeof(ppActiveStore));
  ppStoreLoaded = false;
  forced_memzero(&repeaterCfg, sizeof(repeaterCfg));
  wpsDppWipeConfig(&wpsDppCfg);
  forced_memzero(&apCfg.eapServer, sizeof(apCfg.eapServer));
  if (result < 0) fprintf(stderr, "FAIL: %s\n",
                         result == SESSION_LINK_LOST ? "association lost" :
                         result == SESSION_LEASE_LOST ? "DHCP lease lost" :
                         result == SESSION_CLEANUP_FAILED ? "cleanup failed" :
                         result == SESSION_SETUP_FAILED ? "capture setup failed" :
                         result == SESSION_ROAM_REQUESTED ? "roam requested" :
                         libusb_error_name(result));
  if (tunnel.bench) benchReport(); // Always the last line.
  return result < 0 ? 1 : 0;
}
