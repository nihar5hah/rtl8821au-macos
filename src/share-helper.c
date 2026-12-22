// Multi-client IPv4/IPv6 Ethernet broker for AP sharing. No USB, Wi-Fi keys or Wi-Fi parsing.
// Launch through the forwarding-restoration wrapper, never as a service.
#include "vmnet-session.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>

enum { MAX_CLIENTS = 16 };
struct ClientEntry { bool used; uint8_t mac[6]; };

static int controlPeer = -1;
static struct ClientEntry clients[MAX_CLIENTS];
static volatile sig_atomic_t canceled;
static void cancel(int signal) { (void)signal; canceled = 1; }

static bool unicast(const uint8_t mac[6]) {
  return !(mac[0] & 1) && memcmp(mac, (uint8_t[6]){0}, 6);
}

static bool hasClient(const uint8_t mac[6]) {
  for (unsigned i = 0; i < MAX_CLIENTS; i++)
    if (clients[i].used && !memcmp(clients[i].mac, mac, 6)) return true;
  return false;
}

static bool addClient(const uint8_t mac[6]) {
  if (!unicast(mac)) return false;
  if (hasClient(mac)) return true;
  for (unsigned i = 0; i < MAX_CLIENTS; i++) {
    if (!clients[i].used) {
      clients[i].used = true;
      memcpy(clients[i].mac, mac, 6);
      return true;
    }
  }
  return false;
}

static void removeClient(const uint8_t mac[6]) {
  for (unsigned i = 0; i < MAX_CLIENTS; i++) {
    if (clients[i].used && !memcmp(clients[i].mac, mac, 6)) {
      memset(&clients[i], 0, sizeof(clients[i]));
      return;
    }
  }
}

static bool allowedFrameTable(const uint8_t *frame, size_t length, bool outbound) {
  if (!frame || length < 14 || length > 1514 || !unicast(frame + 6)) return false;
  bool ipv4 = frame[12] == 0x08 && frame[13] == 0x00;
  bool arp  = frame[12] == 0x08 && frame[13] == 0x06;
  bool ipv6 = frame[12] == 0x86 && frame[13] == 0xdd;
  if (!ipv4 && !arp && !ipv6) return false;
  if (outbound) return hasClient(frame + 6);
  if (hasClient(frame)) return true;
  if ((ipv4 || arp) && !memcmp(frame, "\xff\xff\xff\xff\xff\xff", 6)) return true;
  if (ipv4 && frame[0] == 0x01 && frame[1] == 0x00 && frame[2] == 0x5e && !(frame[3] & 0x80)) return true;
  if (ipv6 && frame[0] == 0x33 && frame[1] == 0x33) return true;
  return false;
}

static int passPacketSocket(int peer, int descriptor) {
  char ready = 'R';
  struct iovec iov = {.iov_base=&ready, .iov_len=1};
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary = {0};
  struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
    .msg_control=ancillary.bytes, .msg_controllen=sizeof(ancillary.bytes)};
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
  return sendmsg(peer, &message, 0) == 1 ? 0 : -1;
}

static int waitReadable(int fd, int timeoutMs) {
  struct pollfd pending = {.fd=fd, .events=POLLIN};
  while (!canceled) {
    int ready = poll(&pending, 1, timeoutMs < 0 ? 250 : timeoutMs);
    if (ready > 0) return 1;
    if (ready == 0) {
      if (timeoutMs < 0) continue;
      return 0;
    }
    if (errno != EINTR) return -1;
  }
  return -1;
}

static int readClient(int peer, int setupMs, int trialMs, uint8_t client[6]) {
  uint8_t first;
  if (waitReadable(peer, setupMs) <= 0 || canceled || recv(peer, &first, 1, MSG_PEEK) != 1) return -1;
  // 'S' is an odd first octet, so cannot collide with a valid unicast client MAC.
  // AP readiness starts the join wait; trialMs < 0 waits until a client joins or control closes.
  if (first == 'S') {
    if (recv(peer, &first, 1, 0) != 1 || waitReadable(peer, trialMs) <= 0 || canceled) return -1;
  }
  return recv(peer, client, 6, MSG_WAITALL) == 6 && unicast(client) ? 0 : -1;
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

// Incremental nonblocking control parser: 'H' (1B), 'A'+MAC (7B), 'D'+MAC (7B).
// Returns: 1=ok/continue, 0=clean EOF, -1=protocol/read error.
struct ControlBuffer { uint8_t data[7]; size_t used; };
static int drainControl(int fd, struct ControlBuffer *cb) {
  for (;;) {
    size_t want = cb->used ? 7 - cb->used : 1;
    ssize_t n = recv(fd, cb->data + cb->used, want, MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
      if (errno == EINTR) continue;
      return -1;
    }
    if (!n) return cb->used == 0 ? 0 : -1;
    cb->used += (size_t)n;
    if (cb->used == 1) {
      if (cb->data[0] == 'H') { cb->used = 0; continue; }
      if (cb->data[0] != 'A' && cb->data[0] != 'D') return -1;
    }
    if (cb->used == 7) {
      if (cb->data[0] == 'A') {
        if (!addClient(cb->data + 1)) return -1;
      } else {
        removeClient(cb->data + 1);
      }
      cb->used = 0;
    }
  }
}

static int brokerBatch(interface_ref interface, uint64_t maximum,
                       uint64_t maxRead, bool enableEvents) {
  if (maximum < 1514 || maximum > 4096) return 1;
  uint64_t batch = maxRead < 1 ? 1 : maxRead > 16 ? 16 : maxRead;
  int pair[2], wake[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
  int result = 1;
  bool eventsActive = false;
  dispatch_queue_t eventQueue = NULL;
  uint8_t (*rxFrames)[4096] = NULL;
  struct iovec rxIovs[16];
  struct vmpktdesc rxPackets[16];
  const int buffer = 512 * 1024;
  for (unsigned i = 0; i < 2; i++)
    if (fcntl(pair[i], F_SETFD, FD_CLOEXEC) ||
        fcntl(pair[i], F_SETFL, O_NONBLOCK) ||
        setsockopt(pair[i], SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) ||
        setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer))) goto done;
  rxFrames = calloc(batch, sizeof(*rxFrames));
  if (!rxFrames) goto done;
  if (enableEvents && !pipe(wake) &&
      !fcntl(wake[0], F_SETFD, FD_CLOEXEC) && !fcntl(wake[0], F_SETFL, O_NONBLOCK) &&
      !fcntl(wake[1], F_SETFD, FD_CLOEXEC) && !fcntl(wake[1], F_SETFL, O_NONBLOCK)) {
    eventQueue = dispatch_queue_create("t2u.vmnet-events", NULL);
    int wakeWrite = wake[1];
    if (eventQueue && vmnet_interface_set_event_callback(interface,
          VMNET_INTERFACE_PACKETS_AVAILABLE, eventQueue,
          ^(interface_event_t events, xpc_object_t detail) {
            (void)detail;
            if (events & VMNET_INTERFACE_PACKETS_AVAILABLE) {
              unsigned char byte = 1;
              ssize_t ignored = write(wakeWrite, &byte, 1);
              (void)ignored;
            }
          }) == VMNET_SUCCESS) {
      eventsActive = true;
    } else {
      if (eventQueue) { dispatch_release(eventQueue); eventQueue = NULL; }
      close(wake[0]); close(wake[1]); wake[0] = wake[1] = -1;
    }
  } else if (wake[0] >= 0) {
    close(wake[0]); close(wake[1]); wake[0] = wake[1] = -1;
  }
  if (passPacketSocket(controlPeer, pair[1])) goto done;
  close(pair[1]); pair[1] = -1;
  struct ControlBuffer cb = {0};
  bool moreRx = false;
  while (!canceled) {
    struct pollfd watched[3] = {
      {.fd=controlPeer, .events=POLLIN},
      {.fd=pair[0], .events=POLLIN},
      {.fd=wake[0], .events=POLLIN}
    };
    nfds_t nfds = eventsActive ? 3 : 2;
    int ready = poll(watched, nfds, moreRx ? 0 : 10);
    if (ready < 0) { if (errno == EINTR) continue; break; }
    if (eventsActive && watched[2].revents) {
      unsigned char drain[64];
      while (read(wake[0], drain, sizeof(drain)) > 0) {}
    }
    if (watched[0].revents) {
      int ctl = drainControl(controlPeer, &cb);
      if (ctl == 0) { result = 0; break; }
      if (ctl < 0) break;
    }
    uint8_t frame[4096];
    if (watched[1].revents) {
      for (unsigned tx = 0; tx < 16; tx++) {
        struct iovec received = {.iov_base=frame, .iov_len=sizeof(frame)};
        struct msghdr message = {.msg_iov=&received, .msg_iovlen=1};
        ssize_t length = recvmsg(pair[0], &message, MSG_DONTWAIT);
        if (length < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK) break;
          goto fail;
        }
        if (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) goto fail;
        // Drop frames from a client that just disconnected instead of killing vmnet for all peers.
        if (!allowedFrameTable(frame, (size_t)length, true)) continue;
        struct iovec iov = {.iov_base=frame, .iov_len=(size_t)length};
        struct vmpktdesc packet = {.vm_pkt_size=(size_t)length,
          .vm_pkt_iov=&iov, .vm_pkt_iovcnt=1};
        int count = 1;
        if (vmnet_write(interface, &packet, &count) != VMNET_SUCCESS || count != 1) goto fail;
      }
    }
    for (uint64_t i = 0; i < batch; i++) {
      rxIovs[i] = (struct iovec){.iov_base=rxFrames[i], .iov_len=(size_t)maximum};
      rxPackets[i] = (struct vmpktdesc){.vm_pkt_size=(size_t)maximum,
        .vm_pkt_iov=&rxIovs[i], .vm_pkt_iovcnt=1};
    }
    int count = (int)batch;
    if (vmnet_read(interface, rxPackets, &count) != VMNET_SUCCESS ||
        count < 0 || count > (int)batch) break;
    moreRx = count == (int)batch;
    bool sendFailed = false;
    for (int i = 0; i < count; i++) {
      if (!allowedFrameTable(rxFrames[i], rxPackets[i].vm_pkt_size, false)) continue;
      ssize_t sent = send(pair[0], rxFrames[i], rxPackets[i].vm_pkt_size, MSG_DONTWAIT);
      if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) continue;
      if (sent != (ssize_t)rxPackets[i].vm_pkt_size) { sendFailed = true; break; }
    }
    if (sendFailed) break;
  }
fail:
done:
  if (eventsActive) {
    vmnet_interface_set_event_callback(interface, 0, NULL, NULL);
    dispatch_sync(eventQueue, ^{});
    dispatch_release(eventQueue);
  }
  if (wake[0] >= 0) close(wake[0]);
  if (wake[1] >= 0) close(wake[1]);
  free(rxFrames);
  close(pair[0]); if (pair[1] >= 0) close(pair[1]);
  return result;
}

static int brokerSession(interface_ref interface, uint64_t maximum, uint64_t maxRead) {
  return brokerBatch(interface, maximum, maxRead, true);
}

static int selftest(void) {
  memset(clients, 0, sizeof(clients));
  const uint8_t client[6] = {2,0,0,0,0,1}, client2[6] = {2,0,0,0,0,3}, other[6] = {2,0,0,0,0,2};
  assert(addClient(client) && addClient(client) && addClient(client2));
  assert(!addClient((uint8_t[6]){1,0,0,0,0,1}) && !addClient((uint8_t[6]){0}));
  uint8_t frame[1515] = {0};
  memcpy(frame, other, 6); memcpy(frame + 6, client, 6); frame[12] = 8;
  assert(allowedFrameTable(frame, 14, true));
  assert(allowedFrameTable(frame, 1514, true));
  assert(!allowedFrameTable(frame, 1515, true));
  for (size_t i = 0; i < 14; i++) assert(!allowedFrameTable(frame, i, true));
  assert(!allowedFrameTable(frame, 14, false));
  // Second authorized client also passes.
  memcpy(frame + 6, client2, 6);
  assert(allowedFrameTable(frame, 14, true));
  // IPv6 outbound & inbound (unicast + 33:33 multicast) allowed.
  frame[12] = 0x86; frame[13] = 0xdd;
  assert(allowedFrameTable(frame, 14, true));
  memcpy(frame, client2, 6); memcpy(frame + 6, other, 6);
  assert(allowedFrameTable(frame, 14, false));
  memcpy(frame, "\x33\x33\x00\x00\x00\x01", 6);
  assert(allowedFrameTable(frame, 14, false));
  // IPv4 multicast 01:00:5e:00:00:fb (mDNS) allowed inbound; non-IPv4 multicast rejected.
  frame[12] = 8; frame[13] = 0;
  memcpy(frame, "\x01\x00\x5e\x00\x00\xfb", 6);
  assert(allowedFrameTable(frame, 14, false));
  frame[3] = 0x80; assert(!allowedFrameTable(frame, 14, false));
  memset(frame, 255, 6); frame[13] = 6;
  assert(allowedFrameTable(frame, 14, false));
  memcpy(frame, client, 6); frame[13] = 1;
  assert(!allowedFrameTable(frame, 14, false));
  frame[12] = 8; frame[13] = 0; frame[6] |= 1;
  assert(!allowedFrameTable(frame, 14, false));
  removeClient(client2);
  memcpy(frame, other, 6); memcpy(frame + 6, client2, 6);
  assert(!allowedFrameTable(frame, 14, true));
  // Capacity check up to MAX_CLIENTS.
  memset(clients, 0, sizeof(clients));
  for (unsigned i = 1; i <= MAX_CLIENTS; i++) {
    uint8_t m[6] = {2,0,0,0,0,(uint8_t)i};
    assert(addClient(m));
  }
  assert(!addClient((uint8_t[6]){2,0,0,0,0,99}));
  memset(clients, 0, sizeof(clients));
  for (unsigned mode = 0; mode < 4; mode++) {
    int pair[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    if (mode == 1) assert(send(pair[0], "S", 1, 0) == 1);
    if (mode < 2) assert(send(pair[0], client, 6, 0) == 6);
    if (mode == 2) assert(send(pair[0], "S", 1, 0) == 1);
    if (mode == 3) assert(send(pair[0], client, 5, 0) == 5);
    assert(!shutdown(pair[0], SHUT_WR));
    uint8_t received[6];
    assert(readClient(pair[1], 10, 10, received) == (mode < 2 ? 0 : -1));
    if (mode < 2) assert(!memcmp(received, client, 6));
    close(pair[0]); close(pair[1]);
  }
  puts("PASS: broker multi-client table, IPv4/ARP/IPv6/multicast checks and client pinning protocol");
  char dirTemplate[] = "/tmp/t2u-socktest.XXXXXX";
  assert(mkdtemp(dirTemplate));
  char sockPath[128], linkPath[128];
  snprintf(sockPath, sizeof(sockPath), "%s/control", dirTemplate);
  snprintf(linkPath, sizeof(linkPath), "%s/link", dirTemplate);
  struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_len=sizeof(addr)};
  strcpy(addr.sun_path, sockPath);
  int ls = socket(AF_UNIX, SOCK_STREAM, 0);
  assert(ls >= 0 && !bind(ls, (struct sockaddr *)&addr, sizeof(addr)) && !chmod(sockPath, 0600));
  assert(!symlink(sockPath, linkPath));
  uid_t owner = 0;
  assert(validSocketPath(sockPath, &owner) && owner == geteuid());
  assert(!validSocketPath(linkPath, &owner));
  assert(!validSocketPath("relative", &owner));
  assert(!chmod(dirTemplate, 0755) && !validSocketPath(sockPath, &owner));
  assert(!chmod(dirTemplate, 0700));
  close(ls); unlink(linkPath); unlink(sockPath); rmdir(dirTemplate);
  puts("PASS: socket parent directory permissions and symlink rejection");
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "selftest")) return selftest();
  bool enableIpv6 = true;
  if (argc == 3 && !strcmp(argv[2], "--no-ipv6")) { enableIpv6 = false; argc = 2; }
  if (argc != 2 || geteuid()) return 1;
  signal(SIGPIPE, SIG_IGN); signal(SIGINT, cancel); signal(SIGTERM, cancel);
  uid_t owner = 0;
  struct sockaddr_un address = {.sun_family=AF_UNIX, .sun_len=sizeof(address)};
  if (!validSocketPath(argv[1], &owner)) return 1;
  strcpy(address.sun_path, argv[1]);
  controlPeer = socket(AF_UNIX, SOCK_STREAM, 0);
  if (controlPeer < 0) return 1;
  int result = 1;
  uid_t uid; gid_t gid;
  struct timeval timeout = {.tv_sec=5};
  uint8_t firstClient[6];
  if (fcntl(controlPeer, F_SETFD, FD_CLOEXEC) ||
      connect(controlPeer, (struct sockaddr *)&address, sizeof(address)) ||
      getpeereid(controlPeer, &uid, &gid) || uid != owner ||
      setsockopt(controlPeer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(controlPeer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
      send(controlPeer, "5", 1, 0) != 1) goto done;
  // Authorization occurs in the unprivileged AP; no network is created while idle.
  if (readClient(controlPeer, 180000, -1, firstClient) || !addClient(firstClient)) goto done;
  result = runVmnetSessionEx(brokerSession, 0, enableIpv6);
  // Acknowledges native stop only; launcher must verify host restoration.
  if (controlPeer < 0 || send(controlPeer, result ? "E" : "C", 1, 0) != 1) result = 1;
done:
  close(controlPeer);
  return result;
}
