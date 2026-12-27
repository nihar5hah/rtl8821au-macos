// Exercise real multi-client broker/socket lifecycle without privilege or native networking.
#include <poll.h>
static int observedPoll(struct pollfd *fds, nfds_t count, int timeout);
#define vmnet_read fakeVmnetRead
#define vmnet_write fakeVmnetWrite
#define vmnet_interface_set_event_callback fakeVmnetEvents
#define poll observedPoll
#define main helperMain
#include "../src/share-helper.c"
#undef main
#undef vmnet_read
#undef vmnet_write
#undef vmnet_interface_set_event_callback
#undef poll
#include <sys/wait.h>

static unsigned writes, reads;
static int expectedReadCount = 1;
static unsigned batchToReturn;
static int largestPollTimeout;
static int observedPoll(struct pollfd *fds, nfds_t count, int timeout) {
  if (controlPeer >= 0 && timeout > largestPollTimeout) largestPollTimeout = timeout;
  return poll(fds, count, timeout);
}
vmnet_return_t fakeVmnetEvents(interface_ref interface, interface_event_t events,
                               dispatch_queue_t queue, vmnet_interface_event_callback_t callback) {
  (void)interface; (void)events; (void)queue; (void)callback;
  return VMNET_SUCCESS;
}
static uint8_t response[14] = {2,0,0,0,0,1,2,0,0,0,0,2,8,0};
static uint8_t client2Mac[6] = {2,0,0,0,0,3};
vmnet_return_t fakeVmnetWrite(interface_ref interface, struct vmpktdesc *packets, int *count) {
  (void)interface;
  assert(*count == 1 && packets->vm_pkt_size == 14 && packets->vm_pkt_iovcnt == 1);
  assert(allowedFrameTable(packets->vm_pkt_iov->iov_base, 14, true));
  writes++;
  return VMNET_SUCCESS;
}
vmnet_return_t fakeVmnetRead(interface_ref interface, struct vmpktdesc *packets, int *count) {
  (void)interface;
  assert(*count == expectedReadCount);
  for (int i = 0; i < *count; i++) assert(packets[i].vm_pkt_size >= 1514);
  if (!writes) *count = 0;
  else if (batchToReturn) {
    unsigned n = batchToReturn;
    batchToReturn = 0;
    for (unsigned i = 0; i < n; i++) {
      memcpy(packets[i].vm_pkt_iov->iov_base, response, sizeof(response));
      ((uint8_t *)packets[i].vm_pkt_iov->iov_base)[11] = (uint8_t)(2 + i);
      packets[i].vm_pkt_size = sizeof(response);
      reads++;
    }
    *count = (int)n;
  } else {
    memcpy(packets->vm_pkt_iov->iov_base, response, sizeof(response));
    packets->vm_pkt_size = sizeof(response); reads++;
    *count = 1;
  }
  return VMNET_SUCCESS;
}

int main(void) {
  assert(!selftest());
  // Verify helper socket validation rejects traversal, extra slashes, trailing slash,
  // non-t2u prefixes, and bad SUDO_UID values directly.
  {
    uid_t owner = 0, parsed = 0;
    assert(!validSocketPath("/tmp/t2u-broker-abc/sub/control", &owner));
    assert(!validSocketPath("/tmp/t2u-broker-abc/", &owner));
    assert(!validSocketPath("/tmp/t2u-broker-abc//control", &owner));
    assert(!validSocketPath("/tmp/t2u-broker-abc/../t2u-other/control", &owner));
    assert(!validSocketPath("/tmp/t2u-/control", &owner));
    assert(!validSocketPath("/tmp/t2u-broker-abc/. ", &owner));
    assert(!validSocketPath("/var/tmp/t2u-broker-abc/control", &owner));
    assert(!parseSudoUid("42", &parsed) && parsed == 42);
    assert(parseSudoUid("0", &parsed) != 0);
    assert(parseSudoUid("", &parsed) != 0);
    assert(parseSudoUid(" 42", &parsed) != 0);
    assert(parseSudoUid("42abc", &parsed) != 0);
    assert(parseSudoUid("4294967296", &parsed) != 0);
    // Verify sigaction installed without SA_RESTART for SIGINT/SIGTERM/SIGHUP.
    struct sigaction sa;
    int sigs[3] = {SIGINT, SIGTERM, SIGHUP};
    for (unsigned i = 0; i < 3; i++) {
      assert(!sigaction(sigs[i], NULL, &sa));
      assert(sa.sa_handler == cancel && !(sa.sa_flags & SA_RESTART));
    }
    char *selfArgs[] = {"t2u-share-test", "selftest", NULL};
    assert(geteuid() != 0 && !helperMain(2, selfArgs));
  }
  // 0: clean EOF; 1: oversized frame dropped (broker stays alive); 2: unlisted source dropped (stays alive);
  // 3: valid client1 duplex; 4: batched vmnet_read (3 pkts); 5: events fallback; 6: dynamic 'A' add + 'D' remove client2.
  for (unsigned scenario = 0; scenario < 7; scenario++) {
    fflush(stdout);
    int control[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, control));
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
      alarm(5); close(control[0]); controlPeer = control[1];
      memset(clients, 0, sizeof(clients));
      assert(addClient(response));
      int result;
      if (scenario == 4) {
        expectedReadCount = 16; batchToReturn = 3;
        result = brokerBatch(NULL, 1514, 64, false);
      } else {
        expectedReadCount = 1; batchToReturn = 0;
        result = brokerBatch(NULL, 1514, 1, scenario == 5);
      }
      assert(result == 0);
      assert(writes == (scenario == 6 ? 2u : scenario >= 3 ? 1u : 0u));
      if (scenario == 4) assert(reads >= 3u);
      assert(largestPollTimeout <= 10);
      close(controlPeer); _exit(0);
    }
    close(control[1]);
    char ready;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary = {0};
    struct iovec iov = {.iov_base=&ready, .iov_len=1};
    struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
      .msg_control=ancillary.bytes, .msg_controllen=sizeof(ancillary.bytes)};
    assert(recvmsg(control[0], &message, 0) == 1 && ready == 'R' && !message.msg_flags);
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    assert(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS);
    assert(header->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    uint8_t frame[1515] = {0};
    memcpy(frame, response + 6, 6); memcpy(frame + 6, response, 6); frame[12] = 8;
    if (scenario == 1) assert(send(fd, frame, sizeof(frame), 0) == sizeof(frame));
    if (scenario == 2) {
      frame[11] ^= 4; assert(send(fd, frame, 14, 0) == 14);
    }
    if (scenario >= 3) {
      assert(send(fd, frame, 14, 0) == 14);
      uint8_t reply[64];
      struct pollfd waiting = {.fd=fd, .events=POLLIN};
      assert(poll(&waiting, 1, 1000) == 1 && recv(fd, reply, sizeof(reply), 0) == 14);
      if (scenario == 4) {
        assert(!memcmp(reply, response, 11) && reply[11] == 2);
        for (unsigned k = 1; k < 3; k++) {
          assert(poll(&waiting, 1, 1000) == 1 && recv(fd, reply, sizeof(reply), 0) == 14);
          assert(!memcmp(reply, response, 11) && reply[11] == (uint8_t)(2 + k));
        }
      } else {
        assert(!memcmp(reply, response, sizeof(response)));
      }
      if (scenario == 6) {
        uint8_t addCmd[7] = {'A'}; memcpy(addCmd + 1, client2Mac, 6);
        assert(send(control[0], addCmd, 7, 0) == 7);
        usleep(20000);
        memcpy(frame + 6, client2Mac, 6); frame[12] = 0x86; frame[13] = 0xdd;
        assert(send(fd, frame, 14, 0) == 14);
        usleep(20000);
        uint8_t delCmd[7] = {'D'}; memcpy(delCmd + 1, client2Mac, 6);
        assert(send(control[0], delCmd, 7, 0) == 7);
        usleep(20000);
        // After 'D', frames from client2 are silently dropped (writes stays 2).
        assert(send(fd, frame, 14, 0) == 14);
        usleep(20000);
      }
    }
    if (scenario == 1 || scenario == 2) usleep(20000);
    assert(send(control[0], "H", 1, 0) == 1);
    assert(!shutdown(control[0], SHUT_WR));
    int status; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(fd);
    close(control[0]);
  }
  puts("PASS: multi-client broker descriptor transfer, IPv6/dynamic add/remove, drop-not-abort and EOF paths");
  return 0;
}
