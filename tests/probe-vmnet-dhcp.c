// Manual native DHCP preflight; reuses production DHCP codec, never opens USB.
#define main driverMain
#include "../src/t2u.c"
#undef main
#define T2U_VMNET_EMBEDDED
#include "probe-vmnet.c"

static int packetSocket = -1;
static uint8_t own[6];

static int exchangeDhcp(interface_ref interface, uint64_t maximum) {
  if (maximum < 342 || maximum > 4096) return 1;
  uint8_t packet[336], ethernet[4096], llc[4096], router[6], nonce[4];
  uint32_t xid = arc4random();
  arc4random_buf(nonce, sizeof(nonce));
  struct DhcpLease lease = {0};
  unsigned dnsTries = 0;
  // Bounded exchanges: discover/offer, request/ack, then one DNS query to the
  // gateway's proxy (what clients are told to use) and one to a public
  // resolver, which is only reachable through NAT forwarding.
  for (unsigned stage = 0; stage < 4; stage++) {
    uint32_t server = stage == 2 ? lease.dns : 0x08080808;
    size_t length = 65;
    if (stage < 2) {
      length = dhcpPacket(packet, own, xid, stage ? 3 : 1, &lease);
      if (length != sizeof(packet)) return 1;
      // Phones and Macs leave the broadcast flag clear and get unicast replies;
      // do the same. A zero UDP checksum means none over IPv4.
      memset(packet + 46, 0, 2); memset(packet + 34, 0, 2);
      memset(ethernet, 255, 6);
    } else {
      // The operator's home resolver drops example.com, so ask for another
      // 7-letter .com name; layout is unchanged and checksum 0 means none.
      dnsPacket(packet, lease.address, server, nonce);
      memcpy(packet + 49, "youtube", 7); memset(packet + 34, 0, 2);
      memcpy(ethernet, router, 6);
    }
    memcpy(ethernet + 6, own, 6);
    memcpy(ethernet + 12, packet + 6, length - 6);
    struct iovec iov = {.iov_base=ethernet, .iov_len=length + 6};
    struct vmpktdesc descriptor = {.vm_pkt_size=length + 6,
      .vm_pkt_iov=&iov, .vm_pkt_iovcnt=1};
    int count = 1;
    vmnet_return_t status = packetSocket < 0 ? vmnet_write(interface, &descriptor, &count) :
      send(packetSocket, ethernet, length + 6, 0) == (ssize_t)(length + 6) ? VMNET_SUCCESS : VMNET_FAILURE;
    if (status != VMNET_SUCCESS || count != 1) {
      fprintf(stderr, "DHCP write status=%d count=%d\n", status, count); return 1;
    }
    bool accepted = false;
    uint64_t start = monotonicMs();
    if (start == UINT64_MAX) return 1;
    for (;;) {
      uint64_t now = monotonicMs();
      if (now == UINT64_MAX || now < start || now - start >= (stage >= 2 ? 1000 : 3000)) break;
      iov.iov_len = (size_t)maximum;
      descriptor.vm_pkt_size = (size_t)maximum; descriptor.vm_flags = 0; count = 1;
      if (packetSocket < 0) status = vmnet_read(interface, &descriptor, &count);
      else {
        struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1};
        ssize_t received = recvmsg(packetSocket, &message, MSG_DONTWAIT);
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) count = 0;
        else if (received < 0 || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) status = VMNET_FAILURE;
        else descriptor.vm_pkt_size = (size_t)received;
      }
      if (status != VMNET_SUCCESS || count < 0 || count > 1) {
        fprintf(stderr, "DHCP read status=%d count=%d\n", status, count); return 1;
      }
      if (!count) { usleep(10000); continue; }
      size_t size = descriptor.vm_pkt_size;
      // Like a real client, answer the gateway's ARP: no IP reply arrives without it.
      if (stage >= 2 && size >= 42 && ethernet[12] == 8 && ethernet[13] == 6 &&
          WPA_GET_BE16(ethernet + 20) == 1 && WPA_GET_BE32(ethernet + 38) == lease.address) {
        uint8_t arp[36], reply[42];
        arpPacket(arp, 2, own, lease.address, ethernet + 22, WPA_GET_BE32(ethernet + 28));
        memcpy(reply, ethernet + 22, 6); memcpy(reply + 6, own, 6); memcpy(reply + 12, arp + 6, 30);
        struct iovec arpIov = {.iov_base=reply, .iov_len=sizeof(reply)};
        struct vmpktdesc arpDescriptor = {.vm_pkt_size=sizeof(reply), .vm_pkt_iov=&arpIov, .vm_pkt_iovcnt=1};
        int arpCount = 1;
        if (packetSocket < 0 ? vmnet_write(interface, &arpDescriptor, &arpCount) != VMNET_SUCCESS :
            send(packetSocket, reply, sizeof(reply), 0) != (ssize_t)sizeof(reply)) return 1;
        continue;
      }
      if (size < 14 || size > maximum || !unicastMac(ethernet + 6) ||
          (memcmp(ethernet, own, 6) && !is_broadcast_ether_addr(ethernet)) ||
          ethernet[12] != 8 || ethernet[13] != 0) continue;
      memcpy(llc, (uint8_t[]){0xaa,0xaa,3,0,0,0}, 6);
      memcpy(llc + 6, ethernet + 12, size - 12);
      if (stage >= 2) {
        // Our query's answer from the asked server: NOERROR with records.
        if (size < 50 || llc[8] != 0x45 || llc[17] != 17 || WPA_GET_BE32(llc + 20) != server ||
            WPA_GET_BE16(llc + 28) != 53 || memcmp(llc + 36, nonce, 2) ||
            (WPA_GET_BE16(llc + 38) & 0x800f) != 0x8000 || !WPA_GET_BE16(llc + 42)) continue;
        accepted = true;
        fprintf(stderr, "DNS answer from %s (try %u)\n",
                stage == 2 ? "the gateway proxy" : "8.8.8.8 through NAT", dnsTries + 1);
        break;
      }
      struct DhcpLease reply;
      if (decodeDhcp(llc, size - 6, own, xid, &reply) ||
          reply.type != (stage ? 5 : 2) || !usableLease(&reply) || !unicastIp(reply.dns)) continue;
      if (stage && (reply.address != lease.address || reply.server != lease.server)) continue;
      lease = reply; accepted = true; memcpy(router, ethernet + 6, 6);
      fprintf(stderr, "DHCP %s validated: address/router/DNS/lease supplied\n", stage ? "ACK" : "OFFER");
      break;
    }
    // Measured: the gateway's DNS proxy ignores queries for its first ~3 s;
    // a phone's resolver retries the same way.
    if (!accepted && stage >= 2 && ++dnsTries < 8) { stage--; continue; }
    if (!accepted) { fprintf(stderr, "probe stage %u timed out\n", stage); return 1; }
  }
  fprintf(stderr, "PASS: native Ethernet DHCP with unicast replies, DNS via gateway proxy and via NAT; no radio claim\n");
  return 0;
}

int main(int argc, char **argv) {
  arc4random_buf(own, sizeof(own)); own[0] = (own[0] | 2) & 0xfe;
  if (argc == 1) return runVmnetSession(exchangeDhcp, 20);
  if (argc != 4 || strcmp(argv[1], "--packet-socket") || strlen(argv[3]) != 12) return 2;
  char *end;
  long fd = strtol(argv[2], &end, 10);
  if (!*argv[2] || *end || fd < 3 || fd > INT_MAX) return 2;
  packetSocket = (int)fd;
  int type; socklen_t size = sizeof(type);
  if (getsockopt(packetSocket, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_DGRAM) return 2;
  for (unsigned i = 0; i < 6; i++) {
    char pair[3] = {argv[3][2*i], argv[3][2*i+1], 0};
    if (!isxdigit((unsigned char)pair[0]) || !isxdigit((unsigned char)pair[1])) return 2;
    own[i] = (uint8_t)strtoul(pair, NULL, 16);
  }
  if (!unicastMac(own)) return 2;
  return exchangeDhcp(NULL, 1514);
}
