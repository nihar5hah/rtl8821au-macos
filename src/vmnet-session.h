// Shared native lifecycle for the manual probe and bounded packet broker.
// Caller owns host forwarding restoration; vmnet_stop_interface does not do it.
#include <arpa/inet.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <unistd.h>
#include <vmnet/vmnet.h>

static int runVmnetSessionInternal(
    int (^exchange)(interface_ref, uint64_t, uint64_t), unsigned seconds, bool enableIpv6) {
  if (geteuid() != 0) {
    fprintf(stderr, "This manual probe requires administrator authorization.\n");
    return 1;
  }
  if (__builtin_available(macOS 26.0, *)) {
    vmnet_return_t status = VMNET_FAILURE;
    vmnet_network_configuration_ref config =
      vmnet_network_configuration_create(VMNET_SHARED_MODE, &status);
    if (!config) { fprintf(stderr, "configuration: %d\n", status); return 1; }
    if (!enableIpv6) {
      vmnet_network_configuration_disable_nat66(config);
      vmnet_network_configuration_disable_router_advertisement(config);
    }
    vmnet_network_ref network = vmnet_network_create(config, &status);
    CFRelease(config);
    if (!network) { fprintf(stderr, "network create: %d\n", status); return 1; }
    struct in_addr subnet, mask;
    char subnetText[INET_ADDRSTRLEN], maskText[INET_ADDRSTRLEN];
    vmnet_network_get_ipv4_subnet(network, &subnet, &mask);
    fprintf(stderr, "reserved subnet=%s mask=%s\n",
      inet_ntop(AF_INET, &subnet, subnetText, sizeof(subnetText)),
      inet_ntop(AF_INET, &mask, maskText, sizeof(maskText)));
    if (enableIpv6) {
      struct in6_addr prefix6;
      uint8_t prefixLen = 0;
      char prefixText[INET6_ADDRSTRLEN] = {0};
      vmnet_network_get_ipv6_prefix(network, &prefix6, &prefixLen);
      if (prefixLen && inet_ntop(AF_INET6, &prefix6, prefixText, sizeof(prefixText)))
        fprintf(stderr, "reserved ipv6_prefix=%s/%u\n", prefixText, prefixLen);
    }
    xpc_object_t description = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_bool(description, vmnet_enable_isolation_key, true);
    xpc_dictionary_set_bool(description, vmnet_allocate_mac_address_key, false);
    dispatch_queue_t queue = dispatch_queue_create("t2u.vmnet-probe", NULL);
    dispatch_semaphore_t finished = dispatch_semaphore_create(0);
    __block int result = 1;
    __block interface_ref interface = NULL;
    /* Serialize creation and callbacks so interface is assigned before use. */
    dispatch_sync(queue, ^{
      interface = vmnet_interface_start_with_network(network, description, queue,
        ^(vmnet_return_t startStatus, xpc_object_t parameters) {
          fprintf(stderr, "interface start: %d\n", startStatus);
          if (startStatus != VMNET_SUCCESS) {
            dispatch_semaphore_signal(finished);
            return;
          }
          uint64_t maxPacket = xpc_dictionary_get_uint64(parameters, vmnet_max_packet_size_key);
          uint64_t maxRead = xpc_dictionary_get_uint64(parameters, vmnet_read_max_packets_key);
          fprintf(stderr, "mtu=%llu max_packet=%llu read_max=%llu\n",
            (unsigned long long)xpc_dictionary_get_uint64(parameters, vmnet_mtu_key),
            (unsigned long long)maxPacket, (unsigned long long)maxRead);
          int packetResult = exchange ? exchange(interface, maxPacket, maxRead ? maxRead : 1) : 0;
          vmnet_return_t stopRequest = vmnet_stop_interface(interface, queue,
            ^(vmnet_return_t stopStatus) {
              fprintf(stderr, "interface stop: %d\n", stopStatus);
              result = stopStatus == VMNET_SUCCESS ? packetResult : 1;
              dispatch_semaphore_signal(finished);
            });
          if (stopRequest != VMNET_SUCCESS) {
            fprintf(stderr, "stop request: %d\n", stopRequest);
            dispatch_semaphore_signal(finished);
          }
        });
    });
    xpc_release(description);
    if (!interface) {
      fprintf(stderr, "interface start returned NULL\n");
      CFRelease(network);
      dispatch_release(finished);
      dispatch_release(queue);
      return 1;
    }
    dispatch_time_t limit = seconds ?
      dispatch_time(DISPATCH_TIME_NOW, (int64_t)seconds * NSEC_PER_SEC) : DISPATCH_TIME_FOREVER;
    if (dispatch_semaphore_wait(finished, limit)) {
      fprintf(stderr, "lifecycle timed out; exiting with explicit stop unconfirmed; caller must restore forwarding\n");
      _exit(124);
    }
    /* Drain callbacks before releasing their captured objects. */
    dispatch_sync(queue, ^{});
    CFRelease(network);
    dispatch_release(finished);
    dispatch_release(queue);
    return result;
  }
  fprintf(stderr, "This probe requires macOS 26 or newer.\n");
  return 1;
}

static inline int runVmnetSessionEx(
    int (*exchange)(interface_ref, uint64_t, uint64_t), unsigned seconds, bool enableIpv6) {
  return runVmnetSessionInternal(exchange ? ^int(interface_ref i, uint64_t m, uint64_t r) {
    return exchange(i, m, r);
  } : NULL, seconds, enableIpv6);
}

static inline int runVmnetSessionBatch(
    int (*exchange)(interface_ref, uint64_t, uint64_t), unsigned seconds) {
  return runVmnetSessionEx(exchange, seconds, false);
}

static inline int runVmnetSession(int (*exchange)(interface_ref, uint64_t), unsigned seconds) {
  return runVmnetSessionInternal(exchange ? ^int(interface_ref i, uint64_t m, uint64_t r) {
    (void)r;
    return exchange(i, m);
  } : NULL, seconds, false);
}
