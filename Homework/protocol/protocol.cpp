#include "protocol.h"
#include "common.h"
#include "lookup.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

RipngErrorCode disassemble(const uint8_t *packet, uint32_t len,
                         RipngPacket *output) {
  // 1. len 是否不小于一个 IPv6 header 的长度。
  if (len < sizeof(ip6_hdr)) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 2. IPv6 Header 中的 Payload Length 加上 Header 长度是否等于 len。
  struct ip6_hdr *ip6 = (ip6_hdr *)packet;
  uint16_t payload_len = ntohs(ip6->ip6_plen);
  if (payload_len + sizeof(ip6_hdr) != len) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 3. IPv6 Header 中的 Next header 字段是否为 UDP协议。
  uint8_t nxt_header = ip6->ip6_nxt;
  if (nxt_header != IPPROTO_UDP) {
    return RipngErrorCode::ERR_IPV6_NEXT_HEADER_NOT_UDP;
  }

  // 4. IPv6 Header 中的 Payload Length 是否包括一个 UDP header 的长度。
  if (payload_len < sizeof(udphdr)) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 5. 检查 UDP 源端口和目的端口是否都为 521。
  udphdr *udp = (udphdr *)(packet + sizeof(ip6_hdr));
  uint16_t src_port = ntohs(udp->uh_sport);
  uint16_t dst_port = ntohs(udp->uh_dport);
  if (src_port != 521 || dst_port != 521) {
    return RipngErrorCode::ERR_UDP_PORT_NOT_RIPNG;
  }

  // 6. 检查 UDP header 中 Length 是否等于 UDP header 长度加上 RIPng header
  // 长度加上 RIPng entry 长度的整数倍。
  uint16_t udp_len = ntohs(udp->uh_ulen);
  if ((udp_len - sizeof(udphdr) - sizeof(ripng_hdr)) % 20 != 0) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 7. 检查 RIPng header 中的 Command 是否为 1 或 2，
  // Version 是否为 1，Zero（Reserved） 是否为 0。
  ripng_hdr* ripng_header = (ripng_hdr *)(packet + sizeof(ip6_hdr) + sizeof(udphdr));
  uint8_t command = ripng_header->command;
  uint8_t version = ripng_header->version;
  uint16_t zero = ntohs(ripng_header->zero);
  if (command != 1 && command != 2) {
    return RipngErrorCode::ERR_RIPNG_BAD_COMMAND;
  }
  if (version != 1) {
    return RipngErrorCode::ERR_RIPNG_BAD_VERSION;
  }
  if (zero != 0) {
    return RipngErrorCode::ERR_RIPNG_BAD_ZERO;
  }
  output->command = command;

  // 8. 对每个 RIPng entry，当 Metric=0xFF 时，检查 Prefix Len
  // 和 Route Tag 是否为 0。
  // 9. 对每个 RIPng entry，当 Metric!=0xFF 时，检查 Metric 是否属于
  // [1,16]，并检查 Prefix Len 是否属于 [0,128]，Prefix Len 是否与 IPv6 prefix
  // 字段组成合法的 IPv6 前缀。
  uint32_t num_entries = (udp_len - sizeof(udphdr) - 4) / 20;
  for (int i = 0; i < num_entries; ++i) {
    ripng_rte* entry = (ripng_rte *)(packet + sizeof(ip6_hdr) + sizeof(udphdr) + sizeof(ripng_hdr) + i * 20);
    in6_addr prefix = entry->prefix_or_nh;
    uint16_t route_tag = ntohs(entry->route_tag);
    uint8_t prefix_len = entry->prefix_len;
    uint8_t metric = entry->metric;

    if (metric == 0xFF) {
      // 当 Metric=0xFF 时，检查 Prefix Len 和 Route Tag 是否为 0。
      if (route_tag != 0 || prefix_len != 0) {
        return RipngErrorCode::ERR_RIPNG_BAD_ROUTE_TAG;
      }
    } else {
      // 当 Metric!=0xFF 时，检查 Metric 是否属于 [1,16]，
      // 并检查 Prefix Len 是否属于 [0,128]，Prefix Len
      // 是否与 IPv6 prefix 字段组成合法的 IPv6 前缀。
      if (metric < 1 || metric > 16) {
        return RipngErrorCode::ERR_RIPNG_BAD_METRIC;
      }
      if (prefix_len < 0 || prefix_len > 128) {
        return RipngErrorCode::ERR_RIPNG_BAD_PREFIX_LEN;
      }
      in6_addr mask = len_to_mask(prefix_len);
      if ((prefix & mask) != prefix) {
        return RipngErrorCode::ERR_RIPNG_INCONSISTENT_PREFIX_LENGTH;
      }
    }

    output->entries[i] = *entry;
  }
  output->numEntries = num_entries;

  return RipngErrorCode::SUCCESS;
}

uint32_t assemble(const RipngPacket *ripng, uint8_t *buffer) {
  buffer[0] = ripng->command;
  buffer[1] = 1;
  buffer[2] = 0;
  buffer[3] = 0;
  for (uint32_t i = 0; i < ripng->numEntries; ++i) {
    memcpy(buffer + sizeof(ripng_hdr) + i * 20, &ripng->entries[i], 20);
  }
  return sizeof(ripng_hdr) + ripng->numEntries * 20;
}