#include "checksum.h"
// #include "protocol_ospf.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct pseudoHeader {
  struct in6_addr src;
  struct in6_addr dst;
  uint32_t len;
  uint8_t zero[3];
  uint8_t nxt;

  pseudoHeader() {
    memset(this, 0, sizeof(pseudoHeader));
  }

  pseudoHeader(in6_addr s, in6_addr d, uint32_t l, uint8_t n) {
    src = s;
    dst = d;
    len = l;
    memset(zero, 0, 3);
    nxt = n;
  }
};

struct ospf_header {
  uint8_t version;    // Version #
  uint8_t type;       // Type
  uint16_t length;    // Packet length
  uint32_t router_id; // Router ID
  uint32_t area_id;   // Area ID
  uint16_t checksum;  // Checksum
  uint8_t instance;   // Instance ID
  uint8_t zero;       // 0
};

uint16_t calculateChecksum(const uint8_t *data, size_t len) {
  uint32_t sum = 0;
  for (size_t i = 0; i < len; i += 2) {
    sum += (data[i] << 8) | (i + 1 < len ? data[i + 1] : 0);
  }
  while (sum >> 16) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

bool validateAndFillChecksum(uint8_t *packet, size_t len) {
  struct ip6_hdr *ip6 = (struct ip6_hdr *)packet;

  // check next header
  uint8_t nxt_header = ip6->ip6_nxt;
  if (nxt_header == IPPROTO_UDP) {
    // UDP
    // length: udp->uh_ulen
    // checksum: udp->uh_sum
    struct udphdr *udp = (struct udphdr *)&packet[sizeof(struct ip6_hdr)];
    size_t udp_len = ntohs(udp->uh_ulen);
    uint16_t received_checksum = udp->uh_sum;

    pseudoHeader ph(ip6->ip6_src, ip6->ip6_dst, htonl(udp_len), IPPROTO_UDP);
    size_t total_len = sizeof(pseudoHeader) + udp_len;

    uint8_t *buf = (uint8_t *)malloc(total_len);
    memcpy(buf, &ph, sizeof(pseudoHeader));
    memcpy(buf + sizeof(pseudoHeader), udp, udp_len);

    // Calculate checksum for verification
    uint16_t checksum = calculateChecksum(buf, total_len);

    // Calculate correct checksum and fill it in the packet
    udp->uh_sum = 0;
    memcpy(buf + sizeof(pseudoHeader), udp, udp_len);
    uint16_t new_checksum = calculateChecksum(buf, total_len);
    udp->uh_sum = htons(new_checksum);
    if (udp->uh_sum == 0) {
      udp->uh_sum = 0xFFFF;
    }

    free(buf);

    if (received_checksum == 0) return false;
    if (checksum != 0) return false;
  } else if (nxt_header == IPPROTO_ICMPV6) {
    // ICMPv6
    // length: len-sizeof(struct ip6_hdr)
    // checksum: icmp->icmp6_cksum
    struct icmp6_hdr *icmp =
        (struct icmp6_hdr *)&packet[sizeof(struct ip6_hdr)];
    size_t icmp_len = ntohs(ip6->ip6_plen);
    uint16_t received_checksum = icmp->icmp6_cksum;

    pseudoHeader ph(ip6->ip6_src, ip6->ip6_dst, htonl(icmp_len), IPPROTO_ICMPV6);
    size_t total_len = sizeof(pseudoHeader) + icmp_len;

    uint8_t *buf = (uint8_t *)malloc(total_len);
    memcpy(buf, &ph, sizeof(pseudoHeader));
    memcpy(buf + sizeof(pseudoHeader), icmp, icmp_len);

    // Calculate checksum for verification
    uint16_t checksum = calculateChecksum(buf, total_len);

    // Calculate correct checksum and fill it in the packet
    icmp->icmp6_cksum = 0;
    memcpy(buf + sizeof(pseudoHeader), icmp, icmp_len);
    uint16_t new_checksum = calculateChecksum(buf, total_len);
    icmp->icmp6_cksum = htons(new_checksum);

    free(buf);

    if (received_checksum == 0xFFFF && new_checksum == 0) {
      icmp->icmp6_cksum = 0;
      return true;
    }
    if (checksum != 0) return false;
  } else if (nxt_header == 89) {
    // OSPFIGP
    // length: ospf->length
    // checksum: ospf->checksum
    struct ospf_header *ospf =
        (struct ospf_header *)&packet[sizeof(struct ip6_hdr)];
    size_t ospf_len = ntohs(ospf->length);

    pseudoHeader ph(ip6->ip6_src, ip6->ip6_dst, htonl(ospf_len), 89);
    size_t total_len = sizeof(pseudoHeader) + ospf_len;

    uint8_t *buf = (uint8_t *)malloc(total_len);
    memcpy(buf, &ph, sizeof(pseudoHeader));
    memcpy(buf + sizeof(pseudoHeader), ospf, ospf_len);

    // Calculate checksum for verification
    uint16_t checksum = calculateChecksum(buf, total_len);

    // Calculate correct checksum and fill it in the packet
    ospf->checksum = 0;
    memcpy(buf + sizeof(pseudoHeader), ospf, ospf_len);
    uint16_t new_checksum = calculateChecksum(buf, total_len);
    ospf->checksum = htons(new_checksum);

    free(buf);

    if (checksum != 0) return false;
  } else {
    return false;
  }
  return true;
}
