#include "protocol_ospf.h"
#include "common.h"
#include "lookup.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

OspfErrorCode parse_ip(const uint8_t *packet, uint32_t len,
                       const uint8_t **lsa_start, int *lsa_num) {
  // 1. len 是否能容纳 IPv6 header 的长度。
  if (len < sizeof(ip6_hdr)) {
    return OspfErrorCode::ERR_PACKET_TOO_SHORT;
  }

  ip6_hdr* ip6_header = (ip6_hdr*)packet;

  // 2. IPv6 Header 中的 Payload Length 是否和 len 匹配。
  uint16_t payload_length = ntohs(ip6_header->ip6_plen);
  if (len != sizeof(ip6_hdr) + payload_length) {
    return OspfErrorCode::ERR_BAD_LENGTH;
  }

  // 3. IPv6 Header 中的 Next header 字段是否为 OSPFv3 协议。
  uint8_t next_header = ip6_header->ip6_nxt;
  if (next_header != 89) {
    return OspfErrorCode::ERR_IPV6_NEXT_HEADER_NOT_OSPF;
  }

  // 4. len 是否能进一步容纳 OSPFv3 Header 的长度。
  if (len < sizeof(ip6_hdr) + sizeof(ospf_header)) {
    return OspfErrorCode::ERR_PACKET_TOO_SHORT;
  }

  ospf_header* ospf_hdr = (ospf_header*)(packet + sizeof(ip6_hdr));
  // 5. OSPFv3 Header 中的 length 字段是否和 len 匹配。
  uint16_t ospf_length = ntohs(ospf_hdr->length);
  if (ospf_length + sizeof(ip6_hdr) != len) {
    return OspfErrorCode::ERR_BAD_LENGTH;
  }

  // 6. OSPFv3 Header 中的 type 字段是否为 LSU。
  if (ospf_hdr->type != OSPF_LSU) {
    return OspfErrorCode::ERR_OSPF_NOT_LSU;
  }

  // 7. len 是否能进一步容纳 LSU Header 的长度。
  if (len < sizeof(ip6_hdr) + sizeof(ospf_lsu_header)) {
    return OspfErrorCode::ERR_PACKET_TOO_SHORT;
  }

  ospf_lsu_header* lsu_hdr = (ospf_lsu_header*)(packet + sizeof(ip6_hdr));
  *lsa_num = ntohl(lsu_hdr->num_lsas);
  *lsa_start = packet + sizeof(ip6_hdr) + sizeof(ospf_lsu_header);

  return OspfErrorCode::SUCCESS;
}

OspfErrorCode disassemble(const uint8_t *lsa, uint16_t buf_len, uint16_t *len,
                          RouterLsa *output) {
  ospf_router_lsa* router_lsa = (ospf_router_lsa *)lsa;
  // 1. buf_len 是否能容纳 LSA header 的长度。
  ospf_lsa_header* lsa_header = (ospf_lsa_header *)lsa;
  if (buf_len < sizeof(ospf_lsa_header)) {
    *len = 0;
    return OspfErrorCode::ERR_PACKET_TOO_SHORT;
  }

  // 2. buf_len 是否能容纳 LSA header 中宣称的 LSA 长度。
  uint16_t lsa_length = ntohs(lsa_header->length);
  *len = lsa_length;
  if (buf_len < lsa_length) {
    return OspfErrorCode::ERR_BAD_LENGTH;
  }

  // 3. LSA header 中宣称的 LSA 长度是否能容纳 LSA header 的长度。
  if (lsa_length < sizeof(ospf_lsa_header)) {
    return OspfErrorCode::ERR_LSA_LENGTH;
  }

  // 4. LSA 头部中的 checksum 是否正确。（注意此处使用了一种特殊的 checksum
  // 计算方式，可以使用 ospf_lsa_checksum 函数来计算和验证）
  uint16_t checksum = ospf_lsa_checksum(lsa_header, lsa_length);
  if (checksum != 0) {
    return OspfErrorCode::ERR_LSA_CHECKSUM;
  }

  // 5. LSA 头部的 ls_age 是否超过了 LSA_MAX_AGE。
  uint16_t ls_age = ntohs(lsa_header->ls_age);
  if (ls_age > LSA_MAX_AGE) {
    return OspfErrorCode::ERR_LS_AGE;
  }

  // 6. LSA 头部的 ls_sequence_number 是否为保留值。
  uint32_t ls_sequence_number = ntohl(lsa_header->ls_sequence_number);
  if (ls_sequence_number == RESERVED_LS_SEQ) {
    return OspfErrorCode::ERR_LS_SEQ;
  }

  // 7. LSA 类型是否为 Router-LSA。
  uint16_t ls_type = ntohs(lsa_header->ls_type);
  if (ls_type != 8193) {
    return OspfErrorCode::ERR_LSA_NOT_ROUTER;
  }

  // 8. 如果 LSA 类型为 Router-LSA，LSA header 中宣称的 LSA 长度是否能进
  // 一步容纳 LSA header 与 Router-LSA 中标志、零和选项字段长度之和。
  if (lsa_length < sizeof(ospf_lsa_header) + 4) {
    return OspfErrorCode::ERR_ROUTER_LSA_LENGTH;
  }

  // 9. LSA 是否包含整数个 Entry。
  uint16_t entries_length = lsa_length - sizeof(ospf_lsa_header) - 4;
  if (entries_length % sizeof(ospf_router_lsa_entry) != 0) {
    return OspfErrorCode::ERR_ROUTER_LSA_LENGTH;
  }

  int entry_count = entries_length / sizeof(ospf_router_lsa_entry);
  const uint8_t* entrys = lsa + sizeof(ospf_lsa_header) + 4;

  // 10. 每个 LSA Entry 是否具有合法的类型（1 - 4）。
  for (int i = 0; i < entry_count; i++) {
    ospf_router_lsa_entry* entry = (ospf_router_lsa_entry*)(entrys + i * sizeof(ospf_router_lsa_entry));
    if (entry->type < 1 || entry->type > 4) {
      return OspfErrorCode::ERR_ROUTER_LSA_ENTRY_TYPE;
    }
  }

  // 11. 每个 LSA Entry 中的 reserve 字段是否为 0。
  for (int i = 0; i < entry_count; i++) {
    ospf_router_lsa_entry* entry = (ospf_router_lsa_entry*)(entrys + i * sizeof(ospf_router_lsa_entry));
    if (entry->zero != 0) {
      return OspfErrorCode::ERR_BAD_ZERO;
    }
  }

  output->ls_age = ls_age;
  output->link_state_id = ntohl(lsa_header->link_state_id);
  output->advertising_router = ntohl(lsa_header->advertising_router);
  output->ls_sequence_number = ls_sequence_number;
  output->flags = router_lsa->flags;
  output->zero = router_lsa->zero;
  output->options = ntohs(router_lsa->options);

  output->entries.clear();
  for (int i = 0; i < entry_count; i++) {
    ospf_router_lsa_entry* entry = (ospf_router_lsa_entry*)(entrys + i * sizeof(ospf_router_lsa_entry));
    RouterLsaEntry router_entry;
    router_entry.type = entry->type;
    router_entry.metric = ntohs(entry->metric);
    router_entry.interface_id = ntohl(entry->interface_id);
    router_entry.neighbor_interface_id = ntohl(entry->neighbor_interface_id);
    router_entry.neighbor_router_id = ntohl(entry->neighbor_router_id);
    output->entries.push_back(router_entry);
  }

  return OspfErrorCode::SUCCESS;
}