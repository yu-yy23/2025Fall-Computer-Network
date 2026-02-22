#include "lookup.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>

TrieNode::TrieNode() {
  children[0] = nullptr;
  children[1] = nullptr;
  has_entry = false;
}

TrieNode::~TrieNode() {
  delete children[0];
  delete children[1];
}

Trie::Trie() { root = new TrieNode(); }

void Trie::insert(const RoutingTableEntry& entry) {
  TrieNode* node = root;
  uint32_t remaining = entry.len;
  for (int byte_index = 0; byte_index < 16 && remaining > 0; byte_index++) {
    const uint8_t byte = static_cast<uint8_t>(entry.addr.s6_addr[byte_index]);
    const int bits_this_byte = remaining >= 8 ? 8 : remaining;
    for (int bit_index = 0; bit_index < bits_this_byte; bit_index++) {
      const int bit = (byte >> (7 - bit_index)) & 0x1;
      if (!node->children[bit]) {
        node->children[bit] = new TrieNode();
      }
      node = node->children[bit];
    }
    remaining -= bits_this_byte;
  }
  node->entry = entry;
  node->has_entry = true;
}

void Trie::remove(const RoutingTableEntry& entry) {
  TrieNode* node = root;
  uint32_t remaining = entry.len;
  for (int byte_index = 0; byte_index < 16 && remaining > 0; byte_index++) {
    const uint8_t byte = entry.addr.s6_addr[byte_index];
    const int bits_this_byte = remaining >= 8 ? 8 : remaining;
    for (int bit_index = 0; bit_index < bits_this_byte; bit_index++) {
      const int bit = (byte >> (7 - bit_index)) & 0x1;
      if (!node->children[bit]) {
        return;
      }
      node = node->children[bit];
    }
    remaining -= bits_this_byte;
  }
  node->has_entry = false;
}

bool Trie::search(const in6_addr& addr, in6_addr* nexthop,
              uint32_t* if_index) {
  TrieNode* node = root;
  const RoutingTableEntry* match = node->has_entry ? &node->entry : nullptr;

  for (int byte_index = 0; byte_index < 16; byte_index++) {
    const uint8_t byte = addr.s6_addr[byte_index];
    for (int bit_index = 0; bit_index < 8; bit_index++) {
      const int bit = (byte >> (7 - bit_index)) & 0x1;
      if (!node->children[bit]) {
        goto finish;
      }
      node = node->children[bit];
      if (node->has_entry) {
        match = &node->entry;
      }
    }
  }

finish:
  if (match) {
    *nexthop = match->nexthop;
    *if_index = match->if_index;
    return true;
  }
  return false;
}

Trie::~Trie() { delete root; }

Trie routing_table;

void update(bool insert, const RoutingTableEntry entry) {
  if (insert) {
    routing_table.insert(entry);
  } else {
    routing_table.remove(entry);
  }
}

bool prefix_query(const in6_addr addr, in6_addr *nexthop, uint32_t *if_index) {
  return routing_table.search(addr, nexthop, if_index);
}

int mask_to_len(const in6_addr mask) {
  int bit_pos = 0;
  int len = 0;
  while ((mask.s6_addr[bit_pos / 8] >> (7 - (bit_pos % 8))) & 0x1) {
    len++;
    bit_pos++;
    if (bit_pos >= 128) {
      return len;
    }
  }
  while (bit_pos < 128) {
    if ((mask.s6_addr[bit_pos / 8] >> (7 - (bit_pos % 8))) & 0x1) {
      return -1;
    }
    bit_pos++;
  }
  return len;
}

in6_addr len_to_mask(int len) {
  if (len < 0 || len > 128) {
    return {};
  }
  in6_addr mask;
  int (*round)(int) = [](int x) { return (x > 0 ? (x < 8 ? x : 8) : 0); };
  for (int i = 0; i < 16; i++, len -= 8) {
    mask.s6_addr[i] = ((0xFF << round(8 - len)) & 0xFF);
  }
  return mask;
}
