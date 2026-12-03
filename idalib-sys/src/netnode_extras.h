#pragma once

#include "netnode.hpp"

#include "cxx.h"

// Find the netnode with the name, or create it when create is true and there
// is none. netnode_check() with create does not set the node when it exists.
bool idalib_netnode_check(rust::Str name, bool create, std::uint64_t &id) {
  netnode node;
  netnode_check(&node, name.data(), name.size(), false);
  if (nodeidx_t(node) == BADNODE && create) {
    netnode_check(&node, name.data(), name.size(), true);
  }
  if (nodeidx_t(node) == BADNODE) {
    return false;
  }
  id = node;
  return true;
}

// Copy the value of the netnode into buf. Returns false when the netnode has
// no value. A value has at most MAXSPECSIZE bytes.
bool idalib_netnode_valobj(std::uint64_t id, rust::Vec<rust::u8> &buf) {
  std::uint8_t value[MAXSPECSIZE];
  ssize_t size = netnode_valobj(id, value, sizeof(value));
  if (size < 0) {
    return false;
  }
  buf.reserve(size);
  for (ssize_t i = 0; i < size; i++) {
    buf.push_back(value[i]);
  }
  return true;
}

// Copy the supval at index in the array tag of the netnode into buf. Returns
// false when there is no such supval. A supval has at most MAXSPECSIZE bytes.
bool idalib_netnode_supval(std::uint64_t id, std::uint64_t index,
                           std::uint8_t tag, rust::Vec<rust::u8> &buf) {
  std::uint8_t value[MAXSPECSIZE];
  ssize_t size = netnode_supval(id, index, value, sizeof(value), tag);
  if (size < 0) {
    return false;
  }
  buf.reserve(size);
  for (ssize_t i = 0; i < size; i++) {
    buf.push_back(value[i]);
  }
  return true;
}
