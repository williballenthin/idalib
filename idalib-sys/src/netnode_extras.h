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
