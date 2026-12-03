#pragma once

#include "bytes.hpp"
#include "lines.hpp"

#include "cxx.h"

rust::String idalib_get_cmt(ea_t ea, bool rptble) {
  auto cmt = qstring();

  if (get_cmt(&cmt, ea, rptble) != 0) {
    return rust::String(cmt.c_str());
  } else {
    return rust::String();
  }
}

// Copy the extra comment line `what` (E_PREV + n or E_NEXT + n) at ea into
// line. Returns false when there is no such line.
bool idalib_get_extra_cmt(ea_t ea, int what, rust::String &line) {
  auto cmt = qstring();
  if (get_extra_cmt(&cmt, ea, what) < 0) {
    return false;
  }
  line = rust::String::lossy(cmt.c_str(), cmt.length());
  return true;
}
