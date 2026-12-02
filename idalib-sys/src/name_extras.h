#pragma once

#include "name.hpp"

#include "cxx.h"

rust::String idalib_get_ea_name(ea_t ea) {
  qstring name;
  if (get_ea_name(&name, ea) > 0) {
    return rust::String::lossy(name.c_str(), name.length());
  } else {
    return rust::String();
  }
}