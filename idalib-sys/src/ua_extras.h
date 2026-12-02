#pragma once

#include "idp.hpp"
#include "ua.hpp"

#include "cxx.h"

rust::String idalib_print_insn_mnem(ea_t ea) {
  auto out = qstring();

  if (print_insn_mnem(&out, ea)) {
    return rust::String(out.c_str());
  } else {
    return rust::String();
  }
}

bool idalib_insn_breaks_flow(const insn_t *insn) {
  return (insn->get_canon_feature(PH) & CF_STOP) != 0;
}

bool idalib_insn_modifies_operand(const insn_t *insn, uint32_t n) {
  return has_cf_chg(insn->get_canon_feature(PH), n);
}
