#pragma once

#include "intel.hpp"
#include "ua.hpp"

// 0 when the instruction has no segment prefix, otherwise 1..6 for es, cs, ss, ds, fs, gs
int idalib_x86_segment_prefix(const insn_t *insn) {
  switch (insn->segpref) {
    case R_es: return 1;
    case R_cs: return 2;
    case R_ss: return 3;
    case R_ds: return 4;
    case R_fs: return 5;
    case R_gs: return 6;
    default: return 0;
  }
}
