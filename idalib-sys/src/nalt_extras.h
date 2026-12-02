#pragma once

#include "nalt.hpp"
#include "pro.h"
#include "loader.hpp"

#include <cstdint>
#include <type_traits>

#include "cxx.h"

rust::String idalib_get_input_file_path() {
  char path[QMAXPATH] = {0};
  auto size = get_input_file_path(path, sizeof(path));

  if (size > 0) {
    return rust::String(path, size);
  } else {
    return rust::String();
  }
}
 
#ifndef CXXBRIDGE1_STRUCT_import_t
#define CXXBRIDGE1_STRUCT_import_t
struct import_t final {
  ::rust::String module_name;
  ::rust::String function_name;
  ::std::uint64_t address;
  ::std::uint32_t ordinal;

  using IsRelocatable = ::std::true_type;
};
#endif // CXXBRIDGE1_STRUCT_import_t

struct import_ctx {
  const qstring &module_name;
  rust::Vec<import_t> &out;
};

static int import_enum_callback(ea_t ea, const char *name, uval_t ordinal, void *param) {
  auto *ctx = static_cast<import_ctx *>(param);

  ctx->out.push_back(import_t{
      rust::String::lossy(ctx->module_name.c_str()),
      rust::String::lossy(name ? name : ""),
      ea,
      static_cast<std::uint32_t>(ordinal),
  });

  return 1;
}

bool idalib_get_imports(rust::Vec<import_t> &out) {
  for (uint32_t idx = 0; idx < get_import_module_qty(); idx++) {
    qstring module_name;
    if (!get_import_module_name(&module_name, idx)) {
      return false;
    }

    import_ctx ctx{module_name, out};
    enum_import_names(idx, import_enum_callback, static_cast<void *>(&ctx));
  }
  return true;
}
