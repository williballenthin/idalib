#pragma once

#include "strlist.hpp"

#include "cxx.h"

ea_t idalib_get_strlist_item_addr(size_t n) {
  string_info_t si;
  get_strlist_item(&si, n);
  return si.ea;
}

size_t idalib_get_strlist_item_length(size_t n) {
  string_info_t si;
  get_strlist_item(&si, n);
  return (size_t)si.length;
}

#ifndef CXXBRIDGE1_STRUCT_synth_string_data_t
#define CXXBRIDGE1_STRUCT_synth_string_data_t
struct synth_string_data_t final {
  ::rust::String text;
  ::std::uint32_t flags;
  ::rust::Vec<::std::uint64_t> uses;
  ::rust::Vec<::std::uint64_t> parts;

  using IsRelocatable = ::std::true_type;
};
#endif // CXXBRIDGE1_STRUCT_synth_string_data_t

bool idalib_synth_string_set_strings(
    std::uint8_t provider, ea_t ea,
    rust::Slice<const synth_string_data_t> strings) {
  synth_strings_t out;
  out.reserve(strings.size());
  for (const auto &s : strings) {
    synth_string_t &t = out.push_back();
    t.text.append(s.text.data(), s.text.size());
    t.flags = s.flags;
    t.uses.reserve(s.uses.size());
    for (auto ea : s.uses) {
      t.uses.push_back(ea);
    }
    t.parts.reserve(s.parts.size());
    for (auto ea : s.parts) {
      t.parts.push_back(ea);
    }
  }
  return synth_string_set_strings(provider, ea, out);
}
