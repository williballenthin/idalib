#pragma once

#include "idp.hpp"

#include "cxxgen1.h"

class idalib_idb_listener_t : public event_listener_t {
public:
  rust::Box<IDBEventSink> sink;

  idalib_idb_listener_t(rust::Box<IDBEventSink> s) : sink(std::move(s)) {}

  ssize_t idaapi on_event(ssize_t code, va_list) override {
    if (code == idb_event::auto_empty_finally) {
      sink->auto_empty_finally();
    }
    return 0;
  }

  ~idalib_idb_listener_t() override { unhook_event_listener(HT_IDB, this); }
};

// The listener, or null when IDA does not install it.
std::unique_ptr<idalib_idb_listener_t>
idalib_hook_idb_events(rust::Box<IDBEventSink> sink) {
  auto listener = std::make_unique<idalib_idb_listener_t>(std::move(sink));
  if (!hook_event_listener(HT_IDB, listener.get(), nullptr)) {
    return nullptr;
  }
  return listener;
}
