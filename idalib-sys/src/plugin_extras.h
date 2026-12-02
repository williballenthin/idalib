#pragma once

#include "idp.hpp"
#include "loader.hpp"

class idalib_idb_listener_t;

#include "cxxgen1.h"

// cxxgen1.h includes the other extras headers before it declares the Rust
// types, so the headers that use those types are included here, after it.
#include "hooks_extras.h"

class rust_plugmod_t : public plugmod_t {
public:
    rust::Box<PlugMod> inner;

    rust_plugmod_t(rust::Box<PlugMod> pm) : inner(std::move(pm)) {}

    virtual bool idaapi run(size_t arg) override {
        return inner->run(arg);
    }

    virtual ~rust_plugmod_t() {
        inner->term();
    }
};

plugmod_t* idalib_create_plugmod(rust::Box<PlugMod> pm) {
    return new rust_plugmod_t(std::move(pm));
}
