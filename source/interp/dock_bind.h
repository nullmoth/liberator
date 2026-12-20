#ifndef A2X_DOCK_BIND_H
#define A2X_DOCK_BIND_H

#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include "rf_table.h"

/* mkrftable.py emits unique ASCII names in strcmp order. Use the same
   end sentinel as the original bridge scan, including on an exact miss. */
static inline unsigned a2x_dock_rf_index(const char *name) {
    unsigned lo = 0, hi = A64_RF_TABLE_N;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        int cmp = strcmp(name, A64_RF_TABLE[mid].sym);
        if (!cmp) return mid;
        if (cmp < 0) hi = mid;
        else lo = mid + 1;
    }
    return A64_RF_TABLE_N;
}

/* Repeated chained binds refer to the same immutable symbol bytes. Only
   cache a successful flat lookup for this fixup walk. The named-library
   lookup and the interposition decision still run for each binding. */
struct a2x_dock_bind {
    struct { const char *name; void *address; } flat[512];
};
static inline void *a2x_dock_flat(struct a2x_dock_bind *b, const char *name) {
    uintptr_t i = (uintptr_t)name % (sizeof b->flat / sizeof b->flat[0]);
    if (b->flat[i].name == name) return b->flat[i].address;
    void *address = dlsym(RTLD_DEFAULT, name);
    if (address) {
        b->flat[i].name = name;
        b->flat[i].address = address;
    }
    return address;
}
#endif
