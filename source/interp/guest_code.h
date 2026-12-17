#ifndef A2X_GUEST_CODE_H
#define A2X_GUEST_CODE_H

#include <stdint.h>

/* Cache-built guest sets include images above 0x180000000. The linked
   reservation ends at 0x360000000, before the host at 0x400000000. */
#define A2X_GUEST_BASE 0x100000000UL
#define A2X_GUEST_LEN  0x260000000UL
#define A2X_PG_SHIFT   12

extern unsigned char *a2x_pg_sealed;
extern unsigned long a2x_alias_delta;

/* For a read contained in one page. Only state 1 has an authoritative
   read-only alias. An open page (state 2) must be read at its live address. */
static inline const void *a2x_code_view(unsigned long a) {
    unsigned long offset = a - A2X_GUEST_BASE;
    if (a2x_pg_sealed && offset < A2X_GUEST_LEN &&
        __atomic_load_n(&a2x_pg_sealed[offset >> A2X_PG_SHIFT], __ATOMIC_ACQUIRE) == 1)
        a += a2x_alias_delta;
    return (const void *)(uintptr_t)a;
}
#endif
