#ifndef A2X_NEAR_CALLBACK_H
#define A2X_NEAR_CALLBACK_H

#include "guest_code.h"

/* The linked callbacks are too far away for a Swift relative pointer. The
   local pool has a read-only code area and a separate index per stub. */
#define A2X_NEAR_AT (A2X_GUEST_BASE + 0x20000000UL)
/* ControlCenter on 26B123 needs over 2500 distinct prebound entries
   before accounting for indirect key paths. Keep the full runtime reserve
   for layout-string callbacks. Both mappings remain page-aligned. */
#if defined(A2X_CONTROL_CENTER)
#define NEAR_SLOTS 8192
unsigned long a2x_metatype_stub(unsigned long fn, uintptr_t type, unsigned limit);
#else
#define NEAR_SLOTS 4096
#endif
#define NEAR_STUB 32
#define A2X_NEAR_LEN (NEAR_SLOTS * (NEAR_STUB + 4UL))

#if defined(A2X_SWIFT_CELLS) && !defined(A2X_CONTROL_CENTER) && A2X_SLOTS
#define A2X_MENU_SCALAR 1
/* The index is 17 bits. Only the typed near slot carries this flag.
   Linked slots and runtime-discovered callbacks retain the full ABI. */
#define A2X_SCALAR_INDEX (1u << 31)
#define A2X_SCALAR_TARGET (1ul << 63)
unsigned long a2x_near_scalar(unsigned long fn, unsigned limit);
#endif
unsigned long __arm2x86_cb_near(unsigned long fn, unsigned limit);
unsigned long __arm2x86_cb_near_target(unsigned long address);

#endif
