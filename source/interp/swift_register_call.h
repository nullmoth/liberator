/* Repeatedly rebuilding a speculative stack and testing eight integers
   for callbacks dominates small Swift value operations. Specialize only
   the exact single-result runtime functions and swiftcc hash signatures
   below. Unknown targets, wrappers and names with a different ABI use the
   full bridge. Cache the decision with the target and name generation. */
#include <dlfcn.h>

enum { C_POINTER = 1, C_VOID, C_BOOL, SWIFT_REGISTERS };

static unsigned char swift_register_call(const char *name, unsigned long target, int swift) {
    if (!name) return 0;
    if (*name == '_') ++name;
    if (*name != '$' && strncmp(name, "swift_", 6)) return 0;
    static const struct {
        const char *name;
        unsigned char kind;
    } supported[] = {
        /* C ABI. At most four pointer or integer arguments. No function
           pointers, register-specific variants or aggregate results. */
        {"swift_cvw_initWithCopy", C_POINTER},
        {"swift_cvw_destroy", C_VOID},
        {"swift_bridgeObjectRetain", C_POINTER},
        {"swift_bridgeObjectRelease", C_VOID},
        {"swift_retain", C_POINTER},
        {"swift_release", C_VOID},
        {"swift_beginAccess", C_VOID},
        {"swift_endAccess", C_VOID},
        {"swift_isUniquelyReferenced_nonNull_native", C_BOOL},
        {"swift_allocObject", C_POINTER},
        {"swift_deallocObject", C_VOID},
        /* Swift ABI. These synchronous methods fit in the
           register banks on both sides. No stack, async or callee-pop
           arguments. Hasher initialization uses the indirect result. */
        {"$ss6HasherV5_seedABSi_tcfC", SWIFT_REGISTERS},
        {"$ss6HasherV9_finalizeSiyF", SWIFT_REGISTERS},
        {"$ss6HasherV8_combineyySuF", SWIFT_REGISTERS},
        {"$ss6HasherV8_combineyys5UInt8VF", SWIFT_REGISTERS},
        {"$ss6HasherV8_combineyys6UInt32VF", SWIFT_REGISTERS},
        {"$ss6HasherV8_combineyys6UInt64VF", SWIFT_REGISTERS},
        {"$sSS4hash4intoys6HasherVz_tF", SWIFT_REGISTERS},
        {"$ss27_stringCompareWithSmolCheck__9expectingSbs11_StringGutsV_ADs01_G16ComparisonResultOtF", SWIFT_REGISTERS},
        {"$sSH4hash4intoys6HasherVz_tFTj", SWIFT_REGISTERS},
        {"$sSQ2eeoiySbx_xtFZTj", SWIFT_REGISTERS},
        {"$ss11AnyHashableV2eeoiySbAB_ABtFZ", SWIFT_REGISTERS},
        {"$ss11AnyHashableV4hash4intoys6HasherVz_tF", SWIFT_REGISTERS},
        {"$ss11AnyHashableV13_rawHashValue4seedS2i_tF", SWIFT_REGISTERS},
    };
    for (unsigned i = 0; i < sizeof supported / sizeof *supported; ++i) {
        if (swift != (supported[i].kind == SWIFT_REGISTERS) || strcmp(name, supported[i].name)) continue;
        if ((uintptr_t)dlsym(RTLD_DEFAULT, name) != target) return 0;
#if !A2X_SHIP
        if (A2X_DBGENV("ARM2X86_HOST_TRACE"))
            fprintf(a2x_errf(), "[host] register call %s\n", name);
#endif
        return supported[i].kind;
    }
    return 0;
}
