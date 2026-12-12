/* Bind verified resilient protocol requirements before
   swift_registerProtocolConformances. Swift builds the actual witness tables
   outside the mapped image. The absolute-cell fast path cannot reach them, and
   AnyHashable otherwise takes a fetch fault on every comparison and hash.
   Only the loader's private copy of the relative entries is changed. */
static int hash_requirement(const int32_t *field, const void *symbol) {
    /* RelativeIndirectablePointer to a bound protocol or requirement descriptor. */
    if (!symbol || !(*field & 1)) return 0;
    uintptr_t slot = (uintptr_t)field + (*field & ~1);
    if ((slot & 7) || !img_has(0, slot) || !img_has(0, slot + 7)) return 0;
    const void *bound;
    memcpy(&bound, (const void *)slot, sizeof bound);
    return bound == symbol;
}

/* The existing layout-string redirect keeps its full allocation. If there
   is no room, native callers still take the normal fault path. */
static unsigned long swift_witness_stub(const struct image *im, uintptr_t fn) {
    if ((fn & 3) || fn < im->swift_text || fn >= im->swift_text_end || !is_function_start(fn)) return fn;
#if A2X_MENU_SCALAR
    return a2x_near_scalar(fn, NEAR_SLOTS - A2X_RELCELL_MAX);
#else
    return __arm2x86_cb_near(fn, NEAR_SLOTS - A2X_RELCELL_MAX);
#endif
}

static void bind_resilient_witnesses(void) {
    const struct image *im = &g_img[0];
    const struct objc_secs *o = &im->objc;
    if (!o->nsw_proto || !im->swift_const || (o->sw_proto & 3) ||
        !img_has(0, o->sw_proto) || o->nsw_proto > im->vmend - o->sw_proto) return;

    const void *eq = dlsym(RTLD_DEFAULT, "$sSQMp");
    const void *hash = dlsym(RTLD_DEFAULT, "$sSHMp");
    const void *equal = dlsym(RTLD_DEFAULT, "$sSQ2eeoiySbx_xtFZTq");
    const void *methods[] = {
        dlsym(RTLD_DEFAULT, "$sSHSQTb"), /* associated conformance, not code */
        dlsym(RTLD_DEFAULT, "$sSH9hashValueSivgTq"),
        dlsym(RTLD_DEFAULT, "$sSH4hash4intoys6HasherVz_tFTq"),
        dlsym(RTLD_DEFAULT, "$sSH13_rawHashValue4seedS2i_tFTq")
    };
#if defined(A2X_SWIFT_CELLS)
    /* Identifiable has an associated conformance and type before its
       indirect-result getter. Only the last requirement is callable. */
    const void *identifiable = dlsym(RTLD_DEFAULT, "$ss12IdentifiableMp");
    const void *id_methods[] = {
        dlsym(RTLD_DEFAULT, "$ss12IdentifiableP2IDAB_SHTn"),
        dlsym(RTLD_DEFAULT, "$s2IDs12IdentifiablePTl"),
        dlsym(RTLD_DEFAULT, "$ss12IdentifiableP2id2IDQzvgTq")
    };
    unsigned id_bound = 0;
#endif
#if defined(A2X_CONTROL_CENTER)
    /* EnvironmentKey uses an associated type followed by defaultValue
       (an indirect result) and _valuesEqual. Never redirect the type. */
    const void *env = dlsym(RTLD_DEFAULT, "$s7SwiftUI14EnvironmentKeyMp");
    const void *env_methods[] = {
        dlsym(RTLD_DEFAULT, "$s5Value7SwiftUI14EnvironmentKeyPTl"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI14EnvironmentKeyP12defaultValue0F0QzvgZTq"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI14EnvironmentKeyP12_valuesEqualySb5ValueQz_AFtFZTq")
    };
    /* PreferenceKey.defaultValue and reduce. Validate the entire
       conformance, including the three trailing customization points,
       but leave those and the associated type alone. */
    const void *pref = dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyMp");
    const void *pref_methods[] = {
        dlsym(RTLD_DEFAULT, "$s5Value7SwiftUI13PreferenceKeyPTl"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyP12defaultValue0F0QzvgZTq"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyP6reduce5value9nextValuey0H0Qzz_AHyXEtFZTq"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyP22_includesRemovedValuesSbvgZTq"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyP17_isReadableByHostSbvgZTq"),
        dlsym(RTLD_DEFAULT, "$s7SwiftUI13PreferenceKeyP22_preferenceValuesEqualySb5ValueQz_AFtFZTq")
    };
    unsigned env_bound = 0, pref_bound = 0;
#endif
    unsigned n = 0;
    const int32_t *list = (const int32_t *)o->sw_proto;
    for (size_t i = 0; i < o->nsw_proto / 4; i++) {
        uintptr_t p = (uintptr_t)&list[i] + list[i];
        if ((p & 3) || p < im->swift_const || p > im->swift_const_end || im->swift_const_end - p < 20) continue;
        int32_t *desc = (int32_t *)p;
        /* No conditional requirements or retroactive context. The resilient
           requirement count follows the four-word conformance header. */
        if (desc[2] || desc[3] != 0x30000) continue;
        unsigned count = desc[4];
        unsigned first = 1, last = count;
        const void **requirements;
        switch (count) {
            case 1:
                if (!hash_requirement(desc, eq)) continue;
                requirements = &equal;
                first = 0;
                break;
            case 4:
                if (!hash_requirement(desc, hash)) continue;
                requirements = methods;
                break;
#if defined(A2X_SWIFT_CELLS)
            case 3:
                if (hash_requirement(desc, identifiable)) {
                    requirements = id_methods;
                    first = 2;
                    break;
                }
#if defined(A2X_CONTROL_CENTER)
                if (hash_requirement(desc, env)) {
                    requirements = env_methods;
                    break;
                }
#endif
                continue;
#endif
#if defined(A2X_CONTROL_CENTER)
            case 6:
                if (!hash_requirement(desc, pref)) continue;
                requirements = pref_methods;
                last = 3;
                break;
#endif
            default: continue;
        }
        if (im->swift_const_end - p < 20 + count * 8) continue;
        unsigned k = 0;
        for (; k < count; k++)
            if (!hash_requirement(desc + 5 + 2*k, requirements[k])) break;
        if (k != count) continue;
        for (k = first; k < last; k++) {
            int32_t *cell = desc + 6 + 2*k;
            uintptr_t fn = (uintptr_t)cell + *cell;
            if (!*cell) continue;
            long delta = (long)A2X_NEAR_AT - (long)cell;
            if (delta < INT32_MIN || delta > INT32_MAX - (long)A2X_NEAR_LEN) continue;
            unsigned long stub = swift_witness_stub(im, fn);
            if (!stub || stub == fn) continue;
            *cell = (int32_t)((long)stub - (long)cell);
#if defined(A2X_SWIFT_CELLS)
            if (requirements == id_methods) { id_bound++; continue; }
#endif
#if defined(A2X_CONTROL_CENTER)
            if (count == 6) { pref_bound++; continue; }
            if (count == 3) { env_bound++; continue; }
#endif
            n++;
        }
    }
#if defined(A2X_SWIFT_CELLS)
    if (id_bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u Swift Identifiable getters\n", id_bound);
#endif
#if defined(A2X_CONTROL_CENTER)
    if (pref_bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u SwiftUI preference witnesses\n", pref_bound);
    if (env_bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u SwiftUI environment witnesses\n", env_bound);
#endif
    if (n && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u relative Swift hash/equality witnesses\n", n);
}

/* Swift copies generic value witness templates out of the image. A later
   fault at the copy cannot safely rewrite it. Recognize the complete arm64e
   witness prefix in the original chain: eight address-diverse IA pointers
   with the Swift ABI discriminators, consecutive links up to the last one.
   The default bindings are initializeWithTake and get/storeEnumTagSinglePayload.
   Menu updates also exercise buffer initialization, destruction, copying
   and assignment. All eight take pointer/integer arguments and return at
   most one machine word. */
static void bind_value_witnesses(const struct image *im, const struct section64 *sc) {
    static const uint16_t diversity[] = { 0xda4a, 0x04f8, 0xe3ba, 0x8751, 0x48d8, 0xefda, 0x60f0, 0xa0d1 };
    if (!sc || sc->size < 88) return; /* eight functions, size, stride, flags */
    const uint8_t *raw = im->file + sc->offset;
    unsigned n = 0;
    for (size_t off = 0; off <= sc->size - 88; off += 8) {
        uint64_t chain[8];
        unsigned k;
        for (k = 0; k < 8; k++) {
            memcpy(&chain[k], raw + off + 8*k, 8);
            uint32_t hi = chain[k] >> 32;
            if ((hi & 0x8007ffffu) != (0x80010000u | diversity[k])) break;
            if (k < 7 && ((hi >> 19) & 0x7ff) != 1) break;
        }
        if (k != 8) continue;
        uintptr_t *table = (uintptr_t *)(sc->addr + im->slide + off);
        for (k = 0; k < 8; k++) {
#if !defined(A2X_SWIFT_CELLS)
            if (k < 4 || k == 5) continue;
#endif
            if (chain[k] & (1ULL << 62)) continue; /* never touch imports */
            uintptr_t fn = im->text_vmaddr + im->slide + (uint32_t)chain[k];
            if (table[k] != fn) continue; /* require an actual matching rebase */
            unsigned long stub = swift_witness_stub(im, fn);
            if (!stub || stub == fn) continue;
            table[k] = stub;
            n++;
        }
#if defined(A2X_CONTROL_CENTER)
        /* Enum witnesses follow the size, stride and flags. AttributeGraph
           projects and restores payloads during layout comparisons. Check
           the complete extension and the link from the eighth witness.
           Native imports must keep their existing addresses. */
        if (sc->size - off >= 112 && ((chain[7] >> 51) & 0x7ff) == 4 &&
            (table[10] & 0x00200000u)) {
            static const uint16_t enum_diversity[] = {0xa3b5, 0x041d, 0xb2e4};
            uint64_t extra[3];
            memcpy(extra, raw + off + 88, sizeof extra);
            for (k = 0; k < 3; ++k) {
                uint32_t hi = extra[k] >> 32;
                if ((hi & 0x8007ffffu) != (0x80010000u | enum_diversity[k])) break;
                if (k < 2 && ((hi >> 19) & 0x7ff) != 1) break;
            }
            if (k == 3) {
                for (k = 0; k < 3; ++k) {
                    if (extra[k] & (1ULL << 62)) continue;
                    uintptr_t fn = im->text_vmaddr + im->slide + (uint32_t)extra[k];
                    if (table[11 + k] != fn) continue;
                    uintptr_t stub = swift_witness_stub(im, fn);
                    if (!stub || stub == fn) continue;
                    table[11 + k] = stub;
                    n++;
                }
                off += 24;
            }
        }
#endif
        off += 80;
    }
    if (n && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u Swift value witnesses\n", n);
}

#if defined(A2X_SWIFT_CELLS)
#include "objc_getters.h"
#include "swift_keypath.h"

/* A captured closure's deallocating destructor is called by the Swift
   runtime with swiftself. Recognize the local heap metadata in __const:
   authenticated destroy, null value witnesses, HeapLocalVariable kind,
   offset of the first capture, reference to the capture descriptor. */
static void bind_capture_destroy(const struct image *im) {
    const struct section64 *sc = im->swift_vwt[0], *desc = im->capture_desc;
    if (!sc || !desc || desc->size < 12) return;
    unsigned bound = 0;
    uint64_t r[5];
    for (size_t off = 0; off < sc->size && sc->size - off >= sizeof r; off += 8) {
        memcpy(r, im->file + sc->offset + off, sizeof r);
        /* IA, address diversity, 0xbbbf, next fixup four words away.
           Require an unauthenticated local pointer to the descriptor. */
        if ((r[0] >> 32) != 0x8021bbbf || r[1] || r[2] != 0x400 || r[3] != 16 ||
            r[4] >> 62 || (r[4] & 3)) continue;
        uintptr_t base = im->text_vmaddr + im->slide;
        uintptr_t descriptor = base + (r[4] & ((1ULL << 43) - 1));
        if (descriptor - (desc->addr + im->slide) > desc->size - 12) continue;
        uintptr_t *cell = (uintptr_t *)(sc->addr + im->slide + off);
        uintptr_t fn = base + (uint32_t)r[0];
        if (cell[0] != fn || cell[1] || cell[2] != 0x400 || cell[3] != 16 ||
            cell[4] != descriptor || (fn & 3) || fn < im->swift_text ||
            fn >= im->swift_text_end || !is_function_start(fn)) continue;
        /* As with the runtime absolute cell redirect, use a linked slot.
           Leave the limited relative range to Swift and Objective-C. */
        uintptr_t stub = __arm2x86_cb(fn);
        if (!stub || stub == fn) continue;
        cell[0] = stub;
        ++bound;
        off += sizeof r - 8;
    }
    if (bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u Swift capture destructors\n", bound);
}
#endif

#if defined(A2X_CONTROL_CENTER)
/* The runtime resolves metadata through the nominal type descriptor.
   A non-generic, fully initialized struct/enum can use an accessor that
   simply materializes the metadata address and returns a zero state.
   Match both the exact instructions and the descriptor back-reference. */
static void bind_static_metadata(const struct image *im) {
    const struct section64 *ctx = im->swift_contexts, *data = im->swift_vwt[0];
    const struct objc_secs *o = &im->objc;
    if (!ctx || ctx->size < 20 || !data || data->size < 16 || !o->sw_types ||
        (o->sw_types & 3) || !img_has(0, o->sw_types) ||
        o->nsw_types > im->vmend - o->sw_types || im->swift_text_end - im->swift_text < 16) return;
    unsigned bound = 0;
    const int32_t *list = (const int32_t *)o->sw_types;
    for (size_t i = 0; i < o->nsw_types / 4; ++i) {
        uintptr_t p = (uintptr_t)&list[i] + list[i];
        if ((p & 3) || p - (ctx->addr + im->slide) > ctx->size - 20) continue;
        int32_t *desc = (int32_t *)p;
        unsigned kind = (unsigned)desc[0] & ~0x100000u;
        if (kind != 0x51 && kind != 0x52) continue;
        uintptr_t cell = p + 12, fn = cell + desc[3];
        if ((fn & 3) || fn < im->swift_text || fn > im->swift_text_end - 16 ||
            !is_function_start(fn)) continue;
        uint32_t insn[4];
        for (unsigned j = 0; j < 4; ++j)
            memcpy(&insn[j], (const void *)a2x_code_view(fn + 4*j), 4);
        /* ADRP x0, page ; ADD x0, x0, #lo12 ; MOV x1, #0 ; RET */
        if ((insn[0] & 0x9f00001fu) != 0x90000000u || (insn[1] & 0xffc003ffu) != 0x91000000u ||
            insn[2] != 0xd2800001u || insn[3] != 0xd65f03c0u) continue;
        int64_t pages = ((insn[0] >> 29) & 3) | (((insn[0] >> 5) & 0x7ffffu) << 2);
        if (pages & 0x100000) pages -= 0x200000;
        uintptr_t type = (fn & ~4095ul) + pages * 4096 + ((insn[1] >> 10) & 4095u);
        if ((type & 7) || type - (data->addr + im->slide) > data->size - 16) continue;
        const uintptr_t *metadata = (const uintptr_t *)type;
        if (metadata[0] != (kind == 0x51 ? 0x200u : 0x201u) || metadata[1] != p) continue;
        uintptr_t stub = a2x_metatype_stub(fn, type, NEAR_SLOTS - A2X_RELCELL_MAX);
        long delta = (long)stub - (long)cell;
        if (stub == fn || delta < INT32_MIN || delta > INT32_MAX) continue;
        desc[3] = (int32_t)delta;
        ++bound;
    }
    if (bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u static metadata accessors\n", bound);
}
#endif

static void bind_swift_witnesses(void) {
    const struct image *im = &g_img[0];
    if (!im->swift_text || !g_nfstart || A2X_DBGENV("A2X_CELLS_OFF")) return;
    for (unsigned i = 0; i < g_nimg; i++)
        if (img_overlaps(i, A2X_NEAR_AT, A2X_NEAR_AT + A2X_NEAR_LEN)) return;
    bind_resilient_witnesses();
    bind_value_witnesses(im, im->swift_vwt[0]);
    bind_value_witnesses(im, im->swift_vwt[1]);
#if defined(A2X_SWIFT_CELLS)
    bind_view_getters(im);
    bind_keypath_accessors(im);
    bind_capture_destroy(im);
#if defined(A2X_CONTROL_CENTER)
    bind_static_metadata(im);
#endif
#endif
}
