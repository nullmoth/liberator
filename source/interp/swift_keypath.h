#if defined(A2X_CONTROL_CENTER)
/* An indirect key path ID can refer to a local getter through __got.
   Require an unauthenticated rebase, with the expected value after
   fixups. Never follow an arbitrary pointer or a framework import. */
static uintptr_t keypath_rebase(const struct image *im, const struct section64 *section,
                                uintptr_t slot) {
    if (!section || section->size < 8 || (slot & 7)) return 0;
    size_t off = slot - (section->addr + im->slide);
    if (off > section->size - 8) return 0;
    uint64_t raw;
    memcpy(&raw, im->file + section->offset + off, 8);
    if (raw >> 62) return 0;
    uintptr_t target = im->text_vmaddr + im->slide + (raw & ((1ULL << 43) - 1));
    uintptr_t actual;
    memcpy(&actual, (const void *)slot, 8);
    return actual == target ? target : 0;
}
#endif

/* Swift instantiates a key path once, then calls the captured accessors
   on every projection and writeback. Retain the original property identity.
   Only bind single computed components without captured arguments. */
static void bind_keypath_accessors(const struct image *im) {
    const struct section64 *types = im->keypath_types, *cache = im->keypath_cache;
    if (!types || !cache || cache->size < 8 || !im->swift_const || (im->swift_const & 7)) return;
    unsigned bound = 0;
    for (uintptr_t p = im->swift_const; p < im->swift_const_end &&
         im->swift_const_end - p >= 24; p += 8) {
        /* Cache, reserved, root and leaf type references, optional KVC string, buffer header. */
        int32_t r[12];
        memcpy(r, (const void *)p, 24);
        if (r[1]) continue;
        unsigned component = 6, count = 2;
        switch ((uint32_t)r[5]) {
            case 0x80000010u: break;
#if defined(A2X_CONTROL_CENTER)
            case 0x8000000cu: count = 1; break;
            case 0x80000014u: component = 8; count = 1; break;
            case 0x80000018u: component = 8; break;
#endif
            default: continue;
        }
        unsigned words = component + 2 + count;
        if (im->swift_const_end - p < words * 4) continue;
        memcpy(r + 6, (const void *)(p + 24), (words - 6) * 4);
        uintptr_t slot = p + r[0];
        if ((slot & 7) || slot - (cache->addr + im->slide) > cache->size - 8) continue;
        uintptr_t typeref = types->addr + im->slide;
        if (!(r[2] & 1) || !(r[3] & 1) ||
            p + 8 + (r[2] & ~1) - typeref >= types->size ||
            p + 12 + (r[3] & ~1) - typeref >= types->size) continue;

        int32_t kind = r[component];
        unsigned id = component + 1;
        uintptr_t identity = p + id * 4 + r[id];
#if defined(A2X_CONTROL_CENTER)
        if (component == 8) {
            /* External component with no substitution arguments. Only
               accept a local, empty descriptor, so the following computed
               component is the entire fallback. */
            if (r[6] || !(r[7] & 1) || !(kind & 2)) continue;
            uintptr_t descriptor = keypath_rebase(im, im->keypath_descriptors, p + 28 + (r[7] & ~1));
            if ((descriptor & 3) || descriptor < im->swift_const ||
                descriptor > im->swift_const_end - 4 || *(const uint32_t *)descriptor) continue;
        }
        if ((kind & 3) == 2) {
            identity = keypath_rebase(im, im->keypath_got, identity);
            kind &= ~2;
        }
        if (count == 2) kind &= ~0x00800000; /* mutating setter */
#endif
        int32_t expected = count == 1 ? 0x02000000 : 0x02400000;
        if ((kind & ~1) != expected) continue;
        if ((identity & 3) || identity < im->swift_text || identity >= im->swift_text_end ||
            !is_function_start(identity)) continue;
        unsigned first = id + 1;
        unsigned i;
        for (i = first; i < words; ++i) {
            uintptr_t cell = p + i * 4, fn = cell + r[i];
            uintptr_t stub = swift_witness_stub(im, fn);
            if (!stub || stub == fn) break;
            long delta = (long)stub - (long)cell;
            if (delta < INT32_MIN || delta > INT32_MAX) break;
            r[i] = (int32_t)delta;
        }
        if (i != words) continue;
        memcpy((void *)(p + first * 4), r + first, count * 4);
        ++bound;
        p += (words * 4 + 7u) / 8 * 8 - 8;
    }
    if (bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u Swift key paths\n", bound);
}
