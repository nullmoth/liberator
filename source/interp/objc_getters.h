/* Swift can realize a class lazily, without passing its relative methods
   to add_methods. AppKit then calls the arm64 IMP on every view traversal.
   Resolve the two measured no-argument getters in the loader's private copy
   before selectors are registered. Both return one integer register. */
static int method_string(const struct image *im, const struct section64 *sc,
                         uintptr_t p, const char *literal, size_t size) {
    uintptr_t offset = p - (sc->addr + im->slide);
    return offset < sc->size && size <= sc->size - offset &&
           !memcmp((const void *)p, literal, size);
}

static void bind_view_getters(const struct image *im) {
    const struct section64 *lists = im->method_lists;
    const struct objc_secs *o = &im->objc;
    if (!lists || !im->method_names || !im->method_types || !o->selrefs || !o->nselref) return;
    uintptr_t base = lists->addr + im->slide;
    if ((base & 7) || (o->selrefs & 7)) return;
    unsigned bound = 0;
    for (size_t offset = 0; offset < lists->size && lists->size - offset >= 8;) {
        uint32_t header[2];
        memcpy(header, (const void *)(base + offset), sizeof header);
        offset += 8;
        /* Relative triples with indirect selector references. Exclude
           direct selectors and shared cache relative encodings. */
        if (header[0] != 0x8000000c || header[1] > (lists->size - offset) / 12) break;
        for (uint32_t j = 0; j < header[1]; ++j, offset += 12) {
            uintptr_t entry = base + offset;
            int32_t rel[3];
            memcpy(rel, (const void *)entry, sizeof rel);
            uintptr_t slot = entry + rel[0], types = entry + 4 + rel[1], cell = entry + 8;
            if (!rel[2] || (slot & 7) || (slot - o->selrefs) / 8 >= o->nselref) continue;
            uintptr_t name;
            memcpy(&name, (const void *)slot, sizeof name);
            if (!(method_string(im, im->method_names, name, "layer", sizeof "layer") &&
                  method_string(im, im->method_types, types, "@16@0:8", sizeof "@16@0:8")) &&
                !(method_string(im, im->method_names, name, "isFlipped", sizeof "isFlipped") &&
                  method_string(im, im->method_types, types, "B16@0:8", sizeof "B16@0:8"))) continue;
            uintptr_t fn = cell + rel[2], stub = swift_witness_stub(im, fn);
            if (!stub || stub == fn) continue;
            long delta = (long)stub - (long)cell;
            int32_t value = (int32_t)delta;
            if (value != delta) continue;
            memcpy((void *)cell, &value, sizeof value);
            ++bound;
        }
        offset = (offset + 7) & ~(size_t)7;
    }
    if (bound && A2X_DBGENV("ARM2X86_HOST_TRACE"))
        fprintf(a2x_errf(), "[host] bound %u relative view getters\n", bound);
}
