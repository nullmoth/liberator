/* ARM64 value witnesses for imported ObjC class metadata.
 * Keep native metadata immutable. Generic Swift types built with the guest
 * metadata must use the guest architecture's extra-inhabitant representation.
 */
#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned(__attribute__((swiftcall)) * get_tag_fn)(const void *, unsigned, const void *);
typedef void(__attribute__((swiftcall)) * store_tag_fn)(void *, unsigned, unsigned, const void *);
struct vwt {
    uintptr_t functions[8];
    size_t size, stride;
    uint32_t flags, extra;
};
struct imported {
    struct imported *next;
    const void *original;
    struct vwt witnesses;
    const struct vwt *prefix;
    uintptr_t kind;
    uintptr_t objc_class;
};
static struct imported *types;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const struct imported *record(const void *metadata) {
    return (const struct imported *)((const char *)metadata - offsetof(struct imported, kind));
}
static unsigned __attribute__((swiftcall)) guest_get(const void *data, unsigned cases, const void *metadata) {
    const struct imported *r = record(metadata);
    const struct vwt *native = ((const struct vwt *const *)r->original)[-1];
    if (cases > native->extra && ((const unsigned char *)data)[8])
        return ((get_tag_fn)native->functions[6])(data, cases, r->original);
    uintptr_t word;
    memcpy(&word, data, 8);
    if (word < r->witnesses.extra)
        return (unsigned)word + 1;
    return ((get_tag_fn)native->functions[6])(data, cases, r->original);
}
static void __attribute__((swiftcall)) guest_store(void *data, unsigned tag, unsigned cases, const void *metadata) {
    const struct imported *r = record(metadata);
    const struct vwt *native = ((const struct vwt *const *)r->original)[-1];
    ((store_tag_fn)native->functions[7])(data, tag, cases, r->original);
    if (tag && tag <= r->witnesses.extra) {
        uintptr_t word = tag - 1;
        memcpy(data, &word, 8);
    }
}
void *a2x_arm_objc_metadata(void *metadata) {
    if (!metadata || *(const uintptr_t *)metadata != 0x305)
        return metadata;
    const struct vwt *native = ((const struct vwt *const *)metadata)[-1];
    if (!native || native->size != 8 || native->stride != 8 || native->extra != 0x7fffffff)
        return metadata;
    pthread_mutex_lock(&lock);
    for (struct imported *r = types; r; r = r->next) {
        if (r->original == metadata || (void *)&r->kind == metadata) {
            pthread_mutex_unlock(&lock);
            return &r->kind;
        }
    }
    struct imported *r = calloc(1, sizeof *r);
    if (!r)
        abort();
    r->original = metadata;
    r->witnesses = *native;
    r->prefix = &r->witnesses;
    r->kind = 0x305;
    r->objc_class = ((const uintptr_t *)metadata)[1];
    r->witnesses.functions[6] = (uintptr_t)guest_get;
    r->witnesses.functions[7] = (uintptr_t)guest_store;
    r->next = types;
    types = r;
    pthread_mutex_unlock(&lock);
    return &r->kind;
}

typedef struct {
    void *metadata;
    uintptr_t state;
} metadata_response;
typedef metadata_response(__attribute__((swiftcall)) * optional_fn)(uintptr_t, void *);
typedef metadata_response(__attribute__((swiftcall)) * tuple_fn)(uintptr_t, uintptr_t, void *const *, const char *,
                                                                 void *);
typedef metadata_response(__attribute__((swiftcall)) * generic_fn)(uintptr_t, void *const *, const void *);
static void *adapt_tree(void *metadata, unsigned depth) {
    if (!metadata || depth > 16)
        return metadata;
    const uintptr_t *m = metadata;
    if (m[0] == 0x305)
        return a2x_arm_objc_metadata(metadata);
    if (m[0] == 0x202 && m[1] == (uintptr_t)dlsym(RTLD_DEFAULT, "$sSqMn")) {
        void *wrapped = (void *)m[2];
        void *guest = adapt_tree(wrapped, depth + 1);
        if (guest == wrapped)
            return metadata;
        optional_fn optional = (optional_fn)dlsym(RTLD_DEFAULT, "$sSqMa");
        if (!optional)
            abort();
        return optional(0, guest).metadata;
    }
    if (m[0] == 0x301 && m[1] && m[1] <= 64) {
        void *elements[64];
        int changed = 0;
        for (uintptr_t i = 0; i < m[1]; i++) {
            void *native = (void *)m[3 + 2 * i];
            elements[i] = adapt_tree(native, depth + 1);
            changed |= elements[i] != native;
        }
        if (!changed)
            return metadata;
        tuple_fn tuple = (tuple_fn)dlsym(RTLD_DEFAULT, "swift_getTupleTypeMetadata");
        if (!tuple)
            abort();
        return tuple(0, m[1], elements, (const char *)m[2], 0).metadata;
    }
    /* A resolved nominal container has its own generic arguments. Fixing a
     * separately resolved Element does not change Iterator<Element>. Rebuild
     * native struct/enum metadata through the runtime's canonical cache, using
     * the same guest arguments as the direct Element accessor.
     *
     * Swift ABI: value descriptor 28 bytes, type generic header 16 bytes;
     * generic metadata arguments start after kind and descriptor (two words).
     * Parameters marked 0x80 occupy metadata slots; remaining key arguments
     * are conformance witnesses and must not be treated as metadata.
     * Packs, value parameters, unknown flags and guest descriptors are outside
     * this adapter's supported layout and retain their existing handling. */
    if (m[0] == 0x200 || m[0] == 0x201) {
        const unsigned char *descriptor = (const void *)m[1];
        Dl_info image;
        if (!descriptor || !dladdr(descriptor, &image))
            return metadata;
        uint32_t flags;
        memcpy(&flags, descriptor, 4);
        unsigned expected_kind = m[0] == 0x200 ? 17 : 18;
        if ((flags & 31) != expected_kind || !(flags & 0x80) || (flags & 0xff00))
            return metadata;
        uint16_t header[4];
        memcpy(header, descriptor + 36, sizeof header);
        unsigned params = header[0], keys = header[2];
        if (header[3] || !params || params > 64 || !keys || keys > 64)
            return metadata;
        const unsigned char *param = descriptor + 44;
        unsigned type_args = 0;
        for (unsigned i = 0; i < params; i++) {
            if (param[i] & 0x7f)
                return metadata;
            type_args += (param[i] & 0x80) != 0;
        }
        if (type_args > keys)
            return metadata;
        void *arguments[64];
        memcpy(arguments, m + 2, keys * sizeof(void *));
        int changed = 0;
        for (unsigned i = 0; i < type_args; i++) {
            void *guest = adapt_tree(arguments[i], depth + 1);
            changed |= guest != arguments[i];
            arguments[i] = guest;
        }
        if (!changed)
            return metadata;
        generic_fn generic = (generic_fn)dlsym(RTLD_DEFAULT, "swift_getGenericMetadata");
        if (!generic)
            abort();
        return generic(0, arguments, descriptor).metadata;
    }
    return metadata;
}
void *a2x_arm_metadata_tree(void *metadata) { return adapt_tree(metadata, 0); }
