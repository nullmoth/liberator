#include <CoreFoundation/CoreFoundation.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
_Static_assert(sizeof(CFAllocatorContext) == 9 * sizeof(uint64_t), "allocator record");
_Static_assert(sizeof(CFArrayCallBacks) == 5 * sizeof(uint64_t), "array record");
_Static_assert(sizeof(CFSetCallBacks) == 6 * sizeof(uint64_t), "set record");
_Static_assert(sizeof(CFDictionaryKeyCallBacks) == 6 * sizeof(uint64_t), "key record");
_Static_assert(sizeof(CFDictionaryValueCallBacks) == 5 * sizeof(uint64_t), "value record");
struct State {
    uint64_t cookie;
    unsigned retain, release, alloc, realloc, free, preferred, description;
};
static const void *keep_info(const void *p) {
    struct State *s = (void *)p;
    assert(s->cookie == 0x123456789abcdef0ULL);
    s->retain++;
    return p;
}
static void drop_info(const void *p) { ((struct State *)p)->release++; }
static CFStringRef describe_info(const void *p) {
    ((struct State *)p)->description++;
    return CFStringCreateWithCString(NULL, "allocator probe", kCFStringEncodingUTF8);
}
static void *allocate(CFIndex n, CFOptionFlags hint, void *p) {
    (void)hint;
    ((struct State *)p)->alloc++;
    return malloc((size_t)n);
}
static void *resize(void *ptr, CFIndex n, CFOptionFlags hint, void *p) {
    (void)hint;
    ((struct State *)p)->realloc++;
    return realloc(ptr, (size_t)n);
}
static void deallocate(void *ptr, void *p) {
    ((struct State *)p)->free++;
    free(ptr);
}
static CFIndex preferred(CFIndex n, CFOptionFlags hint, void *p) {
    (void)hint;
    ((struct State *)p)->preferred++;
    return n + 16;
}
struct Item {
    uint64_t value;
};
static struct Item a = {1}, b = {2}, same_a = {1};
static unsigned retained, released, equalities, hashes, descriptions;
static const void *keep_value(CFAllocatorRef allocator, const void *p) {
    (void)allocator;
    retained++;
    return p;
}
static void drop_value(CFAllocatorRef allocator, const void *p) {
    (void)allocator;
    (void)p;
    released++;
}
static CFStringRef describe_value(const void *p) {
    (void)p;
    descriptions++;
    return CFStringCreateWithCString(NULL, "item", kCFStringEncodingUTF8);
}
static Boolean equal_value(const void *x, const void *y) {
    equalities++;
    return ((const struct Item *)x)->value == ((const struct Item *)y)->value;
}
static CFHashCode hash_value(const void *x) {
    hashes++;
    return ((const struct Item *)x)->value;
}
int main(void) {
    struct State state = {.cookie = 0x123456789abcdef0ULL};
    CFAllocatorContext context = {0,        &state, keep_info,  drop_info, describe_info,
                                  allocate, resize, deallocate, preferred},
                       original = context;
    CFArrayCallBacks ac = {0, keep_value, drop_value, describe_value, equal_value}, ac_original = ac;
    CFSetCallBacks sc = {0, keep_value, drop_value, describe_value, equal_value, hash_value},
                   sc_original = sc;
    CFDictionaryKeyCallBacks kc = {0, keep_value, drop_value, describe_value, equal_value, hash_value},
                             kc_original = kc;
    CFDictionaryValueCallBacks vc = {0, keep_value, drop_value, describe_value, equal_value},
                               vc_original = vc;
    const void *items[] = {&a, &b};
    FaultProbeBegin();
    CFAllocatorRef allocator = CFAllocatorCreate(NULL, &context);
    assert(allocator);
    assert(!memcmp(&context, &original, sizeof(context)));
    for (unsigned i = 0; i < 50; i++) {
        unsigned char *ptr = CFAllocatorAllocate(allocator, 64, 0);
        assert(ptr);
        memset(ptr, 0x5a, 64);
        ptr = CFAllocatorReallocate(allocator, ptr, 128, 0);
        assert(ptr && ptr[0] == 0x5a && ptr[63] == 0x5a);
        CFAllocatorDeallocate(allocator, ptr);
    }
    assert(CFAllocatorGetPreferredSizeForSize(allocator, 100, 0) == 116);
    CFStringRef d = CFCopyDescription(allocator);
    assert(d);
    CFRelease(d);
    CFRelease(allocator);
    assert(state.retain == 1 && state.release == 1 && state.alloc == 50 && state.realloc == 50 &&
           state.free == 50 && state.preferred == 1);
    for (unsigned i = 0; i < 20; i++) {
        CFArrayRef array = CFArrayCreate(NULL, items, 2, &ac);
        assert(CFArrayContainsValue(array, CFRangeMake(0, 2), &same_a));
        CFMutableArrayRef ma = CFArrayCreateMutable(NULL, 0, &ac);
        CFArrayAppendValue(ma, &a);
        assert(CFArrayContainsValue(ma, CFRangeMake(0, 1), &same_a));
        CFSetRef set = CFSetCreate(NULL, items, 2, &sc);
        assert(CFSetContainsValue(set, &same_a));
        CFMutableSetRef ms = CFSetCreateMutable(NULL, 0, &sc);
        CFSetAddValue(ms, &a);
        assert(CFSetContainsValue(ms, &same_a));
        CFDictionaryRef dictionary = CFDictionaryCreate(NULL, items, items, 2, &kc, &vc);
        assert(CFDictionaryGetValue(dictionary, &same_a) == &a);
        CFMutableDictionaryRef md = CFDictionaryCreateMutable(NULL, 0, &kc, &vc);
        CFDictionarySetValue(md, &a, &b);
        assert(CFDictionaryGetValue(md, &same_a) == &b);
        d = CFCopyDescription(dictionary);
        assert(d);
        CFRelease(d);
        CFRelease(md);
        CFRelease(dictionary);
        CFRelease(ms);
        CFRelease(set);
        CFRelease(ma);
        CFRelease(array);
    }
    /* Native predefined callbacks and NULL records keep their normal behavior. */
    CFStringRef text = CFStringCreateWithCString(NULL, "native callback", kCFStringEncodingUTF8);
    const void *objects[] = {text};
    CFSetRef native = CFSetCreate(NULL, objects, 1, &kCFTypeSetCallBacks);
    assert(CFSetContainsValue(native, text));
    CFRelease(native);
    CFRelease(text);
    CFMutableSetRef unowned = CFSetCreateMutable(NULL, 0, NULL);
    CFSetAddValue(unowned, &a);
    assert(CFSetContainsValue(unowned, &a));
    CFRelease(unowned);
    unsigned faults = FaultProbeEnd();
    assert(!memcmp(&ac, &ac_original, sizeof(ac)) && !memcmp(&sc, &sc_original, sizeof(sc)) &&
           !memcmp(&kc, &kc_original, sizeof(kc)) && !memcmp(&vc, &vc_original, sizeof(vc)));
    assert(retained == released && retained > 0 && equalities > 0 && hashes > 0 && descriptions > 0);
    printf(
        "CF callbacks: 50 allocator cycles, 120 collections, retains=%u releases=%u recoverable_faults=%u\n",
        retained, released, faults);
    fflush(stdout);
    assert(faults == 0);
    puts("PASS: nested CF callback records, info lifetime, unchanged inputs, native and NULL passthrough");
    return 0;
}
