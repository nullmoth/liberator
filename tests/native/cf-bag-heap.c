#include <CoreFoundation/CoreFoundation.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
_Static_assert(sizeof(CFBagCallBacks) == 6 * sizeof(uint64_t), "bag callbacks");
_Static_assert(sizeof(CFBinaryHeapCallBacks) == 5 * sizeof(uint64_t), "heap callbacks");
_Static_assert(sizeof(CFBinaryHeapCompareContext) == 5 * sizeof(uint64_t), "heap context");
static unsigned retains, releases, comparisons, equals, hashes, info_retains, info_releases;
static uint64_t context_cookie = UINT64_C(0x12345678abcdef01);
static const void *keep(CFAllocatorRef a, const void *p) {
    (void)a;
    retains++;
    return p;
}
static void drop(CFAllocatorRef a, const void *p) {
    (void)a;
    (void)p;
    releases++;
}
static CFStringRef describe(const void *p) {
    (void)p;
    return CFStringCreateWithCString(NULL, "probe", kCFStringEncodingUTF8);
}
static Boolean equal(const void *a, const void *b) {
    equals++;
    return *(const int *)a == *(const int *)b;
}
static CFHashCode hash(const void *p) {
    hashes++;
    return *(const int *)p;
}
static CFComparisonResult compare(const void *a, const void *b, void *ctx) {
    assert(ctx == &context_cookie);
    comparisons++;
    int x = *(const int *)a, y = *(const int *)b;
    return x < y ? kCFCompareLessThan : x > y ? kCFCompareGreaterThan : kCFCompareEqualTo;
}
static const void *keep_info(const void *p) {
    assert(p == &context_cookie);
    info_retains++;
    return p;
}
static void drop_info(const void *p) {
    assert(p == &context_cookie);
    info_releases++;
}
int main(void) {
    CFBagCallBacks bc = {0, keep, drop, describe, equal, hash}, original_bc = bc;
    CFBinaryHeapCallBacks hc = {0, keep, drop, describe, compare}, original_hc = hc;
    CFBinaryHeapCompareContext ctx = {0, &context_cookie, keep_info, drop_info, describe}, original_ctx = ctx;
    int a = 1, b = 2, equal_a = 1;
    const void *items[] = {&a, &a, &b};
    FaultProbeBegin();
    for (unsigned i = 0; i < 30; i++) {
        CFBagRef bag = CFBagCreate(NULL, items, 3, &bc);
        assert(CFBagGetCountOfValue(bag, &equal_a) == 2);
        CFMutableBagRef mutable = CFBagCreateMutable(NULL, 0, &bc);
        CFBagAddValue(mutable, &a);
        CFBagAddValue(mutable, &a);
        assert(CFBagGetCountOfValue(mutable, &equal_a) == 2);
        CFBagRemoveValue(mutable, &equal_a);
        assert(CFBagGetCount(mutable) == 1);
        CFBinaryHeapRef heap = CFBinaryHeapCreate(NULL, 0, &hc, &ctx);
        CFBinaryHeapAddValue(heap, &b);
        CFBinaryHeapAddValue(heap, &a);
        assert(CFBinaryHeapGetMinimum(heap) == &a);
        CFBinaryHeapRemoveMinimumValue(heap);
        assert(CFBinaryHeapGetMinimum(heap) == &b);
        CFStringRef d = CFCopyDescription(heap);
        assert(d);
        CFRelease(d);
        CFRelease(heap);
        CFRelease(mutable);
        CFRelease(bag);
    }
    CFMutableBagRef empty = CFBagCreateMutable(NULL, 0, NULL);
    CFBagAddValue(empty, &a);
    assert(CFBagGetCount(empty) == 1);
    CFRelease(empty);
    unsigned faults = FaultProbeEnd();
    assert(!memcmp(&bc, &original_bc, sizeof bc) && !memcmp(&hc, &original_hc, sizeof hc) &&
           !memcmp(&ctx, &original_ctx, sizeof ctx));
    printf("CF bag/heap: retains=%u releases=%u info=%u/%u comparisons=%u faults=%u\n", retains, releases,
           info_retains, info_releases, comparisons, faults);
    fflush(stdout);
    /* 26B123 retains each distinct bag value once; its heap does not call the
     * context retain/release hooks. Match the measured native behavior. */
    assert(retains == releases && retains == 180 && info_retains == 0 && info_releases == 0 &&
           comparisons > 0 && equals > 0 && hashes > 0 && faults == 0);
    puts("PASS: bag multiplicity, heap ordering, context identity and unchanged callback records");
}
