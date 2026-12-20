#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* MDPathFilter's measured encoding is {?=QQSSSSSS}; sizeof includes padding. */
typedef struct {
    uint64_t a, b;
    uint16_t small[6];
} Result;
_Static_assert(sizeof(Result) == 32, "result ABI size");
typedef const void *(*Retain)(const void *);
typedef void (*Release)(const void *);
typedef Result (*Filter)(void *, const char *);
typedef struct {
    void *info;
    Release release;
    Filter filter;
} Handle;
#ifdef NATIVE_CALLEE
void *SIPathFilterCreate(void *allocator, void *info, Retain retain, Release release, Filter filter) {
    assert(allocator == NULL);
    Handle *h = malloc(sizeof(*h));
    assert(h);
    *h = (Handle){(void *)retain(info), release, filter};
    return h;
}
static Result native_filter(void *info, const char *path) {
    assert(path && strcmp(path, "/fixture/search.txt") == 0);
    uint64_t tag = *(uint64_t *)info;
    Result out = {tag, tag + 1, {2, 3, 4, 5, 6, 7}};
    return out;
}
Filter PathFilterNativeForTest(void) { return native_filter; }
void PathFilterInvokeForTest(void *opaque, uint64_t tag) {
    Handle *h = opaque;
    struct {
        uint64_t pre;
        Result r;
        uint64_t post;
    } guarded = {.pre = 0x1122334455667788, .post = 0x8877665544332211};
    guarded.r = h->filter(h->info, "/fixture/search.txt");
    assert(guarded.pre == UINT64_C(0x1122334455667788) && guarded.post == UINT64_C(0x8877665544332211));
    assert(guarded.r.a == tag && guarded.r.b == tag + 1);
    for (unsigned i = 0; i < 6; i++)
        assert(guarded.r.small[i] == i + 2);
}
void PathFilterDestroyForTest(void *opaque) {
    Handle *h = opaque;
    h->release(h->info);
    free(h);
}
#else
extern void *SIPathFilterCreate(void *, void *, Retain, Release, Filter);
extern void PathFilterInvokeForTest(void *, uint64_t);
extern void PathFilterDestroyForTest(void *);
extern Filter PathFilterNativeForTest(void);
static uint64_t contexts[] = {UINT64_C(0x1234567800000000), UINT64_C(0x2345678900000000)};
static unsigned retained, released, calls;
static const void *retain_context(const void *p) {
    assert(p == &contexts[0] || p == &contexts[1]);
    retained++;
    return p;
}
static void release_context(const void *p) {
    assert(p == &contexts[0] || p == &contexts[1]);
    released++;
}
static Result filter(void *context, const char *path) {
    /* Old generic callbacks pass the native sret buffer here instead. */
    assert(context == &contexts[0] || context == &contexts[1]);
    assert(path && strcmp(path, "/fixture/search.txt") == 0);
    calls++;
    uint64_t tag = *(uint64_t *)context;
    Result out = {tag, tag + 1, {2, 3, 4, 5, 6, 7}};
    return out;
}
int main(void) {
    for (unsigned i = 0; i < 100; i++) {
        void *a = SIPathFilterCreate(NULL, &contexts[0], retain_context, release_context, filter);
        void *b = SIPathFilterCreate(NULL, &contexts[1], retain_context, release_context, filter);
        PathFilterInvokeForTest(a, contexts[0]);
        PathFilterInvokeForTest(b, contexts[1]);
        PathFilterDestroyForTest(a);
        PathFilterDestroyForTest(b);
    }
    void *native =
        SIPathFilterCreate(NULL, &contexts[0], retain_context, release_context, PathFilterNativeForTest());
    PathFilterInvokeForTest(native, contexts[0]);
    PathFilterDestroyForTest(native);
    assert(calls == 200 && retained == 201 && released == 201);
    puts("PASS: 200 typed path-filter callbacks, native passthrough, 201 context lifetimes");
}
#endif
