#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <Block.h>
typedef void (^Deallocator)(void);
#define ALLOCATOR ((void *)(uintptr_t)UINT64_C(0x1234567800001234))
#define DATA ((void *)(uintptr_t)UINT64_C(0x2345678900002345))
#define COUNT UINT64_C(0x33445566f1234567)
#ifdef NATIVE_MD_DEALLOC_MOCK
#define NATIVE_PROBE
#include "block-boundary.c"
#define API(name, type, count)                                                                               \
    void *name(void *a, const void *d, type n, Deallocator b) {                                              \
        assert(a == ALLOCATOR && d == DATA && n == count);                                                   \
        return Block_copy(b);                                                                                \
    }
void ProbeReleaseDeallocator(void *p) {
    Deallocator b = p;
    b();
    Block_release(b);
}
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
#define API(name, type, count) extern void *name(void *, const void *, type, Deallocator);
extern void ProbeReleaseDeallocator(void *);
#endif
API(_MDPlistBytesCreateTrustedWithDeallocator, uint32_t, (uint32_t)COUNT)
API(_MDPlistBytesCreateWithDeallocator, uint32_t, (uint32_t)COUNT)
API(_MDStoreOIDArrayCreateWithDeallocator, uint32_t, (uint32_t)COUNT)
API(_MDPlistContainerCreateWithBytesAndDeallocator, uint64_t, COUNT)
#ifndef NATIVE_MD_DEALLOC_MOCK
int main(void) {
    __block unsigned released = 0;
    void *objects[160];
    unsigned count = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 40; i++) {
#define B                                                                                                    \
    ^{                                                                                                       \
      released++;                                                                                            \
    }
        objects[count++] = _MDPlistBytesCreateTrustedWithDeallocator(ALLOCATOR, DATA, (uint32_t)COUNT, B);
        objects[count++] = _MDPlistBytesCreateWithDeallocator(ALLOCATOR, DATA, (uint32_t)COUNT, B);
        objects[count++] = _MDStoreOIDArrayCreateWithDeallocator(ALLOCATOR, DATA, (uint32_t)COUNT, B);
        objects[count++] = _MDPlistContainerCreateWithBytesAndDeallocator(ALLOCATOR, DATA, COUNT, B);
    }
    assert(!released);
    for (unsigned i = 0; i < count; i++) {
        assert(objects[i]);
        ProbeReleaseDeallocator(objects[i]);
    }
    unsigned faults = FaultProbeEnd();
    printf("Metadata deallocators: releases=%u recoverable_faults=%u\n", released, faults);
    fflush(stdout);
    assert(released == 160 && faults == 0);
    puts("PASS: four deallocator imports, count widths, pointer results and deferred lifetimes");
}
#endif
