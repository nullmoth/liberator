#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <Block.h>
typedef void (^Visitor)(uint32_t, uint16_t, const void *, uint64_t, uint32_t);
#define ARRAY ((void *)(uintptr_t)UINT64_C(0x123456780000abcd))
#define START UINT64_C(0x234567890000abcd)
#define END (START + 3)
#define ITEM ((void *)(uintptr_t)UINT64_C(0x345678900000abcd))
#ifdef NATIVE_MDS_OID
#define NATIVE_PROBE
#include "block-boundary.c"
void MDStoreOIDArrayApplyBlock(void *array, uint64_t start, uint64_t end, Visitor block) {
    assert(array == ARRAY && start == START && end == END);
    Visitor copy = Block_copy(block);
    copy(0xfedcba98, 0xabcd, ITEM, 65536, 0xf1234567);
    Block_release(copy);
}
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
extern void MDStoreOIDArrayApplyBlock(void *, uint64_t, uint64_t, Visitor);
int main(void) {
    __block unsigned calls = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 40; i++) {
        MDStoreOIDArrayApplyBlock(
            ARRAY, START, END,
            ^(uint32_t oid, uint16_t kind, const void *item, uint64_t count, uint32_t index) {
              assert(oid == 0xfedcba98 && kind == 0xabcd && item == ITEM);
              assert(count == 65536 && index == 0xf1234567);
              calls += i + 1;
            });
    }
    unsigned faults = FaultProbeEnd();
    printf("MDStore array block: total=%u recoverable_faults=%u\n", calls, faults);
    fflush(stdout);
    assert(calls == 820 && faults == 0);
    puts("PASS: fourth-argument block, five callback parameters, 40 copy/invoke/dispose lifetimes");
}
#endif
