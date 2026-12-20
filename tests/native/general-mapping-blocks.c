#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <Block.h>
typedef void (^GeneralBlock)(void *, void *);
typedef int (^MappingBlock)(const char *, const char *);
#define GROUP ((void *)(uintptr_t)UINT64_C(0x1234567800001234))
#define FILTER UINT64_C(0x2345678900000007)
#define CONTEXT ((void *)(uintptr_t)UINT64_C(0x3456789000002345))
#ifdef NATIVE_GENERAL_MOCK
#define NATIVE_PROBE
#include "block-boundary.c"
static GeneralBlock pending[40];
static unsigned queued;
void mdsObjectGeneralBlock(GeneralBlock b) {
    assert(queued < 40);
    pending[queued++] = Block_copy(b);
}
void ProbeDrainGeneralBlocks(void) {
    for (unsigned i = 0; i < queued; i++) {
        pending[i](GROUP, CONTEXT);
        Block_release(pending[i]);
    }
    queued = 0;
}
int fakelink_group_iterate_mappings_with_filter(void *g, uint64_t filter, MappingBlock b) {
    assert(g == GROUP && filter == FILTER);
    MappingBlock copy = Block_copy(b);
    int result = copy("source-name", "destination-name");
    Block_release(copy);
    return result;
}
int fakelink_group_iterate_mappings(void *g, MappingBlock b) {
    return fakelink_group_iterate_mappings_with_filter(g, FILTER, b);
}
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
extern void mdsObjectGeneralBlock(GeneralBlock);
extern void ProbeDrainGeneralBlocks(void);
extern int fakelink_group_iterate_mappings(void *, MappingBlock);
extern int fakelink_group_iterate_mappings_with_filter(void *, uint64_t, MappingBlock);
int main(void) {
    __block unsigned general = 0, mappings = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 40; i++) {
        mdsObjectGeneralBlock(^(void *g, void *context) {
          assert(g == GROUP && context == CONTEXT);
          general++;
        });
        MappingBlock b = ^int(const char *src, const char *dst) {
          assert(!strcmp(src, "source-name") && !strcmp(dst, "destination-name"));
          mappings++;
          return -37;
        };
        assert(fakelink_group_iterate_mappings(GROUP, b) == -37);
        assert(fakelink_group_iterate_mappings_with_filter(GROUP, FILTER, b) == -37);
    }
    assert(general == 0);
    ProbeDrainGeneralBlocks();
    unsigned faults = FaultProbeEnd();
    printf("General/mapping blocks: general=%u mappings=%u recoverable_faults=%u\n", general, mappings,
           faults);
    fflush(stdout);
    assert(general == 40 && mappings == 80 && faults == 0);
    puts("PASS: general and mapping block boundaries, full-width arguments, signed result and deferred "
         "ownership");
}
#endif
