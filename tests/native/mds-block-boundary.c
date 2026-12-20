#ifdef NATIVE_MDS_PROBE
#define NATIVE_PROBE
#include "block-boundary.c"
#include <dlfcn.h>
__attribute__((constructor)) static void load_mds_provider(void) {
    assert(
        dlopen("/System/Library/PrivateFrameworks/SpotlightServerKit.framework/Versions/A/SpotlightServerKit",
               RTLD_LAZY | RTLD_GLOBAL));
}
#else
#include <dispatch/dispatch.h>
#include <assert.h>
#include <stdio.h>
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
extern void mds_async(dispatch_queue_t, dispatch_block_t);
extern void mds_async_with_cancel_call(dispatch_queue_t, dispatch_block_t);
extern void mds_propagating_async(dispatch_queue_t, dispatch_block_t);
extern void mds_propagating_async_with_cancel_call(dispatch_queue_t, dispatch_block_t);
extern void mds_sync(dispatch_queue_t, dispatch_block_t);
extern void mds_sync2(dispatch_queue_t, dispatch_block_t);
extern void mds_after(dispatch_time_t, dispatch_queue_t, dispatch_block_t);
extern void mds_group_async_with_cancel_call(dispatch_group_t, dispatch_queue_t, dispatch_block_t);
extern void mds_qos_async(dispatch_queue_t, unsigned, dispatch_block_t);
extern void mds_qos_async_with_cancel_call(dispatch_queue_t, unsigned, dispatch_block_t);
extern void mds_qos_sync(dispatch_queue_t, unsigned, dispatch_block_t);
extern void mds_concurrent(dispatch_block_t);
extern void mds_execute_block(dispatch_block_t);
#define B                                                                                                    \
    ^{                                                                                                       \
      total++;                                                                                               \
      dispatch_semaphore_signal(done);                                                                       \
    }
#define WAIT assert(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0)
int main(void) {
    dispatch_queue_t q = dispatch_queue_create("local.a2x.mds.blocks", DISPATCH_QUEUE_SERIAL);
    dispatch_group_t group = dispatch_group_create();
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block unsigned total = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 10; i++) {
        mds_execute_block(B);
        WAIT;
    }
    assert(!dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)));
    dispatch_sync(q, ^{
                  });
    unsigned faults = FaultProbeEnd();
    assert(total == 10);
    printf("MDS block boundary: total=%u recoverable_faults=%u\n", total, faults);
    fflush(stdout);
    assert(faults == 0);
    puts("PASS: real Spotlight mds_execute_block, 10 block calls without fault recovery");
    dispatch_release(done);
    dispatch_release(group);
    dispatch_release(q);
    return 0;
}
#endif
