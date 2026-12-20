#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <dispatch/dispatch.h>
#include <Block.h>
#define Q ((dispatch_queue_t)(uintptr_t)UINT64_C(0x1234567800001234))
#define G ((dispatch_group_t)(uintptr_t)UINT64_C(0x2345678900002345))
#define T UINT64_C(0x3344556677889900)
#ifdef NATIVE_MDS_MOCK
#define NATIVE_PROBE
#include "block-boundary.c"
static void invoke(dispatch_block_t b) {
    dispatch_block_t copy = Block_copy(b);
    copy();
    Block_release(copy);
}
#define TWO(name)                                                                                            \
    void name(dispatch_queue_t q, dispatch_block_t b) {                                                      \
        assert(q == Q);                                                                                      \
        invoke(b);                                                                                           \
    }
TWO(mds_async)
TWO(mds_async_with_cancel_call) TWO(mds_propagating_async) TWO(mds_propagating_async_with_cancel_call)
    TWO(mds_sync) TWO(mds_sync2)
#define QOS(name)                                                                                            \
    void name(dispatch_queue_t q, unsigned qos, dispatch_block_t b) {                                        \
        assert(q == Q && qos == 0x15);                                                                       \
        invoke(b);                                                                                           \
    }
        QOS(mds_qos_async) QOS(mds_qos_async_with_cancel_call)
            QOS(mds_qos_sync) void mds_after(uint64_t t, dispatch_queue_t q, dispatch_block_t b) {
    assert(t == T && q == Q);
    invoke(b);
}
void mds_group_async_with_cancel_call(dispatch_group_t g, dispatch_queue_t q, dispatch_block_t b) {
    assert(g == G && q == Q);
    invoke(b);
}
void *mds_create_oneshot_timer(dispatch_queue_t q, uint64_t t, uint64_t l, uint64_t f, dispatch_block_t c,
                               dispatch_block_t b) {
    assert(q == Q && t == T && l == T + 1 && f == T + 2);
    invoke(c);
    invoke(b);
    return G;
}
void *mds_create_timer(dispatch_queue_t q, uint64_t t, uint64_t i, uint64_t l, uint64_t f, dispatch_block_t c,
                       dispatch_block_t b) {
    assert(q == Q && t == T && i == T + 1 && l == T + 2 && f == T + 3);
    invoke(c);
    invoke(b);
    return G;
}
void mds_concurrent(dispatch_block_t b) { invoke(b); }
void mds_execute_block(dispatch_block_t b) { invoke(b); }
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
#define TWO(name) extern void name(dispatch_queue_t, dispatch_block_t);
TWO(mds_async)
TWO(mds_async_with_cancel_call) TWO(mds_propagating_async) TWO(mds_propagating_async_with_cancel_call)
    TWO(mds_sync) TWO(mds_sync2)
#define QOS(name) extern void name(dispatch_queue_t, unsigned, dispatch_block_t);
        QOS(mds_qos_async) QOS(mds_qos_async_with_cancel_call)
            QOS(mds_qos_sync) extern void mds_after(uint64_t, dispatch_queue_t, dispatch_block_t);
extern void mds_group_async_with_cancel_call(dispatch_group_t, dispatch_queue_t, dispatch_block_t);
extern void mds_concurrent(dispatch_block_t);
extern void mds_execute_block(dispatch_block_t);
extern void *mds_create_oneshot_timer(dispatch_queue_t, uint64_t, uint64_t, uint64_t, dispatch_block_t,
                                      dispatch_block_t);
extern void *mds_create_timer(dispatch_queue_t, uint64_t, uint64_t, uint64_t, uint64_t, dispatch_block_t,
                              dispatch_block_t);
#define B                                                                                                    \
    ^{                                                                                                       \
      total++;                                                                                               \
    }
int main(void) {
    __block unsigned total = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 20; i++) {
        mds_async(Q, B);
        mds_async_with_cancel_call(Q, B);
        mds_propagating_async(Q, B);
        mds_propagating_async_with_cancel_call(Q, B);
        mds_sync(Q, B);
        mds_sync2(Q, B);
        mds_qos_async(Q, 0x15, B);
        mds_qos_async_with_cancel_call(Q, 0x15, B);
        mds_qos_sync(Q, 0x15, B);
        mds_after(T, Q, B);
        mds_group_async_with_cancel_call(G, Q, B);
        mds_concurrent(B);
        mds_execute_block(B);
        assert(mds_create_oneshot_timer(Q, T, T + 1, T + 2, B, B) == G);
        assert(mds_create_timer(Q, T, T + 1, T + 2, T + 3, B, B) == G);
    }
    unsigned faults = FaultProbeEnd();
    printf("MDS private ABI: calls=%u recoverable_faults=%u\n", total, faults);
    fflush(stdout);
    assert(total == 340 && faults == 0);
    puts("PASS: 15 private entry points, two timer blocks, stack argument, pointer returns, 340 lifetimes");
}
#endif
