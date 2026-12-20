#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <Block.h>
typedef void (^Callback)(void);
#define TOKEN UINT64_C(0x1234567800001234)
#define GROUP ((void *)(uintptr_t)UINT64_C(0x2345678900002345))
#define DELAY INT64_C(0x3344556677889900)
#ifdef NATIVE_TOKEN_MOCK
#define NATIVE_PROBE
#include "block-boundary.c"
static void invoke(Callback b) {
    Callback copy = Block_copy(b);
    copy();
    Block_release(copy);
}
#define TWO(name)                                                                                            \
    int name(uint64_t t, Callback b) {                                                                       \
        if (!t)                                                                                              \
            return 15;                                                                                       \
        assert(t == TOKEN);                                                                                  \
        invoke(b);                                                                                           \
        return 0;                                                                                            \
    }
#define QOS(name)                                                                                            \
    int name(uint64_t t, unsigned qos, Callback b) {                                                         \
        assert(qos == 0x15);                                                                                 \
        if (!t)                                                                                              \
            return 15;                                                                                       \
        assert(t == TOKEN);                                                                                  \
        invoke(b);                                                                                           \
        return 0;                                                                                            \
    }
#define THREE(name)                                                                                          \
    int name(void *g, uint64_t t, Callback b) {                                                              \
        assert(g == GROUP);                                                                                  \
        if (!t)                                                                                              \
            return 15;                                                                                       \
        assert(t == TOKEN);                                                                                  \
        invoke(b);                                                                                           \
        return 0;                                                                                            \
    }
void token_after(int64_t delay, uint64_t token, Callback b) {
    assert(delay == DELAY && token == TOKEN);
    invoke(b);
}
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
#define TWO(name) extern int name(uint64_t, Callback);
#define QOS(name) extern int name(uint64_t, unsigned, Callback);
#define THREE(name) extern int name(void *, uint64_t, Callback);
extern void token_after(int64_t, uint64_t, Callback);
#endif
TWO(token_async)
TWO(token_async_with_cancel_call) TWO(token_propagating_async) TWO(token_propagating_async_with_cancel_call)
    TWO(token_sync) TWO(token_sync2) QOS(token_qos_async) QOS(token_qos_async_with_cancel_call)
        THREE(token_group_async) THREE(token_group_async_with_cancel_call)
#ifndef NATIVE_TOKEN_MOCK
#define B                                                                                                    \
    ^{                                                                                                       \
      total++;                                                                                               \
    }
            int main(void) {
    __block unsigned total = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 20; i++) {
        assert(token_async(TOKEN, B) == 0);
        assert(token_async_with_cancel_call(TOKEN, B) == 0);
        assert(token_propagating_async(TOKEN, B) == 0);
        assert(token_propagating_async_with_cancel_call(TOKEN, B) == 0);
        assert(token_sync(TOKEN, B) == 0);
        assert(token_sync2(TOKEN, B) == 0);
        assert(token_qos_async(TOKEN, 0x15, B) == 0);
        assert(token_qos_async_with_cancel_call(TOKEN, 0x15, B) == 0);
        assert(token_group_async(GROUP, TOKEN, B) == 0);
        assert(token_group_async_with_cancel_call(GROUP, TOKEN, B) == 0);
        token_after(DELAY, TOKEN, B);
    }
    assert(token_async(0, B) == 15);
    assert(token_sync(0, B) == 15);
    assert(token_qos_async(0, 0x15, B) == 15);
    assert(token_group_async(GROUP, 0, B) == 15);
    unsigned faults = FaultProbeEnd();
    printf("Token blocks: calls=%u recoverable_faults=%u\n", total, faults);
    fflush(stdout);
    assert(total == 220 && faults == 0);
    puts("PASS: 11 token entry points, status results and 220 callback lifetimes");
}
#endif
