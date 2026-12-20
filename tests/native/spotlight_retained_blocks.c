/* Exercise the two APIs that retain guest blocks and invoke them later. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <Block.h>

typedef void * (^Info)(void *, void *);
typedef void (^Notice)(void *);
typedef void (^Deallocator)(void *);
#define PTR(value) ((void *)(uintptr_t)(value))
#define ARRAY PTR(0x12345678abcdULL)
#define INFO_RESULT PTR(0x123456787777ULL)

int CacheDeleteRegisterInfoCallbacks(void *, Notice, Info, Notice, Info);
void *MDStoreOIDArrayCreateMutableWithOids(void *, const uint64_t *, uint32_t, uint32_t, Deallocator);
void RunRetainedCallbacks(void);
unsigned WorkerTokens(void);
void FaultProbeBegin(void);
unsigned FaultProbeEnd(void);

#ifdef NATIVE_RETAINED_BLOCKS
#define NATIVE_PROBE
#include "block-boundary.c"
#include "spotlight_worker.h"

static Notice notices[2];
static Info infos[2];
static Deallocator deallocator;

int CacheDeleteRegisterInfoCallbacks(void *service, Notice init, Info clean,
                                     Notice start, Info hints) {
    assert(service == PTR(199) && init && clean && start && hints);
    notices[0] = Block_copy(init);
    notices[1] = Block_copy(start);
    infos[0] = Block_copy(clean);
    infos[1] = Block_copy(hints);
    return 17;
}

void *MDStoreOIDArrayCreateMutableWithOids(void *allocator, const uint64_t *data,
                                        uint32_t count, uint32_t flags, Deallocator drop) {
    assert(allocator == PTR(211) && *data == UINT64_C(0x1234567812345678));
    assert(count == 1 && flags == 0x1020 && drop);
    deallocator = Block_copy(drop);
    return ARRAY;
}

static void *invoke_on_worker(void *unused) {
    (void)unused;
    initialize_worker();
    for (unsigned i = 0; i < 2; i++) {
        notices[i](PTR(311));
        assert(infos[i](PTR(317), PTR(331)) == INFO_RESULT);
        Block_release(notices[i]);
        Block_release(infos[i]);
    }
    deallocator(ARRAY);
    Block_release(deallocator);
    return NULL;
}

void RunRetainedCallbacks(void) {
    pthread_t worker;
    assert(!pthread_create(&worker, NULL, invoke_on_worker, NULL));
    assert(!pthread_join(worker, NULL));
}

unsigned WorkerTokens(void) {
    load_spotlight_worker();
    return current_tokens();
}
#else
static unsigned calls;
static void retain_blocks(void) {
    const unsigned value = calls + 1;
    const uint64_t oid = UINT64_C(0x1234567812345678);
    Notice notice = ^(void *arg) { assert(arg == PTR(311)); calls++; };
    Info info = ^void *(void *a, void *b) {
        assert(a == PTR(317) && b == PTR(331));
        calls++;
        return INFO_RESULT;
    };
    assert(CacheDeleteRegisterInfoCallbacks(PTR(199), notice, info, notice, info) == 17);
    Deallocator drop = ^(void *result) {
        assert(result == ARRAY);
        calls += value != 0;
    };
    assert(MDStoreOIDArrayCreateMutableWithOids(PTR(211), &oid, 1, 0x1020, drop) == ARRAY);
}

int main(void) {
    unsigned before = WorkerTokens();
    FaultProbeBegin();
    for (unsigned round = 0; round < 20; round++) {
        retain_blocks();
        assert(calls == round * 5);
        RunRetainedCallbacks();
    }
    unsigned faults = FaultProbeEnd();
    unsigned after = WorkerTokens();
    printf("Spotlight retained blocks: calls=%u recoverable_faults=%u tokens_before=%u tokens_after=%u\n",
           calls, faults, before, after);
    fflush(stdout);
    assert(calls == 100 && faults == 0 && before == after);
    puts("PASS: four CacheDelete blocks and the OID array deallocator survived deferred invocation");
}
#endif
