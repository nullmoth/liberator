#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#ifdef NATIVE_PROBE
#include <signal.h>
#include <stdatomic.h>
static struct sigaction saved_bus, saved_segv;
static _Atomic unsigned faults;
static void count_fault(int sig, siginfo_t *info, void *context) {
    atomic_fetch_add_explicit(&faults, 1, memory_order_relaxed);
    struct sigaction *old = sig == SIGBUS ? &saved_bus : &saved_segv;
    assert(old->sa_flags & SA_SIGINFO);
    old->sa_sigaction(sig, info, context);
}
void FaultProbeBegin(void) {
    struct sigaction sa = {.sa_sigaction = count_fault, .sa_flags = SA_SIGINFO | SA_NODEFER};
    sigemptyset(&sa.sa_mask);
    assert(sigaction(SIGBUS, &sa, &saved_bus) == 0);
    assert(sigaction(SIGSEGV, &sa, &saved_segv) == 0);
}
unsigned FaultProbeEnd(void) {
    assert(sigaction(SIGBUS, &saved_bus, NULL) == 0);
    assert(sigaction(SIGSEGV, &saved_segv, NULL) == 0);
    return atomic_load_explicit(&faults, memory_order_relaxed);
}
#else
#include <dispatch/dispatch.h>
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
int main(void) {
    __block unsigned total = 0;
    dispatch_queue_t q = dispatch_queue_create("local.a2x.blocks.regression", DISPATCH_QUEUE_SERIAL);
    dispatch_group_t group = dispatch_group_create();
    FaultProbeBegin();
    for (unsigned i = 0; i < 100; i++)
        dispatch_group_async(group, q, ^{
          total += i + 1;
        });
    assert(dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0);
    dispatch_sync(q, ^{
      total += 7;
    });
    unsigned faults = FaultProbeEnd();
    assert(total == 5057);
    printf("C block boundary: total=%u recoverable_faults=%u\n", total, faults);
    fflush(stdout);
    assert(faults == 0);
    dispatch_release(group);
    dispatch_release(q);
    puts("PASS: C block invoke/copy/dispose reached native bridges without fault recovery");
}
#endif
