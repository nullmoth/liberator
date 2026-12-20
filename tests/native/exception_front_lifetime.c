/* Exercise the real front with this process's own test threads and port.
   No exception is raised. Every joined worker must release its original
   handler reference and leave room for the next thread. */
#include <assert.h>
#include <stdio.h>
#include "a2x_flavour.h"
#include "exc_front.c"

static mach_port_t original;
static unsigned missing;
static void *worker(void *unused) {
    (void)unused;
    mach_port_t th = mach_thread_self();
    uint64_t tid = 0;
    assert(!pthread_threadid_np(NULL, &tid));
    for (int i = 0; i < 2; ++i) {
        kern_return_t kr = thread_set_exception_ports(th, EXC_MASK_BAD_ACCESS, original,
                            EXCEPTION_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
        assert(kr == KERN_SUCCESS);
        a2x_exc_front_tick();
        if (tab_find(tid) != original) __atomic_add_fetch(&missing, 1, __ATOMIC_RELAXED);
    }
    mach_port_deallocate(mach_task_self(), th);
    return NULL;
}
static unsigned send_refs(void) {
    mach_port_urefs_t refs = 0;
    assert(mach_port_get_refs(mach_task_self(), original, MACH_PORT_RIGHT_SEND, &refs) == KERN_SUCCESS);
    return refs;
}
int main(void) {
    mach_port_options_t opts = { .flags = MPO_INSERT_SEND_RIGHT };
    assert(mach_port_construct(mach_task_self(), &opts, 0, &original) == KERN_SUCCESS);
    unsigned initial = send_refs();
    for (int i = 0; i < 2 * FRONT_SLOTS; ++i) {
        pthread_t t;
        assert(pthread_create(&t, NULL, worker, NULL) == 0);
        assert(!pthread_join(t, NULL));
    }
    /* Repeat with workers that can register and retire simultaneously. */
    enum { BATCH = 8 };
    pthread_t threads[BATCH];
    for (int i = 0; i < 2 * FRONT_SLOTS / BATCH; ++i) {
        for (int j = 0; j < BATCH; ++j)
            assert(!pthread_create(&threads[j], NULL, worker, NULL));
        for (int j = 0; j < BATCH; ++j)
            assert(!pthread_join(threads[j], NULL));
    }
    unsigned occupied = 0;
    for (int i = 0; i < FRONT_SLOTS; ++i) occupied += g_front_tab[i].tid != 0;
    unsigned refs = send_refs();
    printf("workers=%d occupied=%u missing=%u send_refs=%u initial=%u\n",
           4 * FRONT_SLOTS, occupied, missing, refs, initial);
    assert(mach_port_destruct(mach_task_self(), original, -1, 0) == KERN_SUCCESS);
    if (missing || occupied || refs != initial) return 1;
    puts("PASS: exception table slots and send rights released");
}
