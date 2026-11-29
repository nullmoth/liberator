/* guest_thread.c - FULL-GUEST MODE, step 3 (11-29): the guest's threads.
 *
 * A process registers one set of thread entry points with the kernel (bsdthread_register), and this host's own libpthread
 * did so before main. The kernel would start every new thread at those native entry points, never at the guest's, so the
 * guest's thread calls are done here instead of passed through:
 *   bsdthread_register  records the guest's thread_start / start_wqthread, its pthread size and offsets, fills what the
 *                       kernel copies out, and answers this kernel's feature bits WITHOUT kevent workqueues and workloops:
 *                       the guest's libdispatch then runs its own manager thread on plain kevent calls, which pass through,
 *                       instead of asking the kernel to start threads for it;
 *   bsdthread_create    a native thread (this host's libpthread, so its own TLS stays sound) that runs the guest's
 *                       thread_start on the guest's stack, its thread pointer set the way the kernel would set it;
 *   bsdthread_terminate frees what the guest asks, signals the joiner's semaphore, ends the native thread;
 *   workq_open / workq_kernreturn  a user-space work queue: requested threads are native threads that enter the guest's
 *                       start_wqthread on stacks made here, and a thread that returns waits to be reused.
 * The register layouts are the arm64 ones of libpthread's thread_start(self, kport, func, arg, stacksize, flags) and
 * start_wqthread(self, kport, stackaddr, keventlist, flags, nkevents). */
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <setjmp.h>
#include <time.h>
#include <unistd.h>
#include "a64i.h"

extern int __arm2x86_interp_run(unsigned long target, unsigned long *xs, unsigned char *vs);
extern __thread unsigned long a2x_guest_tsd;
extern void a2x_stop(const char *what, const char *detail);

#define CARRY (1ULL << 29)

static unsigned long g_thread_start, g_wqthread, g_pthsize = 0x4000, g_tsd_offset, g_mts_offset;
static int tr = -1;
#define T(...) do { if (tr < 0) { const char *e = getenv("A2X_FULLGUEST_TRACE"); tr = e && strchr(e, 't'); } \
                    if (tr) fprintf(stderr, "[fullguest thread] " __VA_ARGS__); } while (0)

static void ok(a64 *s, unsigned long v) { s->x[0] = v; s->nzcv &= ~CARRY; }
static void fail(a64 *s, int e) { s->x[0] = (unsigned long)e; s->nzcv |= CARRY; }

/* features as this kernel reports them to this host's libpthread, less KEVENT (0x40) and WORKLOOP (0x80) */
static int features(void) {
    static int f = -1;
    if (f < 0) {
        int (*sup)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "_pthread_workqueue_supported");
        f = sup ? sup() : 0x4000001f;
        f &= ~(0x40 | 0x80);
    }
    return f;
}

/* struct _pthread_registration_data (xnu, packed): version 0, dispatch_queue_offset 8, main_qos 16 (out), tsd_offset 24,
   return_to_kernel_offset 28, mach_thread_self_offset 32, stack_addr_hint 36 (out), mutex_default_policy 44 (out),
   joinable_offset_bits 48 */
static void do_register(a64 *s) {
    g_thread_start = s->x[0];
    g_wqthread = s->x[1];
    if (s->x[2]) g_pthsize = s->x[2];
    uint8_t *d = (uint8_t *)(uintptr_t)s->x[3];
    if (d && s->x[4] >= 40) {
        uint32_t v32;
        memcpy(&v32, d + 24, 4); g_tsd_offset = v32;
        memcpy(&v32, d + 32, 4); g_mts_offset = v32;
        uint64_t z = 0; memcpy(d + 16, &z, 8);         /* main_qos: unspecified */
        memcpy(d + 36, &z, 8);                         /* stack_addr_hint: none */
    }
    T("bsdthread_register thread_start 0x%lx wqthread 0x%lx pthsize %#lx tsd_offset %#lx -> features %#x\n",
      g_thread_start, g_wqthread, g_pthsize, g_tsd_offset, features());
    ok(s, (unsigned long)features());
}

/* ── threads ──────────────────────────────────────────────────────────────────────────────────────────────────── */
struct gthread { unsigned long entry, x[6], sp, self; };

static void *native_main(void *p) {
    struct gthread g = *(struct gthread *)p;
    free(p);
    unsigned long xs[32]; _Alignas(16) unsigned char vs[32 * 16];
    memset(xs, 0, sizeof xs); memset(vs, 0, sizeof vs);
    for (int i = 0; i < 6; i++) xs[i] = g.x[i];
    mach_port_t kport = mach_thread_self();
    xs[1] = kport;                                     /* this native thread's port is the guest thread's port */
    xs[31] = g.sp;
    a2x_guest_tsd = g.self + g_tsd_offset;             /* the kernel sets TPIDRRO to self + tsd_offset */
    if (g_mts_offset) *(unsigned long *)(uintptr_t)(a2x_guest_tsd + g_mts_offset) = kport;
    *(unsigned long *)(uintptr_t)a2x_guest_tsd = g.self;   /* tsd[0] = self, as the kernel leaves it */
    T("thread 0x%lx starts at 0x%lx sp 0x%lx\n", g.self, g.entry, g.sp);
    int r = __arm2x86_interp_run(g.entry, xs, vs);
    if (r) fprintf(stderr, "[fullguest thread] guest thread 0x%lx did not complete (reason %d)\n", g.self, r);
    return 0;
}

static int spawn(unsigned long entry, const unsigned long x[6], unsigned long sp, unsigned long self) {
    struct gthread *g = malloc(sizeof *g);
    if (!g) return ENOMEM;
    g->entry = entry; memcpy(g->x, x, sizeof g->x); g->sp = sp; g->self = self;
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 8UL << 20);          /* the interpreter's own frames; the guest uses its stack */
    pthread_t t;
    int e = pthread_create(&t, &a, native_main, g);
    pthread_attr_destroy(&a);
    if (e) free(g);
    return e;
}

#define PTHREAD_START_CUSTOM 0x01000000
/* a guest stack and pthread made here, as the kernel would make them: guard page, stack, then the pthread */
static unsigned long make_stack(unsigned long size, unsigned long *stack_top) {
    unsigned long guard = 0x4000, total = guard + size + ((g_pthsize + 0x3fff) & ~0x3fffUL);
    void *m = mmap(0, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m == MAP_FAILED) return 0;
    mprotect(m, guard, PROT_NONE);
    *stack_top = (unsigned long)m + guard + size;
    return *stack_top;                                 /* the pthread sits right above the stack */
}

/* bsdthread_create(func, func_arg, stack, pthread, flags) -> pthread */
static void do_create(a64 *s) {
    unsigned long func = s->x[0], arg = s->x[1], stack = s->x[2], pth = s->x[3], flags = s->x[4];
    unsigned long top = stack, self = pth;
    if (!(flags & PTHREAD_START_CUSTOM)) {             /* `stack` is a size; the kernel allocates */
        self = make_stack(stack ? stack : 0x80000, &top);
        if (!self) { fail(s, ENOMEM); return; }
    }
    unsigned long x[6] = { self, 0, func, arg, top - (flags & PTHREAD_START_CUSTOM ? 0 : (stack ? stack : 0x80000)), flags };
    int e = spawn(g_thread_start, x, top, self);
    T("bsdthread_create func 0x%lx arg 0x%lx stack 0x%lx pthread 0x%lx flags %#lx -> %d\n", func, arg, stack, pth, flags, e);
    if (e) fail(s, e); else ok(s, self);
}

/* bsdthread_terminate(stackaddr, freesize, kport, joinsem) */
static void do_terminate(a64 *s) {
    unsigned long stackaddr = s->x[0], freesize = s->x[1];
    mach_port_t kport = (mach_port_t)s->x[2], sem = (mach_port_t)s->x[3];
    T("bsdthread_terminate stack 0x%lx size %#lx kport %#x sem %#x\n", stackaddr, freesize, kport, sem);
    if (sem) semaphore_signal(sem);
    if (kport) mach_port_deallocate(mach_task_self(), kport);
    if (freesize) vm_deallocate(mach_task_self(), stackaddr, freesize);
    pthread_exit(0);
}

/* ── the work queue ───────────────────────────────────────────────────────────────────────────────────────────── */
#define WQOPS_THREAD_RETURN               0x004
#define WQOPS_QUEUE_NEWSPISUPP            0x010
#define WQOPS_QUEUE_REQTHREADS            0x020
#define WQOPS_QUEUE_REQTHREADS2           0x030
#define WQOPS_THREAD_KEVENT_RETURN        0x040
#define WQOPS_SET_EVENT_MANAGER_PRIORITY  0x080
#define WQOPS_THREAD_WORKLOOP_RETURN      0x100
#define WQOPS_SHOULD_NARROW               0x200
#define WQOPS_SETUP_DISPATCH              0x400
#define WQ_FLAG_THREAD_NEWSPI     0x00020000
#define WQ_FLAG_THREAD_REUSE      0x00010000
#define WQ_STACK                  (512UL << 10)

static pthread_mutex_t wq_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wq_cv = PTHREAD_COND_INITIALIZER;
static int wq_pending, wq_idle;
static unsigned long wq_prio[256]; static int wq_ph, wq_pt;     /* the priorities of pending requests, a ring */

struct wqt { unsigned long self, top, stacklow; mach_port_t kport; jmp_buf jb; };
static __thread struct wqt *wq_me;

static void wq_enter(struct wqt *w, unsigned long prio, int reuse) {
    unsigned long xs[32]; _Alignas(16) unsigned char vs[32 * 16];
    memset(xs, 0, sizeof xs); memset(vs, 0, sizeof vs);
    xs[0] = w->self; xs[1] = w->kport; xs[2] = w->stacklow; xs[3] = 0;
    xs[4] = (prio & 0xffff) | WQ_FLAG_THREAD_NEWSPI | (reuse ? WQ_FLAG_THREAD_REUSE : 0);
    xs[5] = 0;
    xs[31] = w->top;
    a2x_guest_tsd = w->self + g_tsd_offset;
    *(unsigned long *)(uintptr_t)a2x_guest_tsd = w->self;
    if (g_mts_offset) *(unsigned long *)(uintptr_t)(a2x_guest_tsd + g_mts_offset) = w->kport;
    int r = __arm2x86_interp_run(g_wqthread, xs, vs);
    if (r) fprintf(stderr, "[fullguest thread] work queue thread did not complete (reason %d)\n", r);
}

/* parks a thread that returned until another request; 0 = it waited long enough and goes */
static int wq_park(unsigned long *prio) {
    pthread_mutex_lock(&wq_mu);
    wq_idle++;
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); ts.tv_sec += 30;
    while (!wq_pending) if (pthread_cond_timedwait(&wq_cv, &wq_mu, &ts) == ETIMEDOUT) break;
    wq_idle--;
    int got = wq_pending > 0;
    if (got) { wq_pending--; *prio = wq_prio[wq_ph++ & 255]; }
    pthread_mutex_unlock(&wq_mu);
    return got;
}

/* A thread that returns to the queue comes back here by longjmp (wq_return) and enters start_wqthread again from a clean
   frame: the guest's old frames are abandoned with its stack, as the kernel abandons them, and the native stack does not
   grow with every reuse. */
static void *wq_main(void *p) {
    unsigned long prio = (unsigned long)p;
    struct wqt *w = calloc(1, sizeof *w);
    w->kport = mach_thread_self();
    w->self = make_stack(WQ_STACK, &w->top);
    w->stacklow = w->top - WQ_STACK;
    wq_me = w;
    T("work queue thread 0x%lx prio %#lx\n", w->self, prio);
    int reuse = 0;
    for (;;) {
        if (!setjmp(w->jb)) { wq_enter(w, prio, reuse); break; }    /* falls through only if the guest left its entry */
        if (!wq_park(&prio)) break;
        reuse = 1;
    }
    return 0;
}

static void wq_request(int n, unsigned long prio) {
    pthread_mutex_lock(&wq_mu);
    for (int i = 0; i < n; i++) {
        if (wq_idle > 0) {                              /* a parked thread takes it */
            wq_prio[wq_pt++ & 255] = prio; wq_pending++;
            pthread_cond_signal(&wq_cv);
        } else {
            pthread_attr_t a; pthread_attr_init(&a);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&a, 8UL << 20);
            pthread_t t;
            pthread_create(&t, &a, wq_main, (void *)prio);
            pthread_attr_destroy(&a);
        }
    }
    pthread_mutex_unlock(&wq_mu);
}

/* WQOPS_THREAD_RETURN and its kevent/workloop forms: back to wq_main, which parks the thread */
static void wq_return(void) {
    struct wqt *w = wq_me;
    if (!w) pthread_exit(0);
    longjmp(w->jb, 1);
}

/* workq_kernreturn(options, item, affinity, prio) */
static void do_kernreturn(a64 *s) {
    unsigned long op = s->x[0];
    T("workq_kernreturn op %#lx item 0x%lx n %lu prio %#lx\n", op, s->x[1], s->x[2], s->x[3]);
    switch (op) {
    case WQOPS_QUEUE_NEWSPISUPP: case WQOPS_SET_EVENT_MANAGER_PRIORITY: case WQOPS_SETUP_DISPATCH:
        ok(s, 0); return;
    case WQOPS_SHOULD_NARROW: ok(s, 0); return;
    case WQOPS_QUEUE_REQTHREADS: case WQOPS_QUEUE_REQTHREADS2:
        wq_request((int)s->x[2], s->x[3]); ok(s, 0); return;
    case WQOPS_THREAD_RETURN: case WQOPS_THREAD_KEVENT_RETURN: case WQOPS_THREAD_WORKLOOP_RETURN:
        wq_return(); return;                            /* does not return */
    }
    fprintf(stderr, "[fullguest thread] workq_kernreturn op %#lx is not emulated\n", op);
    a2x_stop("a work queue operation that is not emulated", ""); abort();
}

/* 1 = handled here (the result is in s), 0 = not a thread call */
int a2x_guest_thread_svc(a64 *s, long num) {
    switch (num) {
    case 366: do_register(s); return 1;
    case 360: do_create(s); return 1;
    case 361: do_terminate(s); return 1;
    case 367: ok(s, 0); return 1;                       /* workq_open */
    case 368: do_kernreturn(s); return 1;
    }
    return 0;
}
