/* guest_thread.c - FULL-GUEST MODE, step 3 (11-29): the guest's threads.
 *
 * A process registers one set of thread entry points with the kernel (bsdthread_register), and this host's own libpthread
 * did so before main. The kernel would start every new thread at those native entry points, never at the guest's, so the
 * guest's thread calls are done here instead of passed through:
 *   bsdthread_register  records the guest's thread_start / start_wqthread, its pthread size and offsets, fills what the
 *                       kernel copies out, and answers this kernel's feature bits. iOS 27's libdispatch will not start
 *                       without kevent work queues ("Missing Kevent WORKQ support"), and its kevent_id calls make workloop
 *                       threads, so both are the kernel's own: this host's libpthread is given kevent and workloop
 *                       functions (kq_thread, kq_workloop) that run the guest's start_wqthread with the kernel's event
 *                       list, and the guest's kevent registrations pass through;
 *   bsdthread_create    a native thread (this host's libpthread, so its own TLS stays sound) that runs the guest's
 *                       thread_start on the guest's stack, its thread pointer set the way the kernel would set it;
 *   bsdthread_terminate frees what the guest asks, signals the joiner's semaphore, ends the native thread;
 *   workq_open / workq_kernreturn  a user-space work queue: requested threads are native threads that enter the guest's
 *                       start_wqthread on stacks made here, and a thread that returns waits to be reused; a kevent thread's
 *                       return hands its events back to the kernel through this host's libpthread.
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

static int kq_init(void);

/* features as this kernel reports them to this host's libpthread, less KEVENT (0x40) and WORKLOOP (0x80) unless this host's
   libpthread took the kevent and workloop functions (kq_init) */
static int features(void) {
    static int f = -1;
    if (f < 0) {
        int (*sup)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "_pthread_workqueue_supported");
        f = sup ? sup() : 0x4000001f;
        if (!kq_init()) f &= ~(0x40 | 0x80);
    }
    return f;
}

/* struct _pthread_registration_data (xnu, packed): version 0, dispatch_queue_offset 8, main_qos 16 (out), tsd_offset 24,
   return_to_kernel_offset 28, mach_thread_self_offset 32, stack_addr_hint 36 (out), mutex_default_policy 44 (out),
   joinable_offset_bits 48. tsd_offset is from the pthread (0xe0), mach_thread_self_offset from the TSD (0x18: the slot
   _pthread_start reads back at pthread + 0xf8). */
static void do_register(a64 *s) {
    g_thread_start = s->x[0];
    g_wqthread = s->x[1];
    if (s->x[2]) g_pthsize = s->x[2];
    uint8_t *d = (uint8_t *)(uintptr_t)s->x[3];
    if (d && s->x[4] >= 40) {
        uint32_t v32;
        memcpy(&v32, d + 24, 4); g_tsd_offset = v32;
        memcpy(&v32, d + 32, 4); g_mts_offset = v32;
        /* main_qos: the QoS this host's kernel gave the real main thread, or LEGACY (default) where it gave none, as
           xnu imposes; as a pthread_priority_t, one bit per class from bit 8, relative priority 0 (0xff). It was left
           unspecified, so the guest's qos_class_main() was 0 and BoardServices stopped liveactivitiesd on "unknown
           qos=0". */
        qos_class_t q = qos_class_main();
        unsigned tq = q == QOS_CLASS_USER_INTERACTIVE ? 6 : q == QOS_CLASS_USER_INITIATED ? 5 : q == QOS_CLASS_UTILITY ? 3 :
                      q == QOS_CLASS_BACKGROUND ? 2 : q == 0x05 /* maintenance */ ? 1 : 4;
        uint64_t mq = (1ull << (8 + tq - 1)) | 0xff, z = 0;
        memcpy(d + 16, &mq, 8);
        memcpy(d + 36, &z, 8);                         /* stack_addr_hint: none */
    }
    T("bsdthread_register thread_start 0x%lx wqthread 0x%lx pthsize %#lx tsd_offset %#lx -> features %#x\n",
      g_thread_start, g_wqthread, g_pthsize, g_tsd_offset, features());
    ok(s, (unsigned long)features());
}

/* ── threads ──────────────────────────────────────────────────────────────────────────────────────────────────── */
struct gthread { unsigned long entry, x[6], sp, self; };

/* A guest thread the interpreter cannot carry on (an instruction it does not implement): the process dies, as arm64
   kills it (SIGILL). Carrying on as though the thread's work were done left libdispatch's per-thread state behind for
   the kernel thread's next use ("BUG IN LIBDISPATCH: Lingering DISPATCH_WLH_ANON", SpringBoard, 11-29). */
static void thread_stopped(const char *what, unsigned long self, int r) {
    char d[96];
    snprintf(d, sizeof d, "%s 0x%lx, reason %d", what, self, r);
    a2x_stop("a guest thread the interpreter could not carry on", d);
    abort();
}

extern void a2x_altstack(void);   /* host.c: this thread's signal stack */
static void *native_main(void *p) {
    a2x_altstack();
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
    if (r) thread_stopped("guest thread", g.self, r);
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
    if (e) { free(g); return e; }
    /* The new thread's port in its pthread before the creator goes on, as the kernel's bsdthread_create writes it (at the
       mach_thread_self_offset libpthread registered): written only once the thread ran, pthread_mach_thread_np() of a
       just-created thread was 0, and a pthread_dependency on it ended in EOWNERDEAD ("Waiting on orphaned dependency":
       CoreMotion's hinge angle, backboardd, SpringBoard, 11-29). It is the same name the thread's mach_thread_self() gives. */
    if (g_mts_offset) *(unsigned long *)(uintptr_t)(self + g_tsd_offset + g_mts_offset) = pthread_mach_thread_np(t);
    return 0;
}

#define PTHREAD_START_CUSTOM 0x01000000
#define PTHREAD_START_TSD_BASE_SET 0x10000000          /* _pthread_start insists, as start_wqthread does (TSD_BASE_SET) */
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
    unsigned long x[6] = { self, 0, func, arg, top - (flags & PTHREAD_START_CUSTOM ? 0 : (stack ? stack : 0x80000)),
                           flags | PTHREAD_START_TSD_BASE_SET };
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
/* start_wqthread's flags, as arm64 libpthread's _pthread_wqthread tests them (macOS 27.2): REUSE skips the pthread's setup,
   PRIO_QOS says the low byte is a thread QoS class, OVERCOMMIT and EVENT_MANAGER become priority bits, and TSD_BASE_SET
   must be there ("thread_set_tsd_base() wasn't called by the kernel"): the thread pointer is set before the guest runs */
#define WQ_FLAG_THREAD_PRIO_QOS       0x00004000
#define WQ_FLAG_THREAD_OVERCOMMIT     0x00010000
#define WQ_FLAG_THREAD_REUSE          0x00020000
#define WQ_FLAG_THREAD_NEWSPI         0x00040000
#define WQ_FLAG_THREAD_KEVENT         0x00080000
#define WQ_FLAG_THREAD_EVENT_MANAGER  0x00100000
#define WQ_FLAG_THREAD_TSD_BASE_SET   0x00200000
#define WQ_FLAG_THREAD_WORKLOOP       0x00400000
#define WQ_FLAG_THREAD_OUTSIDEQOS     0x00800000
#define WQ_FLAG_THREAD_COOPERATIVE    0x01000000
#define WQ_STACK                  (512UL << 10)

/* a pthread_priority_t (REQTHREADS' argument, the TSD's QoS slot) as start_wqthread's flags: the QoS class is the bit set in
   0x3f00 (class 1 at 0x100), overcommit is bit 31, the event manager bit 25, the cooperative pool bit 27 */
static unsigned long wq_flags_of(unsigned long pp) {
    if (pp & 0x02000000UL) return WQ_FLAG_THREAD_EVENT_MANAGER;
    unsigned q = (unsigned)(pp >> 8) & 0x3f;
    unsigned long f = WQ_FLAG_THREAD_PRIO_QOS | (q ? (unsigned long)__builtin_ctz(q) + 1 : 4);
    if (pp & 0x80000000UL) f |= WQ_FLAG_THREAD_OVERCOMMIT;
    if (pp & 0x08000000UL) f |= WQ_FLAG_THREAD_COOPERATIVE;
    return f;
}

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
    xs[4] = wq_flags_of(prio) | WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_TSD_BASE_SET | (reuse ? WQ_FLAG_THREAD_REUSE : 0);
    xs[5] = 0;
    xs[31] = w->top;
    a2x_guest_tsd = w->self + g_tsd_offset;
    *(unsigned long *)(uintptr_t)a2x_guest_tsd = w->self;
    if (g_mts_offset) *(unsigned long *)(uintptr_t)(a2x_guest_tsd + g_mts_offset) = w->kport;
    int r = __arm2x86_interp_run(g_wqthread, xs, vs);
    if (r) thread_stopped("work queue thread", w->self, r);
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
    a2x_altstack();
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

/* ── work queue threads: the kernel's ──────────────────────────────────────────────────────────────────────────────
   The kernel starts the guest's work queue threads at this host's start_wqthread, and this host's libpthread calls
   kq_queue(priority) on one for plain work, kq_thread(&events, &n) for kevents, kq_workloop(&id, &events, &n) for a
   workloop. Each runs the guest's start_wqthread on a guest stack made for the thread, with the same events; the guest
   returns with WQOPS_THREAD_RETURN or, with its own list, _KEVENT_RETURN / _WORKLOOP_RETURN, which come back here
   (wq_return) and go to the kernel as this host's libpthread returns. The kevent structs are the kernel's, the same on
   both sides, and a workloop's id sits just below its event list for both libpthreads alike. Being the kernel's own
   threads, the guest's QoS changes on them (bsdthread_ctl) are accepted: on the user-space queue above, libdispatch's
   _pthread_set_properties_self got EINVAL and stopped (backboardd, 11-29). That queue remains for a kernel that will not
   take this host's functions. */
struct kqt { unsigned long self, top, stacklow; mach_port_t kport; jmp_buf jb; void *out; int nout, in_guest; };
static __thread struct kqt *kq_me;

static void kq_run(void **events, int *nevents, unsigned long kind, unsigned long given) {
    a2x_altstack();
    struct kqt *k = kq_me;
    int reuse = 1;
    if (!k) {
        k = calloc(1, sizeof *k);
        if (!k || !(k->self = make_stack(WQ_STACK, &k->top))) { if (nevents) *nevents = 0; return; }
        k->kport = mach_thread_self();
        k->stacklow = k->top - WQ_STACK;
        kq_me = k; reuse = 0;
    }
    /* What the kernel's flags said, as this host's libpthread kept it: the priority in TSD slot 4, and for a thread outside
       QoS (a workloop with its own scheduling) a byte at pthread + 0xa4 (_pthread_wqthread, macOS 27.2 x86_64). The guest
       must hear OUTSIDEQOS too: told a plain QoS instead, its libdispatch set the thread's QoS and the kernel refused a
       bound workloop thread (EINVAL, "_pthread_set_properties_self failed", backboardd). */
    unsigned long pp, hself;
    __asm__ volatile("movq %%gs:0x20, %0" : "=r"(pp));
    /* A plain thread's priority as this host's libpthread passed it, flags and all: slot 4 keeps it without them, and a
       thread of the cooperative pool came to the guest as an ordinary one, found no ordinary work and went back, so
       Swift's tasks (the cooperative queues) never ran (11-29: every async function waited forever). */
    if (given) pp = given;
    __asm__ volatile("movq %%gs:0, %0" : "=r"(hself));
    int outside = *(volatile unsigned char *)(uintptr_t)(hself + 0xa4) == 1;
    unsigned long xs[32]; _Alignas(16) unsigned char vs[32 * 16];
    memset(xs, 0, sizeof xs); memset(vs, 0, sizeof vs);
    xs[0] = k->self; xs[1] = k->kport; xs[2] = k->stacklow; xs[3] = events ? (unsigned long)*events : 0;
    xs[4] = (outside ? WQ_FLAG_THREAD_OUTSIDEQOS : wq_flags_of(pp)) | kind | WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_TSD_BASE_SET |
            (reuse ? WQ_FLAG_THREAD_REUSE : 0);
    xs[5] = nevents ? (unsigned long)(long)*nevents : 0;
    xs[31] = k->top;
    a2x_guest_tsd = k->self + g_tsd_offset;
    *(unsigned long *)(uintptr_t)a2x_guest_tsd = k->self;
    if (g_mts_offset) *(unsigned long *)(uintptr_t)(a2x_guest_tsd + g_mts_offset) = k->kport;
    T("work queue thread 0x%lx: %d events, priority %#lx, flags %#lx\n", k->self, nevents ? *nevents : 0, pp, xs[4]);
    if (setjmp(k->jb)) {                           /* the guest's WQOPS_THREAD_RETURN and its kevent/workloop forms */
        k->in_guest = 0;
        if (events) { *events = k->out; *nevents = k->nout; }
        return;
    }
    k->in_guest = 1;
    int r = __arm2x86_interp_run(g_wqthread, xs, vs);
    k->in_guest = 0;
    thread_stopped("kernel work queue thread", k->self, r);
}

static void kq_queue(unsigned long pp) { kq_run(0, 0, 0, pp); }
static void kq_thread(void **events, int *nevents) { kq_run(events, nevents, WQ_FLAG_THREAD_KEVENT, 0); }
static void kq_workloop(uint64_t *id, void **events, int *nevents) {
    (void)id;                                      /* the guest finds it below the list, where the kernel put it */
    kq_run(events, nevents, WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_WORKLOOP, 0);
}

/* 1 = this host's libpthread now calls kq_queue, kq_thread and kq_workloop for the kernel's work queue threads */
typedef int (*wl_init_t)(void (*)(unsigned long), void (*)(void **, int *), void (*)(uint64_t *, void **, int *), int, int);
static int kq_init(void) {
    static int ok_ = -1;
    if (ok_ < 0) {
        wl_init_t init = (wl_init_t)dlsym(RTLD_DEFAULT, "_pthread_workqueue_init_with_workloop");
        int e = init ? init(kq_queue, kq_thread, kq_workloop, 0, 0) : ENOSYS;
        ok_ = e == 0;
        if (e) fprintf(stderr, "[fullguest thread] this host's work queue would not take the kevent function (%d): no kevent work queues\n", e);
    }
    return ok_;
}

/* WQOPS_THREAD_RETURN and its kevent/workloop forms: back to wq_main, which parks the thread, or to kq_thread with the
   events the guest returns */
static void wq_return(void *events, int n) {
    struct kqt *k = kq_me;
    if (k && k->in_guest) { k->out = events; k->nout = n; longjmp(k->jb, 1); }
    struct wqt *w = wq_me;
    if (!w) pthread_exit(0);
    longjmp(w->jb, 1);
}

/* workq_kernreturn(options, item, affinity, prio) */
static void do_kernreturn(a64 *s) {
    unsigned long op = s->x[0];
    T("workq_kernreturn op %#lx item 0x%lx n %lu prio %#lx\n", op, s->x[1], s->x[2], s->x[3]);
    switch (op) {
    case WQOPS_QUEUE_NEWSPISUPP: case WQOPS_SETUP_DISPATCH:
        ok(s, 0); return;                               /* this host's libpthread set the queue up */
    case WQOPS_QUEUE_REQTHREADS: case WQOPS_QUEUE_REQTHREADS2: case WQOPS_SHOULD_NARROW: case WQOPS_SET_EVENT_MANAGER_PRIORITY:
        if (kq_init()) {                                /* the kernel's queue: its threads come to kq_queue */
            extern int a2x_raw_syscall(unsigned long num, const unsigned long a[8], unsigned long out[2]);
            unsigned long a[8] = { s->x[0], s->x[1], s->x[2], s->x[3], 0, 0, 0, 0 }, out[2] = { 0, 0 };
            if (a2x_raw_syscall(0x2000000UL | 368, a, out)) fail(s, (int)out[0]); else ok(s, out[0]);
            return;
        }
        if (op == WQOPS_SHOULD_NARROW || op == WQOPS_SET_EVENT_MANAGER_PRIORITY) { ok(s, 0); return; }
        wq_request((int)s->x[2], s->x[3]); ok(s, 0); return;
    case WQOPS_THREAD_RETURN:
        wq_return(0, 0); return;                        /* does not return */
    case WQOPS_THREAD_KEVENT_RETURN: case WQOPS_THREAD_WORKLOOP_RETURN:
        wq_return((void *)(uintptr_t)s->x[1], (int)s->x[2]); return;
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
