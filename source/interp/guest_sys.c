/* guest_sys.c - FULL-GUEST MODE (11-29): the guest's own `svc`, performed against this machine's kernel.
 *
 * Everywhere else in this host the guest never traps: its libSystem imports are bound to the native x86 libSystem,
 * so a call to write() is a native call and `svc` meant a guest that left the rails (__arm2x86_svc stops). An iOS
 * simulator process is different: its every library, libsystem_kernel included, is arm64 and lives only in the
 * runtime's arm64 shared cache, so the guest is the whole process down to the trap. In that mode (A2X_FULLGUEST=1)
 * the trap itself is the boundary: the arm64 Darwin syscall convention is turned into the x86_64 one and the kernel,
 * the same XNU either way, does the call.
 *
 *   arm64:  svc #0x80, x16 = number (> 0 BSD, < 0 Mach trap, 0 = indirect: number in x0), arguments x0..x7,
 *           result x0 (x1 for the second word), carry set on failure with the errno in x0.
 *   x86_64: syscall, rax = class | number (0x2000000 BSD, 0x1000000 Mach), arguments rdi rsi rdx r10 r8 r9 and
 *           the stack, result rax rdx, carry set on failure.
 * Argument layouts agree: both are LP64 and the kernel structures are shared. What does not carry over is anything
 * that names arm64 machine state (a thread's entry pc and stack, a signal handler, a thread-state flavor) or the
 * arm64-only platform call (x16 = 0x80000000, code in x3: caches and the thread pointer). The platform call is
 * done here; the calls that start threads or deliver signals stop with their names until they are built. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <mach/mach_time.h>
#include "a64i.h"

extern int a2x_raw_syscall(unsigned long num, const unsigned long a[8], unsigned long out[2]);
extern unsigned a64_code_gen;          /* a64_util.c: the decode caches start a new epoch when it moves */
extern void a2x_stop(const char *what, const char *detail);

#define CARRY (1ULL << 29)

int a2x_fullguest = -1;                 /* -1 = not read yet */
__thread unsigned long a2x_guest_tsd;   /* this thread's TPIDRRO_EL0 as the guest set it (platform call 2) */

int a2x_fullguest_on(void) {
    if (a2x_fullguest < 0) { const char *e = getenv("A2X_FULLGUEST"); a2x_fullguest = e && e[0] == '1'; }
    return a2x_fullguest;
}

/* BSD calls that hand the kernel an arm64 pc or arm64 machine state. Passed through, the kernel would start an x86
   thread at an arm64 address or deliver a signal into one; each needs its own translation, and until it has one
   the run stops with the call's name rather than crash somewhere after it. sigaction has one (below); sigreturn only
   comes from the guest's own _sigtramp, which this host never enters. */
static const char *needs_translation(long n) {
    switch (n) {
    case 184: return "sigreturn";
    }
    return 0;
}

/* ── signals ───────────────────────────────────────────────────────────────────────────────────────────────────────
   The guest's libc hands sigaction its own arm64 _sigtramp, which the kernel would enter natively. So the guest's action
   is recorded here and the kernel is given this host's handler instead (fg_signal), which runs the guest's handler in the
   interpreter, below the interrupted guest frame when there is one. SIG_DFL and SIG_IGN pass through. The signals the
   host's own fault handling lives on (SEGV, BUS, ILL, TRAP, ABRT) stay the host's: a guest action for one is recorded
   and reported back, not installed. The guest's struct __sigaction is { handler, tramp, mask (u32), flags }; the old
   action comes back as struct sigaction { handler, mask, flags }. */
#include <errno.h>
#include <signal.h>
#include <pthread.h>

static void finish(a64 *s, int failed, const unsigned long out[2]);

struct gsa { unsigned long handler; uint32_t mask; int flags, set; };
static struct gsa g_sa[NSIG];
static pthread_mutex_t g_sa_mu = PTHREAD_MUTEX_INITIALIZER;
unsigned long a2x_guest_main_tsd;       /* guest_load.c: for a signal taken on a thread that never ran the guest */

static int host_owned(int sig) {
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGTRAP || sig == SIGABRT;
}

extern int __arm2x86_interp_run(unsigned long target, unsigned long *xs, unsigned char *vs);
extern __thread const a64 *a64_cur_state;

static void fg_signal(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    struct gsa a;
    pthread_mutex_lock(&g_sa_mu);
    a = g_sa[sig];
    if (a.flags & SA_RESETHAND) { g_sa[sig].handler = 0; g_sa[sig].flags = 0; }
    pthread_mutex_unlock(&g_sa_mu);
    if (a.handler <= 1) return;
    static __thread unsigned char *alt;            /* a guest stack for a thread with no guest frame to go below */
    const a64 *cur = a64_cur_state;
    unsigned long sp;
    if (cur && cur->sp) sp = (cur->sp - 0x400) & ~15UL;   /* past the interrupted frame's red zone */
    else {
        if (!alt && !(alt = malloc(256 << 10))) return;
        sp = ((unsigned long)alt + (256 << 10)) & ~15UL;
    }
    /* an arm64 ucontext: uc_mcsize at 40, uc_mcontext at 48; the mcontext is __es (16), __ss (x0-x28, fp, lr, sp, pc, cpsr) */
    _Alignas(16) unsigned char guc[64 + 1024];
    memset(guc, 0, sizeof guc);
    unsigned char *mc = guc + 64;
    unsigned long mcsize = 16 + 272 + 528, mcp = (unsigned long)mc;
    memcpy(guc + 40, &mcsize, 8); memcpy(guc + 48, &mcp, 8);
    if (cur) {
        memcpy(mc + 16, cur->x, 31 * 8);
        memcpy(mc + 16 + 31 * 8, &cur->sp, 8);
        memcpy(mc + 16 + 32 * 8, &cur->pc, 8);
        uint32_t cpsr = (uint32_t)cur->nzcv; memcpy(mc + 16 + 33 * 8, &cpsr, 4);
    }
    unsigned long xs[32]; _Alignas(16) unsigned char vs[32 * 16];
    memset(xs, 0, sizeof xs); memset(vs, 0, sizeof vs);
    xs[0] = (unsigned long)sig; xs[1] = (unsigned long)si; xs[2] = (unsigned long)guc; xs[31] = sp;
    unsigned long tsd_was = a2x_guest_tsd;
    if (!a2x_guest_tsd) a2x_guest_tsd = a2x_guest_main_tsd;
    __arm2x86_interp_run(a.handler, xs, vs);
    a2x_guest_tsd = tsd_was;
}

static void fg_sigaction(a64 *s) {
    int sig = (int)s->x[0];
    const unsigned char *act = (const unsigned char *)(uintptr_t)s->x[1];
    unsigned char *oact = (unsigned char *)(uintptr_t)s->x[2];
    unsigned long out[2] = { 0, 0 };
    if (sig <= 0 || sig >= NSIG) { out[0] = EINVAL; finish(s, 1, out); return; }
    pthread_mutex_lock(&g_sa_mu);
    struct gsa old = g_sa[sig];
    if (!old.set) {                                 /* never set by the guest: what the kernel has, a host handler as SIG_DFL */
        struct sigaction k;
        if (!sigaction(sig, 0, &k)) {
            old.handler = (k.sa_handler == SIG_IGN) ? 1 : 0;
            old.mask = (uint32_t)k.sa_mask; old.flags = k.sa_flags;
            if (k.sa_flags & SA_SIGINFO && k.sa_sigaction) old.handler = 0;
        }
    }
    int failed = 0;
    if (act) {
        struct gsa n = { 0 };
        memcpy(&n.handler, act, 8); memcpy(&n.mask, act + 16, 4); memcpy(&n.flags, act + 20, 4);
        n.set = 1;
        if (sig == SIGKILL || sig == SIGSTOP) failed = EINVAL;
        else if (!host_owned(sig)) {
            struct sigaction k;
            memset(&k, 0, sizeof k);
            k.sa_mask = (sigset_t)n.mask;
            if (n.handler <= 1) {
                k.sa_handler = n.handler ? SIG_IGN : SIG_DFL;
                k.sa_flags = n.flags & ~SA_ONSTACK;
            } else {
                k.sa_sigaction = fg_signal;
                k.sa_flags = SA_SIGINFO | (n.flags & (SA_RESTART | SA_NODEFER | SA_RESETHAND | SA_NOCLDSTOP | SA_NOCLDWAIT));
            }
            if (sigaction(sig, &k, 0)) failed = errno;
        }
        if (!failed) g_sa[sig] = n;
    }
    pthread_mutex_unlock(&g_sa_mu);
    if (failed) { out[0] = (unsigned long)failed; finish(s, 1, out); return; }
    if (oact) { memcpy(oact, &old.handler, 8); memcpy(oact + 8, &old.mask, 4); memcpy(oact + 12, &old.flags, 4); }
    finish(s, 0, out);
}

/* ARM2X86_FG_ECHO_STDERR=1: what the guest writes to fd 2 is copied here too (with OS_ACTIVITY_DT_MODE in the guest's
   environment, guest_load.c, that includes its os_log messages); a daemon's fd 2 is /dev/null */
static int echo_stderr(void) {
    static int e = -1;
    if (e < 0) { const char *v = getenv("ARM2X86_FG_ECHO_STDERR"); e = v && v[0] == '1'; }
    return e;
}

static int trace_svc(void) {
    static int t = -1;
    if (t < 0) { const char *e = getenv("A2X_FULLGUEST_TRACE"); t = e && strchr(e, 's'); }   /* A2X_FULLGUEST_TRACE=s */
    return t;
}

/* This host's own log. A simulator daemon points its stdio at /dev/null first thing (launchd_sim does), which would
   silence the host's stderr with it, so with A2X_FG_LOG=<path> (a "%d" in it becomes the pid) the host writes to that
   file through a descriptor of its own, high up and close-on-exec, and the guest's close of it is not passed on. */
int a2x_fg_logfd = -1;

void a2x_fg_open_log(const char *pattern) {
    char path[1024];
    const char *pc = strstr(pattern, "%d");
    if (pc) snprintf(path, sizeof path, "%.*s%d%s", (int)(pc - pattern), pattern, (int)getpid(), pc + 2);
    else snprintf(path, sizeof path, "%s", pattern);
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return;
    int hi = fcntl(fd, F_DUPFD_CLOEXEC, 240);
    close(fd);
    FILE *f = hi >= 0 ? fdopen(hi, "a") : 0;
    if (!f) return;
    setvbuf(f, 0, _IONBF, 0);
    a2x_fg_logfd = hi;
    stderr = f;
    extern void a2x_set_errfd(int fd);   /* host.c: the crash report's descriptor */
    a2x_set_errfd(hi);
}

static void finish(a64 *s, int failed, const unsigned long out[2]) {
    s->x[0] = out[0];
    s->x[1] = out[1];
    if (failed) s->nzcv |= CARRY; else s->nzcv &= ~CARRY;
}

void a2x_guest_svc(a64 *s) {
    /* the kernel reads the number as a 32-bit int: `mov w16, #-3` leaves x16 = 0xfffffffd, which is trap -3 */
    long num = (long)(int32_t)(uint32_t)s->x[16];
    const unsigned long *args = s->x;
    unsigned long out[2] = { 0, 0 };

    if (num == (long)0x80000000) {                       /* the arm64 platform call */
        switch (s->x[3]) {
        case 0: __atomic_add_fetch(&a64_code_gen, 1, __ATOMIC_RELEASE); out[0] = 0; finish(s, 0, out); return;      /* sys_icache_invalidate */
        case 1: out[0] = 0; finish(s, 0, out); return;                          /* sys_dcache_flush: coherent */
        case 2: a2x_guest_tsd = s->x[0]; s->tsd = s->x[0]; out[0] = 0; finish(s, 0, out); return;
        case 3: out[0] = s->tsd; finish(s, 0, out); return;
        }
        fprintf(stderr, "[fullguest] platform call %llu at pc 0x%llx is not known\n",
                (unsigned long long)s->x[3], (unsigned long long)s->pc - 4);
        a2x_stop("an unknown arm64 platform call", ""); abort();
    }

    unsigned long a[8];
    unsigned long cls;
    if (num == 0) {                                      /* syscall(number, ...): the number rides in x0 */
        num = (long)args[0];
        for (int k = 0; k < 7; k++) a[k] = args[k + 1];
        a[7] = 0;
    } else {
        for (int k = 0; k < 8; k++) a[k] = args[k];
    }
    if (num > 0) {
        if ((num == 6 || num == 399) && a2x_fg_logfd >= 0 && (long)a[0] == a2x_fg_logfd) {   /* close: the host's log stays */
            out[0] = 0; finish(s, 0, out); return;
        }
        extern int a2x_guest_thread_svc(a64 *s, long num);   /* guest_thread.c: threads and the work queue */
        if (a2x_guest_thread_svc(s, num)) return;
        if (num == 244 || num == 59 || num == 380) {    /* a simulator program the guest starts runs in this host (guest_load.c) */
            extern int a2x_fg_exec_rewrite(a64 *s, long num);
            if (a2x_fg_exec_rewrite(s, num)) for (int k = 0; k < 8; k++) a[k] = s->x[k];
        }
        if (num == 46) { fg_sigaction(s); return; }
        if ((num == 4 || num == 397) && a[0] == 2 && echo_stderr()) {   /* debugging: the guest's stderr into this log */
            fprintf(stderr, "[guest stderr] %.*s%s", (int)(a[2] > 2000 ? 2000 : a[2]), (const char *)(uintptr_t)a[1],
                    a[2] && ((const char *)(uintptr_t)a[1])[a[2] - 1] == '\n' ? "" : "\n");
        }
        if (num == 520 || num == 521) {             /* terminate/abort_with_payload: the guest's own last words */
            const char *why = (const char *)(uintptr_t)a[4];
            fprintf(stderr, "[fullguest] %s namespace %lu code %#lx: %s\n", num == 521 ? "abort_with_payload" : "terminate_with_payload",
                    a[0], a[1], why ? why : "(no reason)");
        }
        const char *why = needs_translation(num);
        if (why) {
            fprintf(stderr, "[fullguest] %s (BSD %ld) at pc 0x%llx needs arm64 state translated, which is not built yet\n",
                    why, num, (unsigned long long)s->pc - 4);
            a2x_stop("a system call that carries arm64 machine state", why); abort();
        }
        cls = 0x2000000UL | (unsigned long)num;
    } else if (num == -3 || num == -4) {
        /* arm64's own fast traps, which x86 XNU does not have (SIGSYS): mach_absolute_time and mach_continuous_time, in
           the units this kernel's mach_timebase_info gives the guest */
        s->x[0] = num == -3 ? mach_absolute_time() : mach_continuous_time();
        return;
    } else {
        /* a Mach trap returns its kern_return_t in rax and leaves the carry meaningless: flags untouched */
        if (trace_svc() && num == -47 && a[0] && ((a[4] >> 32) == 3410 || (a[4] >> 32) == 3403)) {
            const uint32_t *w = (const uint32_t *)(uintptr_t)a[0];   /* the request, before the reply overwrites it */
            fprintf(stderr, "[fullguest]   request %lu:", a[4] >> 32);
            for (int k = 0; k < 14; k++) fprintf(stderr, " %08x", w[k]);
            fprintf(stderr, "\n");
        }
        a2x_raw_syscall(0x1000000UL | (unsigned long)(-num), a, out);
        if (trace_svc() && num == -47) {                 /* mach_msg2: x3 = remote | local << 32, x4 = voucher | id << 32 */
            fprintf(stderr, "[fullguest] mach_msg2 options %#lx id %lu to %#lx (reply %#lx) = %#lx at pc 0x%llx\n", a[1],
                    a[4] >> 32, a[3] & 0xffffffffUL, a[3] >> 32, out[0], (unsigned long long)s->pc - 4);
        }
        else if (trace_svc()) fprintf(stderr, "[fullguest] mach trap %ld(%#lx, %#lx, %#lx) = %#lx at pc 0x%llx\n", -num, a[0], a[1], a[2],
                                 out[0], (unsigned long long)s->pc - 4);
        s->x[0] = out[0];
        return;
    }
    if (trace_svc()) fprintf(stderr, "[fullguest] svc %ld(%#lx, %#lx, %#lx) -> at pc 0x%llx\n", num, a[0], a[1], a[2],
                             (unsigned long long)s->pc - 4);
    int failed = a2x_raw_syscall(cls, a, out);
    if ((failed && out[0] == 35) || ((num == 515 || num == 544) && (long)out[0] == -35)) {   /* EDEADLK, from anything */
        unsigned long tsd3 = s->tsd ? *(const unsigned long *)(uintptr_t)(s->tsd + 0x18) : 0, self = 0;
        __asm__ volatile("movq %%gs:0x18, %0" : "=r"(self));
        fprintf(stderr, "[fullguest] svc %ld(%#lx, %#lx, %#lx, %#lx, %#lx) EDEADLK: word %#x, guest TSD port %#lx, this thread's port %#lx, "
                "tsd %#lx at pc 0x%llx\n", num, a[0], a[1], a[2], a[3], a[4], a[1] > 0x10000 ? *(const unsigned *)(uintptr_t)a[1] : 0, tsd3, self,
                (unsigned long)s->tsd, (unsigned long long)s->pc - 4);
    }
    if (failed && num == 478)                       /* bsdthread_ctl(cmd, arg1, arg2, arg3): libdispatch stops on EINVAL */
        fprintf(stderr, "[fullguest] bsdthread_ctl(%#lx, %#lx, %#lx, %#lx) failed: %lu at pc 0x%llx\n", a[0], a[1], a[2], a[3],
                out[0], (unsigned long long)s->pc - 4);
    if (trace_svc()) fprintf(stderr, "[fullguest] svc %ld(%#lx, %#lx, %#lx, %#lx) = %#lx%s at pc 0x%llx\n", num, a[0], a[1], a[2], a[3],
                             out[0], failed ? " (failed)" : "", (unsigned long long)s->pc - 4);
    finish(s, failed, out);
}
