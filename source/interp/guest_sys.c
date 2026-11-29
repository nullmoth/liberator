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
   the run stops with the call's name rather than crash somewhere after it. */
static const char *needs_translation(long n) {
    switch (n) {
    case 46: return "sigaction";
    case 184: return "sigreturn";
    }
    return 0;
}

static int trace_svc(void) {
    static int t = -1;
    if (t < 0) { const char *e = getenv("A2X_FULLGUEST_TRACE"); t = e && strchr(e, 's'); }   /* A2X_FULLGUEST_TRACE=s */
    return t;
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
        extern int a2x_guest_thread_svc(a64 *s, long num);   /* guest_thread.c: threads and the work queue */
        if (a2x_guest_thread_svc(s, num)) return;
        if (num == 244 || num == 59 || num == 380) {    /* a simulator program the guest starts runs in this host (guest_load.c) */
            extern int a2x_fg_exec_rewrite(a64 *s, long num);
            if (a2x_fg_exec_rewrite(s, num)) for (int k = 0; k < 8; k++) a[k] = s->x[k];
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
        a2x_raw_syscall(0x1000000UL | (unsigned long)(-num), a, out);
        if (trace_svc()) fprintf(stderr, "[fullguest] mach trap %ld(%#lx, %#lx, %#lx) = %#lx at pc 0x%llx\n", -num, a[0], a[1], a[2],
                                 out[0], (unsigned long long)s->pc - 4);
        s->x[0] = out[0];
        return;
    }
    if (trace_svc()) fprintf(stderr, "[fullguest] svc %ld -> at pc 0x%llx\n", num, (unsigned long long)s->pc - 4);
    int failed = a2x_raw_syscall(cls, a, out);
    if (trace_svc()) fprintf(stderr, "[fullguest] svc %ld(%#lx, %#lx, %#lx, %#lx) = %#lx%s at pc 0x%llx\n", num, a[0], a[1], a[2], a[3],
                             out[0], failed ? " (failed)" : "", (unsigned long long)s->pc - 4);
    finish(s, failed, out);
}
