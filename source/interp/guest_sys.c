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
#include <sys/time.h>
#include <os/lock.h>
#include <mach/mach_time.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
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
    extern int a2x_prof_on;                     /* guest_load.c: A2X_PROF's ticks */
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGTRAP || sig == SIGABRT || (sig == SIGPROF && a2x_prof_on);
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

/* ARM2X86_FG_ECHO_STDERR=1 (or =<part of a program's path>[,<another>...], or =@<file holding that>): what the
   guest writes to fd 2 is copied here too (with OS_ACTIVITY_DT_MODE in the guest's environment, guest_load.c, that
   includes its os_log messages); a daemon's fd 2 is /dev/null */
int a2x_fg_echo;   /* set by guest_load.c, which knows the program */
static int echo_stderr(void) { return a2x_fg_echo; }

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

/* ── process identity ─────────────────────────────────────────────────────────────────────────────────────────────
   To the kernel every guest is this host, and iOS asks the kernel who a process is: Foundation's main bundle came out as
   this host's folder (proc_pidpath), so SpringBoard read no BSServiceDomains from its Info.plist and stopped, and
   processName was "a2xhost-fg". Each guest publishes its program in /tmp/a2x-fg/<pid> (with the process's start time, so
   a reused pid is not believed), and the answers of proc_info (path, bsdinfo, short bsdinfo) and sysctl (KERN_PROC,
   KERN_PROCARGS2) are corrected for any pid found there. */
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/mman.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <mach-o/loader.h>
#include <libproc.h>
static char g_fg_path[1024];

static int real_start(int pid, uint64_t *sec, uint64_t *usec) {
    struct proc_bsdinfo bi;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) return 0;
    *sec = bi.pbi_start_tvsec; *usec = bi.pbi_start_tvusec;
    return 1;
}

void a2x_fg_identity(const char *path) {
    snprintf(g_fg_path, sizeof g_fg_path, "%s", path);
    uint64_t sec, usec;
    if (!real_start(getpid(), &sec, &usec)) return;
    mkdir("/tmp/a2x-fg", 01777); chmod("/tmp/a2x-fg", 01777);
    char fn[64]; snprintf(fn, sizeof fn, "/tmp/a2x-fg/%d", (int)getpid());
    FILE *f = fopen(fn, "w");
    if (f) { fprintf(f, "%s\n%llu %llu\n", path, (unsigned long long)sec, (unsigned long long)usec); fclose(f); }
}

/* the guest program of pid, if it is one of ours */
static int fg_path_of(int pid, char *out, size_t n) {
    if (pid == getpid() || pid == 0) { if (!g_fg_path[0]) return 0; snprintf(out, n, "%s", g_fg_path); return 1; }
    char fn[64], line[1100]; snprintf(fn, sizeof fn, "/tmp/a2x-fg/%d", pid);
    FILE *f = fopen(fn, "r");
    if (!f) return 0;
    unsigned long long sec = 0, usec = 0;
    int ok = fgets(line, sizeof line, f) && fscanf(f, "%llu %llu", &sec, &usec) == 2;
    fclose(f);
    if (!ok) return 0;
    line[strcspn(line, "\n")] = 0;
    uint64_t rs, ru;
    if (!real_start(pid, &rs, &ru) || rs != sec || ru != usec) return 0;
    snprintf(out, n, "%s", line);
    return 1;
}

static void put_name(char *dst, size_t n, const char *path) {   /* a NUL-padded name field: the program's own name */
    const char *b = strrchr(path, '/'); b = b ? b + 1 : path;
    memset(dst, 0, n);
    strncpy(dst, b, n);
}

/* after a successful proc_info or sysctl: the identity of our guests as theirs. pre = what the call was given. */
static void fix_identity(long num, const unsigned long a[8], unsigned long cap) {
    char path[1100];
    /* proc_info(PROC_INFO_CALL_PIDINFO, pid, flavor, arg, buf, size), and proc_info_extended_id(callnum, pid, flavor,
       flags, ext_id, arg, buf, size), which libproc's *_audittoken calls use (proc_pidpath_audittoken answered this
       host's path for every guest) */
    if ((num == 336 && a[0] == 2 && a[4]) || (num == 545 && a[0] == 2 && a[6])) {
        int pid = (int)a[1]; unsigned long flavor = a[2], size = num == 545 ? a[7] : a[5];
        char *b = (char *)(uintptr_t)(num == 545 ? a[6] : a[4]);
        if (!fg_path_of(pid, path, sizeof path)) return;
        if (flavor == PROC_PIDPATHINFO && size) { snprintf(b, size, "%s", path); }
        else if ((flavor == PROC_PIDTBSDINFO || flavor == PROC_PIDTASKALLINFO) && size >= sizeof(struct proc_bsdinfo)) {
            put_name(b + offsetof(struct proc_bsdinfo, pbi_comm), MAXCOMLEN, path);
            put_name(b + offsetof(struct proc_bsdinfo, pbi_name), 2 * MAXCOMLEN, path);
        } else if (flavor == PROC_PIDT_SHORTBSDINFO && size >= sizeof(struct proc_bsdshortinfo))
            put_name(b + offsetof(struct proc_bsdshortinfo, pbsi_comm), MAXCOMLEN, path);
        /* PROC_PIDPLATFORMINFO (30, private: a uint32): the kernel knows this host, a macOS program, and
           containermanagerd made installd's app a macOS container, named by its bundle id, which installd's
           container_regenerate_uuid then refused (INVALID_CONTAINER_OBJECT: no app could be installed) */
        else if (flavor == 30 && size >= 4) *(uint32_t *)(void *)b = PLATFORM_IOSSIMULATOR;
        return;
    }
    if (num != 202 || !a[0] || a[1] < 2 || !a[2] || !a[3]) return;
    const int *name = (const int *)(uintptr_t)a[0];
    size_t *lenp = (size_t *)(uintptr_t)a[3];
    char *buf = (char *)(uintptr_t)a[2];
    if (name[0] != CTL_KERN) return;
    if (name[1] == KERN_PROC) {                                /* kinfo_proc records: p_comm */
        for (size_t o = 0; o + sizeof(struct kinfo_proc) <= *lenp; o += sizeof(struct kinfo_proc)) {
            struct kinfo_proc *k = (struct kinfo_proc *)(void *)(buf + o);
            if (fg_path_of(k->kp_proc.p_pid, path, sizeof path)) put_name(k->kp_proc.p_comm, MAXCOMLEN + 1, path);
        }
    } else if (name[1] == KERN_PROCARGS2 && a[1] >= 3 && *lenp > 4) {   /* argc, the exec path, its padding, argv, env */
        if (!fg_path_of(name[2], path, sizeof path)) return;
        size_t used = *lenp, oldp = 4 + strnlen(buf + 4, used - 4);
        size_t pad = oldp; while (pad < used && !buf[pad]) pad++;     /* the start of argv */
        size_t np = strlen(path), head = 4 + np + 1, rest = used - pad;
        if (head + rest > cap) return;                          /* no room for the longer path: leave the kernel's */
        memmove(buf + head, buf + pad, rest);
        memcpy(buf + 4, path, np + 1);
        *lenp = head + rest;
    }
}

/* ── code-signing identity ─────────────────────────────────────────────────────────────────────────────────────────
   Entitlements, signing identifier, team and cdhash are the kernel's answer for this host's own signature too:
   containermanagerd told lsd NOT_ENTITLED_FOR_OPERATION and lsd stopped ("Error getting container url"). For one of our
   guests, csops and csops_audittoken answer from the guest program's own embedded signature, in the kernel's formats
   (csops_copy_token: an 8-byte header, ERANGE with the needed length when the buffer is short). */
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
struct gsig { char path[1024]; unsigned char *ents, *der; uint32_t nents, nder; char ident[256], team[64]; unsigned char cdhash[20]; int ok; };

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int load_sig(const char *path, struct gsig *g) {
    memset(g, 0, sizeof *g);
    snprintf(g->path, sizeof g->path, "%s", path);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) || st.st_size < 4096) { close(fd); return 0; }
    unsigned char *m = mmap(0, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return 0;
    size_t sz = (size_t)st.st_size, base = 0;
    if (be32(m) == 0xcafebabe || be32(m) == 0xcafebabf) {          /* fat: the arm64 slice */
        int wide = be32(m) == 0xcafebabf; uint32_t n = be32(m + 4);
        for (uint32_t i = 0; i < n && i < 16; i++) {
            const unsigned char *e = m + 8 + i * (wide ? 32 : 20);
            if (be32(e) == 0x0100000c) { base = wide ? ((size_t)be32(e + 8) << 32 | be32(e + 12)) : be32(e + 8); break; }
        }
    }
    const struct mach_header_64 *mh = (const void *)(m + base);
    if (base >= sz || mh->magic != MH_MAGIC_64) { munmap(m, sz); return 0; }
    const struct load_command *lc = (const void *)(mh + 1);
    uint32_t off = 0, len = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize))
        if (lc->cmd == LC_CODE_SIGNATURE) { off = ((const struct linkedit_data_command *)lc)->dataoff; len = ((const struct linkedit_data_command *)lc)->datasize; }
    if (!off || base + off + len > sz) { munmap(m, sz); return 0; }
    const unsigned char *sb = m + base + off;
    if (be32(sb) != 0xfade0cc0) { munmap(m, sz); return 0; }
    uint32_t count = be32(sb + 8);
    const unsigned char *best = 0; int bestht = -1;
    for (uint32_t i = 0; i < count && i < 64; i++) {
        uint32_t type = be32(sb + 12 + i * 8), bo = be32(sb + 16 + i * 8);
        if (bo + 8 > len) continue;
        const unsigned char *b = sb + bo; uint32_t bl = be32(b + 4);
        if (bo + bl > len) continue;
        if (type == 5 && be32(b) == 0xfade7171) { g->ents = malloc(bl); memcpy(g->ents, b, bl); g->nents = bl; }
        else if (type == 7 && be32(b) == 0xfade7172) { g->der = malloc(bl); memcpy(g->der, b, bl); g->nder = bl; }
        else if ((type == 0 || (type >= 0x1000 && type < 0x1005)) && be32(b) == 0xfade0c02 && b[37] > bestht) { best = b; bestht = b[37]; }
    }
    if (best) {
        uint32_t bl = be32(best + 4), ver = be32(best + 8), io = be32(best + 20);
        if (io < bl) snprintf(g->ident, sizeof g->ident, "%s", (const char *)best + io);
        if (ver >= 0x20200) { uint32_t to = be32(best + 48); if (to && to < bl) snprintf(g->team, sizeof g->team, "%s", (const char *)best + to); }
        unsigned char h[CC_SHA256_DIGEST_LENGTH];
        if (bestht == 1) CC_SHA1(best, bl, h); else CC_SHA256(best, bl, h);
        memcpy(g->cdhash, h, 20);
        g->ok = 1;
    }
    munmap(m, sz);
    return g->ok;
}

static struct gsig *sig_of(int pid) {
    static struct gsig cache[16]; static int next;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    char path[1100];
    if (!fg_path_of(pid, path, sizeof path)) return 0;
    pthread_mutex_lock(&mu);
    struct gsig *r = 0;
    for (int i = 0; i < 16; i++) if (cache[i].ok && !strcmp(cache[i].path, path)) { r = &cache[i]; break; }
    if (!r) {
        struct gsig *g = &cache[next++ & 15];
        free(g->ents); free(g->der);
        if (load_sig(path, g)) r = g;
    }
    pthread_mutex_unlock(&mu);
    return r;
}

/* the kernel's csops_copy_token: 1 = handled (out set), 0 = leave the call to the kernel */
static int copy_token(const unsigned char *blob, uint32_t len, unsigned long uaddr, unsigned long usize, unsigned long out[2], int *failed) {
    unsigned char fake[8] = { 0 };
    if (usize < sizeof fake) { *failed = 1; out[0] = ERANGE; return 1; }
    if (!blob) { memcpy((void *)(uintptr_t)uaddr, fake, 8); *failed = 0; out[0] = 0; return 1; }
    if (usize < len) {
        uint32_t l = htonl(len); memcpy(fake + 4, &l, 4);
        memcpy((void *)(uintptr_t)uaddr, fake, 8); *failed = 1; out[0] = ERANGE; return 1;
    }
    memcpy((void *)(uintptr_t)uaddr, blob, len); *failed = 0; out[0] = 0; return 1;
}

/* csops(pid, ops, uaddr, usize) / csops_audittoken(pid, ops, uaddr, usize, token): 1 = answered here */
static int fg_csops(const unsigned long a[8], unsigned long out[2], int *failed) {
    int pid = (int)a[0]; unsigned long ops = a[1], uaddr = a[2], usize = a[3];
    if (ops != 5 && ops != 7 && ops != 11 && ops != 14 && ops != 16) return 0;
    struct gsig *g = sig_of(pid);
    if (!g || !uaddr) return 0;
    switch (ops) {
    case 5:                                                       /* CS_OPS_CDHASH */
        if (usize < 20) { *failed = 1; out[0] = ERANGE; return 1; }
        memcpy((void *)(uintptr_t)uaddr, g->cdhash, 20); *failed = 0; out[0] = 0; return 1;
    case 7: return copy_token(g->ents, g->nents, uaddr, usize, out, failed);       /* CS_OPS_ENTITLEMENTS_BLOB */
    case 16: return copy_token(g->der, g->nder, uaddr, usize, out, failed);        /* CS_OPS_DER_ENTITLEMENTS_BLOB */
    case 11: case 14: {                                           /* CS_OPS_IDENTITY / CS_OPS_TEAMID */
        const char *id = ops == 11 ? g->ident : g->team;
        unsigned char fake[8] = { 0 };
        if (usize < 8) { *failed = 1; out[0] = ERANGE; return 1; }
        if (!id[0]) { memcpy((void *)(uintptr_t)uaddr, fake, 8); *failed = 0; out[0] = 0; return 1; }
        uint32_t n = (uint32_t)strlen(id) + 1, l = htonl(n + 8);
        memcpy(fake + 4, &l, 4); memcpy((void *)(uintptr_t)uaddr, fake, 8);
        if (usize < 8 + n) { *failed = 1; out[0] = ERANGE; return 1; }
        memcpy((void *)(uintptr_t)(uaddr + 8), id, n); *failed = 0; out[0] = 0; return 1;
    }
    }
    return 0;
}

static void finish(a64 *s, int failed, const unsigned long out[2]) {
    s->x[0] = out[0];
    s->x[1] = out[1];
    if (failed) s->nzcv |= CARRY; else s->nzcv &= ~CARRY;
}

/* ARM2X86_TRACE_PATH=<part of a path>: each system call naming a path that has it, with its result, and the calls on a
   descriptor opened from one (fstat64, fgetattrlist, fcntl, mmap, close), into this process's log: what a program does
   with a file, without tracing every call it makes (12-01: how SpringBoard learns a snapshot file's inode: getattrlist's
   ATTR_CMNEXT_LINKID, as it does on a device, where each snapshot is a new file too). */
static const char *trace_path_pat = (const char *)1;
static int trace_fds[64]; static int trace_nfds;
static os_unfair_lock trace_lk = OS_UNFAIR_LOCK_INIT;            /* the table is every thread's */
static int trace_fd_known(long fd) { for (int k = 0; k < trace_nfds; k++) if (trace_fds[k] == fd) return k; return -1; }
void a2x_trace_path(long num, const unsigned long *a, int failed, const unsigned long *out) {
    if (trace_path_pat == (const char *)1) { const char *e = getenv("ARM2X86_TRACE_PATH"); trace_path_pat = e && e[0] ? e : 0; }
    if (!trace_path_pat) return;
    int pi = -1, pj = -1;                               /* which arguments are paths */
    switch (num) {
    case 5: case 398: case 338: case 340: case 220: case 221: case 10: case 33: case 136: case 137: case 15: case 200:
    case 234: case 236: case 238: case 240: case 345: case 242: case 138: case 58: case 191: pi = 0; break;
    case 128: case 223: case 9: pi = 0; pj = 1; break;
    case 463: case 464: case 470: case 476: case 472: case 466: case 475: case 467: pi = 1; break;
    case 465: case 488: pi = 1; pj = 3; break;
    case 462: pi = 1; pj = 3; break;                    /* clonefileat(srcfd, src, dstfd, dst, flags) */
    }
    if (pi >= 0) {
        const char *p1 = (const char *)(uintptr_t)a[pi], *p2 = pj >= 0 ? (const char *)(uintptr_t)a[pj] : 0;
        int hit = (p1 && strstr(p1, trace_path_pat)) || (p2 && strstr(p2, trace_path_pat));
        if (!hit) return;
        char extra[96] = "";
        if (!failed && (num == 338 || num == 340 || num == 470)) {
            const uint8_t *st = (const uint8_t *)(uintptr_t)(num == 470 ? a[2] : a[1]);
            unsigned long long ino; memcpy(&ino, st + 8, 8); snprintf(extra, sizeof extra, " ino %llu", ino);
        }
        char big[400] = "";
        if (!failed && (num == 220 || num == 476)) {
            const uint32_t *al = (const uint32_t *)(uintptr_t)(num == 476 ? a[2] : a[1]);
            const uint8_t *buf = (const uint8_t *)(uintptr_t)(num == 476 ? a[3] : a[2]);
            unsigned long opts = num == 476 ? a[5] : a[4];
            int n = snprintf(big, sizeof big, " attrs common %#x vol %#x dir %#x file %#x fork %#x opts %#lx buf", al[1], al[2], al[3], al[4], al[5], opts);
            uint32_t len; memcpy(&len, buf, 4);
            for (uint32_t k = 0; k < len && k < 48 && n < (int)sizeof big - 3; k++) n += snprintf(big + n, sizeof big - n, "%s%02x", k % 4 ? "" : " ", buf[k]);
        }
        os_unfair_lock_lock(&trace_lk);
        if (!failed && (num == 5 || num == 398 || num == 463 || num == 464) && trace_nfds < 64) trace_fds[trace_nfds++] = (int)out[0];
        os_unfair_lock_unlock(&trace_lk);
        fprintf(stderr, "[path] svc %ld %s%s%s -> %s%#lx%s%s\n", num, p1 ? p1 : "", p2 ? " , " : "", p2 ? p2 : "",
                failed ? "error " : "", out[0], extra, big);
        return;
    }
    long fd = (num == 197) ? (long)a[4] : (long)a[0];
    if (num != 339 && num != 228 && num != 92 && num != 197 && num != 6 && num != 235 && num != 237) return;
    os_unfair_lock_lock(&trace_lk);
    int k = trace_fd_known(fd);
    if (k >= 0 && num == 6) trace_fds[k] = trace_fds[--trace_nfds];
    os_unfair_lock_unlock(&trace_lk);
    if (k < 0) return;
    char extra[96] = "";
    if (!failed && num == 339) { unsigned long long ino; memcpy(&ino, (const uint8_t *)(uintptr_t)a[1] + 8, 8); snprintf(extra, sizeof extra, " ino %llu", ino); }
    if (!failed && num == 228) { const uint32_t *al = (const uint32_t *)(uintptr_t)a[1];
        snprintf(extra, sizeof extra, " attrs common %#x vol %#x dir %#x file %#x", al[1], al[2], al[3], al[4]); }
    if (num == 92) snprintf(extra, sizeof extra, " cmd %lu", a[1]);
    fprintf(stderr, "[path] svc %ld on fd %ld -> %s%#lx%s\n", num, fd, failed ? "error " : "", out[0], extra);
}

/* ARM2X86_SVC_STATS=<seconds>: every that many seconds, this process's guest system calls and Mach traps by time spent
   in them (mach_absolute_time around the call) and count, and mach_msg2's messages by id, into its log, then from zero
   again (12-02: Music spent a fifth of its CPU in mach_msg2's kernel side while switching tabs). */
static int svc_stats = -1;
static uint64_t svc_every, svc_next;
static uint64_t svc_n[1024], svc_t[1024];                /* system call num at num (< 900), Mach trap num at 1023 + num */
static uint32_t msg_id[128]; static uint64_t msg_n[128], msg_t[128];
static int svc_stats_on(void) {
    if (svc_stats < 0) {
        const char *e = getenv("ARM2X86_SVC_STATS"); int sec = e ? atoi(e) : 0;
        svc_every = (uint64_t)(sec > 0 ? sec : 0) * 1000000000ull;
        svc_next = mach_absolute_time() + svc_every;
        svc_stats = sec > 0;
    }
    return svc_stats;
}
static void svc_stats_add(long num, const unsigned long *a, uint64_t dt) {
    int k = num >= 0 ? (num < 900 ? (int)num : -1) : (num >= -123 ? 1023 + (int)num : -1);
    if (k >= 0) { __atomic_add_fetch(&svc_n[k], 1, __ATOMIC_RELAXED); __atomic_add_fetch(&svc_t[k], dt, __ATOMIC_RELAXED); }
    if (num == -47) {                                    /* mach_msg2: x4 = voucher | id << 32 */
        uint32_t id = (uint32_t)(a[4] >> 32), h = (id * 2654435761u) >> 25;
        for (int j = 0; j < 128; j++, h = (h + 1) & 127) {
            uint32_t cur = __atomic_load_n(&msg_id[h], __ATOMIC_RELAXED);
            if (!cur && __atomic_compare_exchange_n(&msg_id[h], &cur, id + 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) cur = id + 1;
            if (cur != id + 1) continue;                 /* another id's place: the next one */
            __atomic_add_fetch(&msg_n[h], 1, __ATOMIC_RELAXED); __atomic_add_fetch(&msg_t[h], dt, __ATOMIC_RELAXED);
            break;
        }
    }
    uint64_t now = mach_absolute_time(), due = __atomic_load_n(&svc_next, __ATOMIC_RELAXED);
    if (now < due || !__atomic_compare_exchange_n(&svc_next, &due, now + svc_every, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    uint64_t tn[1024], tt[1024], all = 0;
    for (int j = 0; j < 1024; j++) { tn[j] = __atomic_exchange_n(&svc_n[j], 0, __ATOMIC_RELAXED); tt[j] = __atomic_exchange_n(&svc_t[j], 0, __ATOMIC_RELAXED); all += tt[j]; }
    fprintf(stderr, "[svc] %.3f s in calls over the last %llu s:", all / 1e9, (unsigned long long)(svc_every / 1000000000ull));
    for (int r = 0; r < 12; r++) {
        int b = -1; for (int j = 0; j < 1024; j++) if (tt[j] && (b < 0 || tt[j] > tt[b])) b = j;
        if (b < 0) break;
        fprintf(stderr, " %s%d %llu/%.1fms", b >= 900 ? "trap " : "", b >= 900 ? 1023 - b : b, (unsigned long long)tn[b], tt[b] / 1e6);
        tt[b] = 0;
    }
    fprintf(stderr, "\n[svc] mach_msg2 ids:");
    uint64_t mn[128], mt[128]; uint32_t mi[128];
    for (int j = 0; j < 128; j++) { mi[j] = msg_id[j]; mn[j] = __atomic_exchange_n(&msg_n[j], 0, __ATOMIC_RELAXED); mt[j] = __atomic_exchange_n(&msg_t[j], 0, __ATOMIC_RELAXED); }
    for (int r = 0; r < 12; r++) {
        int b = -1; for (int j = 0; j < 128; j++) if (mt[j] && (b < 0 || mt[j] > mt[b])) b = j;
        if (b < 0) break;
        fprintf(stderr, " %u %llu/%.1fms", mi[b] - 1, (unsigned long long)mn[b], mt[b] / 1e6);
        mt[b] = 0;
    }
    fprintf(stderr, "\n");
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
        if ((num == 121 || num == 412) && a[0] == 2 && echo_stderr()) {    /* writev: how os_log writes in that mode */
            const struct iovec *v = (const struct iovec *)(uintptr_t)a[1];
            fprintf(stderr, "[guest stderr] ");
            for (unsigned long k = 0; k < a[2] && k < 16; k++)
                fprintf(stderr, "%.*s", (int)(v[k].iov_len > 2000 ? 2000 : v[k].iov_len), (const char *)v[k].iov_base);
            fprintf(stderr, "\n");
        }
        if ((num == 328 && a[1] == 6) || (num == 37 && a[1] == 6 && (long)a[0] == getpid())) {
            /* __pthread_kill / kill with SIGABRT: the guest is calling abort(). Its frame-pointer chain says from where. */
            fprintf(stderr, "[fullguest] SIGABRT raised by the guest at pc 0x%llx lr 0x%llx; frames:", (unsigned long long)s->pc - 4,
                    (unsigned long long)s->x[30]);
            unsigned long fp = s->x[29];
            for (int k = 0; k < 24 && fp > 0x100000000UL && !(fp & 7); k++) {
                unsigned long w[2]; mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(mach_task_self(), fp, 16, (mach_vm_address_t)(uintptr_t)w, &got) != KERN_SUCCESS) break;
                fprintf(stderr, " 0x%lx", w[1]);
                if (w[0] <= fp) break;
                fp = w[0];
            }
            fprintf(stderr, "\n");
        }
        if (num == 520 || num == 521) {             /* terminate/abort_with_payload: the guest's own last words */
            const char *why = (const char *)(uintptr_t)a[4];
            fprintf(stderr, "[fullguest] %s namespace %lu code %#lx: %s\n", num == 521 ? "abort_with_payload" : "terminate_with_payload",
                    a[0], a[1], why ? why : "(no reason)");
        }
        if (num == 75 && (a[2] == 5 || a[2] == 7)) {
            /* madvise(MADV_FREE / MADV_FREE_REUSABLE): malloc telling the kernel freed pages may go. On this VM each is a
               TLB shootdown on every vCPU: 29% of the iPhone Duo's backboardd CPU in a tab switch, 4% of an app's (12-01).
               A range under ARM2X86_MADV_KEEP bytes is kept instead (the call succeeds, the pages stay resident until malloc
               reuses them, as a machine with memory to spare would). MADV_FREE_REUSE always goes to the kernel: after a
               real REUSABLE, skipping it would let the kernel drop pages malloc is using again. ARM2X86_MADV_STATS=1 logs the
               calls each 512 of them, by size. Measured 12-01: 99% of the calls are 16-64 KB slabs, and keeping them
               (ARM2X86_MADV_KEEP=65536) gained nothing measurable for the Duo's app or backboardd, so it is off. */
            static long keep = -1; static int stats = -1;
            if (keep < 0) { const char *e = getenv("ARM2X86_MADV_KEEP"); keep = e ? atol(e) : 0; }
            if (stats < 0) stats = getenv("ARM2X86_MADV_STATS") != 0;
            if (stats) {
                static unsigned long n, bysz[8], kept;          /* sizes: <16K <64K <256K <1M <4M <16M <64M more */
                int b = 0; for (unsigned long l = a[1] >> 14; l && b < 7; l >>= 2) b++;
                __atomic_add_fetch(&bysz[b], 1, __ATOMIC_RELAXED);
                if ((long)a[1] < keep) __atomic_add_fetch(&kept, 1, __ATOMIC_RELAXED);
                if (!(__atomic_add_fetch(&n, 1, __ATOMIC_RELAXED) & 511))
                    fprintf(stderr, "[madvise] %lu calls: <16K %lu <64K %lu <256K %lu <1M %lu <4M %lu <16M %lu <64M %lu more %lu; kept %lu\n",
                            n, bysz[0], bysz[1], bysz[2], bysz[3], bysz[4], bysz[5], bysz[6], bysz[7], kept);
            }
            if ((long)a[1] < keep) { out[0] = 0; out[1] = 0; finish(s, 0, out); return; }
        }
        if (num == 116) {
            /* gettimeofday(tp, tzp, mach_time): the guest's comm page carries no time of day, so its libc trapped every
               time (~350 ns here; 5% of the iPhone Duo's Music app's CPU in a tab switch, 12-01). The host's libc answers
               from its own comm page (~20 ns); the layouts are the same on both. */
            struct timeval tv; struct timezone tz;
            uint64_t mt = a[2] ? mach_absolute_time() : 0;
            gettimeofday(&tv, a[1] ? &tz : 0);
            if (a[0]) *(struct timeval *)(uintptr_t)a[0] = tv;
            if (a[1]) *(struct timezone *)(uintptr_t)a[1] = tz;
            if (a[2]) *(uint64_t *)(uintptr_t)a[2] = mt;
            out[0] = 0; out[1] = 0; finish(s, 0, out); return;
        }
        if (num == 184 && !a[0] && (a[1] == 0x40000000 || a[1] == 0x80000000)) {
            /* sigreturn(NULL, UC_SET_ALT_STACK / UC_RESET_ALT_STACK): no machine state, only the thread's "on the
               alternate signal stack" flag. longjmp and siglongjmp clear it on every jump, so a guest's longjmp
               stopped the run here (12-02). This host runs guest handlers on the guest's own stack, never an
               alternate one, so the flag has nothing to say. */
            out[0] = 0; out[1] = 0; finish(s, 0, out); return;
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
        uint64_t t0 = svc_stats_on() ? mach_absolute_time() : 0;
        a2x_raw_syscall(0x1000000UL | (unsigned long)(-num), a, out);
        if (t0) svc_stats_add(num, a, mach_absolute_time() - t0);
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
    if (num == 169 || num == 170) {                     /* csops, csops_audittoken: a guest's own signature */
        int f = 0;
        if (fg_csops(a, out, &f)) {
            if (trace_svc()) fprintf(stderr, "[fullguest] csops(%ld, %lu) answered for the guest: %s\n", (long)a[0], a[1], f ? "error" : "ok");
            finish(s, f, out);
            return;
        }
    }
    unsigned long cap = (num == 202 && a[3]) ? *(const size_t *)(uintptr_t)a[3] : 0;   /* sysctl: the buffer's room */
    uint64_t t0 = svc_stats_on() ? mach_absolute_time() : 0;
    int failed = a2x_raw_syscall(cls, a, out);
    if (t0) svc_stats_add(num, a, mach_absolute_time() - t0);
    if (!failed && (num == 336 || num == 545 || num == 202)) fix_identity(num, a, cap);
    { extern void a2x_trace_path(long num, const unsigned long *a, int failed, const unsigned long *out);
      a2x_trace_path(num, a, failed, out); }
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
