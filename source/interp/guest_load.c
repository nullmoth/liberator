/* guest_load.c - FULL-GUEST MODE, step 2 (11-29): an iOS simulator program started the way macOS's dyld starts one.
 *
 * On a Mac, the kernel maps a simulator program and macOS's dyld; dyld sees the program's platform, maps the runtime's
 * dyld_sim and calls its _dyld_sim_prepare with a table of host functions (dyld::SyscallHelpers), through which
 * dyld_sim does all its file and memory work. dyld_sim then maps the runtime's shared cache, binds the program and runs
 * the initializers, and returns main's address plus the "start glue" that main returns into (exit). Here this host is
 * that macOS dyld: it maps the program and dyld_sim as guest code without binding anything, builds the argument block
 * the kernel would have built, and hands dyld_sim a table of native functions. Everything after that is guest code;
 * the guest's own `svc` reaches the kernel through guest_sys.c.
 *
 *   A2X_FULLGUEST=1 A2X_SIM_ROOT=<runtime>/Contents/Resources/RuntimeRoot a2xhost <program inside it> [args]
 *
 * THE GUEST RANGE. The interpreter takes an address inside [__arm_text_base, + size) for guest code and anything else
 * for native. The arm64 simulator cache wants 0x1c0000000-0x2a70dc000 (iOS 27.2: 5 + 6 mappings, ~3.6 GB), past the
 * 4 GB __ARMRSV reservation at 0x100000000, and this host's own image starts at 0x400000000. So the range is
 * 0x100000000-0x400000000: __ARMRSV covers the first 4 GB, the rest is reserved here before anything native can land
 * in it, and the table's mmap/vm_allocate place dyld_sim's fixed mappings inside it.
 *
 * THE TABLE (dyld::SyscallHelpers). Read off the iOS 27.2 dyld_sim itself: 8-byte slots, slot 0 = version, and
 * dyld_sim checks versions 5, 6, 8, 9, 10, 13, 15, 16 and 18 before the slots they added (abort_with_payload 41,
 * kdebug 50-52, amfi 53, fstat 59, fsgetpath 62, getattrlistbulk 63, sysctlbyname 67). Version 18 is offered. A slot
 * that is not filled holds a stub that names its index and stops, so a missing helper says which one it is. */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <mach-o/loader.h>
#include <mach-o/getsect.h>
#include <servers/bootstrap.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <signal.h>
#include <sys/time.h>
#include <unistd.h>
#include <libkern/OSAtomic.h>
#include <mach-o/dyld.h>
#include "a64i.h"

extern unsigned long __arm_text_base, __arm_text_size;
extern __thread unsigned long __arm_sp;     /* thread-local: a plain extern overwrote its TLV thunk */
extern int __arm2x86_interp_run(unsigned long target, unsigned long *xs, unsigned char *vs);
extern void a2x_stop(const char *what, const char *detail);
extern int a2x_fullguest_on(void);

#define GUEST_LO 0x100000000UL
#define GUEST_HI 0x400000000UL
#define DYLDSIM_BASE 0x380000000UL           /* inside the range, above the cache's preferred place */
#define STACK_SIZE (16UL << 20)

static int trace;
static char g_root[4096];
static void note(unsigned long a, unsigned long n);   /* the guest-memory list, below */
#define T(...) do { if (trace) fprintf(stderr, "[fullguest] " __VA_ARGS__); } while (0)

/* ── mapping ─────────────────────────────────────────────────────────────────────────────────────────────────── */
struct mh64 { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved; };
struct lc { uint32_t cmd, cmdsize; };
struct seg64 { uint32_t cmd, cmdsize; char segname[16]; uint64_t vmaddr, vmsize, fileoff, filesize; uint32_t maxprot, initprot, nsects, flags; };

/* the arm64 slice of a thin or fat file: its offset in the file, or -1 */
static long arm64_slice(int fd) {
    uint8_t h[4096];
    if (pread(fd, h, sizeof h, 0) < 32) return -1;
    uint32_t m; memcpy(&m, h, 4);
    if (m == 0xfeedfacf) { uint32_t ct; memcpy(&ct, h + 4, 4); return ct == 0x0100000c ? 0 : -1; }
    if (h[0] == 0xca && h[1] == 0xfe && h[2] == 0xba && (h[3] == 0xbe || h[3] == 0xbf)) {
        unsigned n = (unsigned)h[4] << 24 | h[5] << 16 | h[6] << 8 | h[7], sz = h[3] == 0xbf ? 32 : 20;
        for (unsigned i = 0; i < n && 8 + (i + 1) * sz <= sizeof h; i++) {
            const uint8_t *e = h + 8 + i * sz;
            unsigned ct = (unsigned)e[0] << 24 | e[1] << 16 | e[2] << 8 | e[3];
            unsigned long off = h[3] == 0xbf ? ((unsigned long)e[8] << 56 | (unsigned long)e[9] << 48 | (unsigned long)e[10] << 40 |
                                                (unsigned long)e[11] << 32 | (unsigned long)e[12] << 24 | (unsigned long)e[13] << 16 |
                                                (unsigned long)e[14] << 8 | e[15])
                                             : ((unsigned long)e[8] << 24 | e[9] << 16 | e[10] << 8 | e[11]);
            if (ct == 0x0100000c) return (long)off;
        }
    }
    return -1;
}

/* maps every segment but __PAGEZERO at vmaddr + slide (MAP_FIXED, inside the guest range); returns the header's
   address, or 0. Nothing is bound or rebased: dyld_sim does that for the program, and for itself. */
/* CODE RANGES FOR THE SLOT TRANSLATOR (a64_rt.c, lazy slots): where an address that runs belongs. The shared cache's
   images by their __TEXT (a table built once, sorted, searched by halves), and code mapped outside it: the program,
   dyld_sim, a library that is not in the cache. */
static struct { unsigned long lo, hi; } g_code[256];
static int g_ncode;
static void fg_code_add(unsigned long lo, unsigned long n) {
    if (g_ncode < 256) { g_code[g_ncode].lo = lo; g_code[g_ncode].hi = lo + n; __atomic_store_n(&g_ncode, g_ncode + 1, __ATOMIC_RELEASE); }
}
static unsigned long g_cache_hdr;
static int fg_readable(unsigned long a, unsigned long n);
struct crange { unsigned long lo, hi; int skip; };
static int crange_cmp(const void *a, const void *b) {
    const struct crange *x = a, *y = b;
    return x->lo < y->lo ? -1 : x->lo > y->lo;
}
/* A2X_FG_SLOTS_SKIP=<part of a path>,...: cache images left to the interpreter in a program that runs on slots;
   A2X_FG_SLOTS_ONLY=...: the only cache images that get slots (to find which image a slot bug is in, by halves) */
static int fg_path_in(const char *list, const char *path) {
    char b[2048]; snprintf(b, sizeof b, "%s", list);
    for (char *sv = 0, *t = strtok_r(b, ",", &sv); t; t = strtok_r(0, ",", &sv))
        if (t[0] && strstr(path, t)) return 1;
    return 0;
}
static int fg_slots_skip(const char *path) {
    const char *sk = getenv("A2X_FG_SLOTS_SKIP"), *on = getenv("A2X_FG_SLOTS_ONLY");
    int skip = (sk && sk[0] && fg_path_in(sk, path)) || (on && on[0] && !fg_path_in(on, path));
    if (skip) T("slots: %s left to the interpreter\n", path);
    return skip;
}
int a2x_fg_code_range(unsigned long pc, unsigned long *lo, unsigned long *hi) {
    for (int i = 0, n = __atomic_load_n(&g_ncode, __ATOMIC_ACQUIRE); i < n; i++)
        if (pc - g_code[i].lo < g_code[i].hi - g_code[i].lo) { *lo = g_code[i].lo; *hi = g_code[i].hi; return 1; }
    static struct crange *tab;
    static int ntab;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    if (!__atomic_load_n(&tab, __ATOMIC_ACQUIRE)) {
        if (!g_cache_hdr) return 0;
        pthread_mutex_lock(&mu);
        if (!tab) {
            const unsigned char *h = (const unsigned char *)g_cache_hdr;
            uint32_t off, cnt, moff; uint64_t m0;
            memcpy(&off, h + 0x1c0, 4); memcpy(&cnt, h + 0x1c4, 4);
            if (!cnt) { memcpy(&off, h + 24, 4); memcpy(&cnt, h + 28, 4); }
            memcpy(&moff, h + 16, 4); memcpy(&m0, h + moff, 8);
            unsigned long slide = g_cache_hdr - (unsigned long)m0;
            struct crange *t = calloc(cnt + 1, sizeof *t);
            int k = 0;
            for (uint32_t i = 0; t && i < cnt; i++) {
                uint64_t ia; memcpy(&ia, h + off + 32 * i, 8);
                unsigned long mh = (unsigned long)ia + slide;
                if (!fg_readable(mh, sizeof(struct mach_header_64))) continue;
                const struct mach_header_64 *m = (const void *)mh;
                if (m->magic != 0xfeedfacf || !fg_readable(mh, sizeof *m + m->sizeofcmds)) continue;
                const unsigned char *lc = (const unsigned char *)(m + 1);
                for (uint32_t c = 0; c < m->ncmds; c++, lc += ((const struct load_command *)lc)->cmdsize) {
                    const struct segment_command_64 *sg = (const void *)lc;
                    if (sg->cmd == LC_SEGMENT_64 && !strcmp(sg->segname, "__TEXT")) {
                        t[k].lo = (unsigned long)sg->vmaddr + slide; t[k].hi = t[k].lo + (unsigned long)sg->vmsize;
                        uint32_t po; memcpy(&po, h + off + 32 * i + 24, 4);
                        t[k].skip = fg_slots_skip((const char *)h + po);
                        k++;
                        break;
                    }
                }
            }
            if (t) qsort(t, (size_t)k, sizeof *t, crange_cmp);
            ntab = k;
            __atomic_store_n(&tab, t, __ATOMIC_RELEASE);
            T("slots: %d cache images by their __TEXT\n", k);
        }
        pthread_mutex_unlock(&mu);
        if (!tab) return 0;
    }
    int a = 0, b = ntab - 1;
    while (a <= b) {
        int c = (a + b) / 2;
        if (pc < tab[c].lo) b = c - 1;
        else if (pc >= tab[c].hi) a = c + 1;
        else { *lo = tab[c].lo; *hi = tab[c].hi; return !tab[c].skip; }
    }
    return 0;
}
/* FUNCTION BOUNDS FOR THE SLOT LEARNER (a64slot.c learns the function a hot loop is in). host.c's list holds only
      the images the host loaded itself, which in full-guest mode is none: every hot loop in the simulator came back
      "no bounds" (Music, 12-02: hot 11800, skills 0, no-bounds 11800). The image's own LC_FUNCTION_STARTS is read
      from its mapped __LINKEDIT the first time one of its loops gets hot; the list is deltas, so it comes out sorted. */
struct fbimg { unsigned long lo, hi, tlo, thi; unsigned n; unsigned long *a; };   /* tlo/thi: its __text section */
static struct fbimg g_fb[512];
static int g_nfb;
static pthread_mutex_t g_fbmu = PTHREAD_MUTEX_INITIALIZER;
static void fb_load(struct fbimg *f) {
    const struct mach_header_64 *m = (const void *)f->lo;
    if (!fg_readable(f->lo, sizeof *m) || m->magic != 0xfeedfacf || !fg_readable(f->lo, sizeof *m + m->sizeofcmds)) return;
    const struct segment_command_64 *text = 0, *le = 0;
    const struct linkedit_data_command *fs = 0;
    const unsigned char *lc = (const unsigned char *)(m + 1);
    for (uint32_t c = 0; c < m->ncmds; c++, lc += ((const struct load_command *)lc)->cmdsize) {
        const struct load_command *l = (const void *)lc;
        if (l->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const void *)lc;
            if (!strcmp(sg->segname, "__TEXT")) {
                text = sg;
                const struct section_64 *sc = (const void *)(sg + 1);
                for (uint32_t k = 0; k < sg->nsects; k++)
                    if (!strcmp(sc[k].sectname, "__text")) { f->tlo = (unsigned long)sc[k].addr; f->thi = f->tlo + (unsigned long)sc[k].size; }
            } else if (!strcmp(sg->segname, "__LINKEDIT")) le = sg;
        } else if (l->cmd == LC_FUNCTION_STARTS) fs = (const void *)lc;
    }
    if (!text || !le || !fs || !fs->datasize) return;
    unsigned long slide = f->lo - (unsigned long)text->vmaddr;
    if (f->thi) f->tlo += slide, f->thi += slide; else f->tlo = f->lo, f->thi = f->hi;
    unsigned long p = (unsigned long)le->vmaddr + slide + fs->dataoff - (unsigned long)le->fileoff;
    if (!fg_readable(p, fs->datasize)) return;
    const unsigned char *q = (const void *)p, *e = q + fs->datasize;
    unsigned cap = 1024, n = 0;
    unsigned long *a = malloc(cap * sizeof *a), at = f->lo;
    while (a && q < e && *q) {
        unsigned long d = 0; int sh = 0;
        do d |= (unsigned long)(*q & 0x7f) << sh, sh += 7; while ((*q++ & 0x80) && q < e);
        at += d;
        if (n == cap) { unsigned long *b = realloc(a, (cap *= 2) * sizeof *a); if (!b) { free(a); a = 0; break; } a = b; }
        a[n++] = at;
    }
    f->a = a; f->n = a ? n : 0;
}
/* [lo, hi) = the function holding a: the last start <= a and the next one (the end of __text for the last). An
   address outside __text is no function's: a stub, or __TEXT's constants, which the last function would swallow. */
int a2x_fg_func_bounds(uint64_t a, uint64_t *flo, uint64_t *fhi) {
    unsigned long lo, hi;
    if (!a2x_fg_code_range(a, &lo, &hi)) return -1;
    struct fbimg *f = 0;
    pthread_mutex_lock(&g_fbmu);
    for (int i = 0; i < g_nfb; i++) if (g_fb[i].lo == lo) { f = &g_fb[i]; break; }
    if (!f && g_nfb < 512) {
        f = &g_fb[g_nfb++]; f->lo = lo; f->hi = hi; fb_load(f);
        T("slots: %u function starts in 0x%lx-0x%lx\n", f->n, lo, hi);
    }
    pthread_mutex_unlock(&g_fbmu);
    if (!f || !f->n || a < f->tlo || a >= f->thi) return -1;
    unsigned b = 0, c = f->n;
    while (b < c) { unsigned mid = (b + c) / 2; if (f->a[mid] <= a) b = mid + 1; else c = mid; }
    if (!b) return -1;
    *flo = f->a[b - 1];
    *fhi = b < f->n && f->a[b] < f->thi ? f->a[b] : f->thi;
    return 0;
}
static char g_program[1024];
const char *a2x_fg_program(void) { return g_program[0] ? g_program : 0; }
static unsigned long map_image(const char *path, unsigned long slide, unsigned long *vmlo, unsigned long *vmhi) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[fullguest] %s: %s\n", path, strerror(errno)); return 0; }
    long base = arm64_slice(fd);
    if (base < 0) { fprintf(stderr, "[fullguest] %s has no arm64 code\n", path); close(fd); return 0; }
    struct mh64 h;
    if (pread(fd, &h, sizeof h, base) != sizeof h || h.magic != 0xfeedfacf) { close(fd); return 0; }
    char *cmds = malloc(h.sizeofcmds);
    if (!cmds || pread(fd, cmds, h.sizeofcmds, base + sizeof h) != (ssize_t)h.sizeofcmds) { free(cmds); close(fd); return 0; }
    unsigned long header = 0, lo = ~0UL, hi = 0;
    const char *p = cmds;
    for (uint32_t i = 0; i < h.ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
        const struct seg64 *s = (const struct seg64 *)p;
        if (s->cmd != 0x19 || !strcmp(s->segname, "__PAGEZERO") || !s->vmsize) continue;
        unsigned long at = s->vmaddr + slide;
        if (at < GUEST_LO || at + s->vmsize > GUEST_HI) {
            fprintf(stderr, "[fullguest] %s: %s at 0x%lx is outside the guest range\n", path, s->segname, at);
            free(cmds); close(fd); return 0;
        }
        int prot = (s->initprot & 1 ? PROT_READ : 0) | (s->initprot & 2 ? PROT_WRITE : 0) | (s->initprot & 4 ? PROT_READ : 0);
        void *m = mmap((void *)at, s->vmsize, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (m == MAP_FAILED) { perror("[fullguest] mmap segment"); free(cmds); close(fd); return 0; }
        if (s->filesize && pread(fd, m, s->filesize, base + (long)s->fileoff) != (ssize_t)s->filesize) {
            fprintf(stderr, "[fullguest] %s: short read of %s\n", path, s->segname); free(cmds); close(fd); return 0;
        }
        /* code is read by the interpreter, never executed natively: readable is enough; dyld_sim makes data
           writable or read-only itself where it rebases */
        if (!(s->initprot & 2)) mprotect(m, s->vmsize, prot ? prot : PROT_READ);
        note(at, s->vmsize);
        if (s->initprot & 4) fg_code_add(at, s->vmsize);
        if (s->fileoff == 0 && s->filesize) header = at;
        if (at < lo) lo = at;
        if (at + s->vmsize > hi) hi = at + s->vmsize;
        T("mapped %s %-16.16s 0x%lx-0x%lx\n", path, s->segname, at, at + s->vmsize);
    }
    free(cmds); close(fd);
    if (vmlo) *vmlo = lo;
    if (vmhi) *vmhi = hi;
    return header;
}

/* ── the helper table ─────────────────────────────────────────────────────────────────────────────────────────── */
#define NSLOTS 72
static uintptr_t g_helpers[NSLOTS];

/* a slot dyld_sim calls that is not filled: say which, stop */
#define STUB(n) static long fg_stub_##n(void) { fprintf(stderr, "[fullguest] dyld_sim called helper slot %d, which is not provided\n", n); \
                                                 a2x_stop("an unprovided dyld_sim helper", #n); abort(); }
STUB(0) STUB(1) STUB(2) STUB(3) STUB(4) STUB(5) STUB(6) STUB(7) STUB(8) STUB(9) STUB(10) STUB(11) STUB(12) STUB(13) STUB(14)
STUB(15) STUB(16) STUB(17) STUB(18) STUB(19) STUB(20) STUB(21) STUB(22) STUB(23) STUB(24) STUB(25) STUB(26) STUB(27) STUB(28)
STUB(29) STUB(30) STUB(31) STUB(32) STUB(33) STUB(34) STUB(35) STUB(36) STUB(37) STUB(38) STUB(39) STUB(40) STUB(41) STUB(42)
STUB(43) STUB(44) STUB(45) STUB(46) STUB(47) STUB(48) STUB(49) STUB(50) STUB(51) STUB(52) STUB(53) STUB(54) STUB(55) STUB(56)
STUB(57) STUB(58) STUB(59) STUB(60) STUB(61) STUB(62) STUB(63) STUB(64) STUB(65) STUB(66) STUB(67) STUB(68) STUB(69) STUB(70)
STUB(71)
static long (*const g_stubs[NSLOTS])(void) = {
    fg_stub_0, fg_stub_1, fg_stub_2, fg_stub_3, fg_stub_4, fg_stub_5, fg_stub_6, fg_stub_7, fg_stub_8, fg_stub_9, fg_stub_10,
    fg_stub_11, fg_stub_12, fg_stub_13, fg_stub_14, fg_stub_15, fg_stub_16, fg_stub_17, fg_stub_18, fg_stub_19, fg_stub_20,
    fg_stub_21, fg_stub_22, fg_stub_23, fg_stub_24, fg_stub_25, fg_stub_26, fg_stub_27, fg_stub_28, fg_stub_29, fg_stub_30,
    fg_stub_31, fg_stub_32, fg_stub_33, fg_stub_34, fg_stub_35, fg_stub_36, fg_stub_37, fg_stub_38, fg_stub_39, fg_stub_40,
    fg_stub_41, fg_stub_42, fg_stub_43, fg_stub_44, fg_stub_45, fg_stub_46, fg_stub_47, fg_stub_48, fg_stub_49, fg_stub_50,
    fg_stub_51, fg_stub_52, fg_stub_53, fg_stub_54, fg_stub_55, fg_stub_56, fg_stub_57, fg_stub_58, fg_stub_59, fg_stub_60,
    fg_stub_61, fg_stub_62, fg_stub_63, fg_stub_64, fg_stub_65, fg_stub_66, fg_stub_67, fg_stub_68, fg_stub_69, fg_stub_70,
    fg_stub_71 };

/* GUEST MEMORY. The range is reserved (PROT_NONE) so nothing native lands in it; a request from dyld_sim for a place
   in it replaces reservation pages, never another guest mapping, and what the guest frees goes back to the
   reservation. "Anywhere" is carved from the range too, from a bump pointer above the cache's preferred place, so
   mapped code stays code the interpreter reads as guest code. */
#define BUMP_LO 0x2b0000000UL
static struct { unsigned long lo, hi; } g_al[4096];
static int g_nal;
static unsigned long g_bump = BUMP_LO;
static pthread_mutex_t g_almu = PTHREAD_MUTEX_INITIALIZER;
static int in_range(unsigned long a, unsigned long n) { return a >= GUEST_LO && a + n <= GUEST_HI && a + n >= a; }
static int overlaps(unsigned long a, unsigned long n) {
    for (int i = 0; i < g_nal; i++) if (a < g_al[i].hi && a + n > g_al[i].lo) return 1;
    return 0;
}
static void note(unsigned long a, unsigned long n) { if (g_nal < 4096) { g_al[g_nal].lo = a; g_al[g_nal].hi = a + n; g_nal++; } }
static void forget(unsigned long a, unsigned long n) {
    for (int i = 0; i < g_nal; i++)
        if (g_al[i].lo >= a && g_al[i].hi <= a + n) { g_al[i] = g_al[--g_nal]; i--; }
}
static unsigned long carve(unsigned long n) {
    n = (n + 0xffffUL) & ~0xffffUL;
    while (g_bump + n <= DYLDSIM_BASE - STACK_SIZE - 0x200000) {
        unsigned long a = g_bump; g_bump += n;
        if (!overlaps(a, n)) return a;
    }
    return 0;
}
static void rereserve(unsigned long a, unsigned long n) {
    vm_address_t x = a;
    if (vm_allocate(mach_task_self(), &x, n, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE) == KERN_SUCCESS)
        vm_protect(mach_task_self(), x, n, 0, VM_PROT_NONE);
}
/* SWIFT'S DEADLINES IN 24 MHz TICKS (11-29). The arm64 libswift_Concurrency turns every Task.sleep / Clock.sleep
   deadline from nanoseconds into mach ticks with 3/125 compiled in (Apple silicon's timebase; it never asks
   mach_timebase_info), where libdispatch's own conversions ask first (its host-time hook). A guest's mach time here is
   this host's, nanoseconds (timebase 1/1), so each deadline came out 2.4% of "now", long past, and fired at once: every
   Task.sleep returned immediately (no error), a 15-minute sync loop ran back to back and pegged its process, a story's
   pages raced to the end. The two conversions, x3 then /125 and /125 then x3, are rewritten to keep the nanoseconds
   as soon as the cache's mapping that holds them is in, before any of it has run. The /125 is a umulh with
   0x0624dd2f1a9fbe77 built in a register (movz + 3 movk), then sub, add .. lsr #1, lsr #6; the x3 is add Xd, Xn, Xn,
   lsl #1 just before or just after. */
static int g_ticks_done;
static int fg_readable(unsigned long a, unsigned long n) {
    mach_vm_address_t r = a;
    while (r < a + n) {
        mach_vm_address_t q = r; mach_vm_size_t s; vm_region_basic_info_data_64_t in; mach_port_t o;
        mach_msg_type_number_t c = VM_REGION_BASIC_INFO_COUNT_64;
        if (mach_vm_region(mach_task_self(), &q, &s, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&in, &c, &o) ||
            q > r || !(in.protection & VM_PROT_READ)) return 0;
        r = q + s;
    }
    return 1;
}
static int fg_x3(uint32_t w) { return (w & 0xffe0fc00) == 0x8b000400 && ((w >> 16) & 31) == ((w >> 5) & 31); }
static void fg_swift_ticks(void) {
    if (g_ticks_done || !g_cache_hdr) return;
    mach_timebase_info_data_t tb;
    if (mach_timebase_info(&tb) || tb.numer != tb.denom) { g_ticks_done = 1; return; }   /* real ticks: leave them */
    const unsigned char *h = (const unsigned char *)g_cache_hdr;
    uint32_t off, cnt, moff; uint64_t m0;
    memcpy(&off, h + 0x1c0, 4); memcpy(&cnt, h + 0x1c4, 4);
    if (!cnt) { memcpy(&off, h + 24, 4); memcpy(&cnt, h + 28, 4); }
    memcpy(&moff, h + 16, 4); memcpy(&m0, h + moff, 8);
    unsigned long slide = g_cache_hdr - (unsigned long)m0, mh = 0;
    for (uint32_t i = 0; i < cnt && !mh; i++) {
        uint64_t ia; uint32_t po;
        memcpy(&ia, h + off + 32 * i, 8); memcpy(&po, h + off + 32 * i + 24, 4);
        if (!strcmp((const char *)h + po, "/usr/lib/swift/libswift_Concurrency.dylib")) mh = (unsigned long)ia + slide;
    }
    if (!mh) { g_ticks_done = 1; T("swift ticks: no libswift_Concurrency in the cache\n"); return; }
    if (!fg_readable(mh, 0x8000)) return;                                       /* not mapped yet: a later mmap */
    const struct mach_header_64 *m = (const void *)mh;
    const unsigned char *lc = (const unsigned char *)(m + 1);
    unsigned long ta = 0, tn = 0;
    for (uint32_t k = 0; k < m->ncmds && !ta; k++, lc += ((const struct load_command *)lc)->cmdsize) {
        const struct segment_command_64 *sg = (const void *)lc;
        if (sg->cmd != LC_SEGMENT_64 || strcmp(sg->segname, "__TEXT")) continue;
        const struct section_64 *sc = (const void *)(sg + 1);
        for (uint32_t j = 0; j < sg->nsects; j++)
            if (!strcmp(sc[j].sectname, "__text")) { ta = (unsigned long)sc[j].addr + slide; tn = (unsigned long)sc[j].size; }
    }
    if (!ta || !fg_readable(ta, tn)) return;
    g_ticks_done = 1;
    static const uint32_t magic[4] = { 0xd2800000 | 0xbe77 << 5, 0xf2a00000 | 0x1a9f << 5, 0xf2c00000 | 0xdd2f << 5,
                                       0xf2e00000 | 0x0624 << 5 };
    uint32_t *w = (uint32_t *)ta;
    int n = 0;
    for (unsigned long i = 1; i + 9 < tn / 4; i++) {
        uint32_t rm = w[i] & 31;
        if (w[i] != (magic[0] | rm) || w[i + 1] != (magic[1] | rm) || w[i + 2] != (magic[2] | rm) || w[i + 3] != (magic[3] | rm))
            continue;
        if ((w[i + 4] & 0xffe0fc00) != 0x9bc07c00 || ((w[i + 4] >> 16) & 31) != rm) continue;    /* umulh _, Xn, Xm */
        unsigned long at; uint32_t d, s;
        if (fg_x3(w[i - 1]) && (w[i + 7] & 0xfffffc00) == 0xd346fc00) {   /* x3 first; lsr Xd, _, #6 */
            at = i - 1; s = (w[i - 1] >> 5) & 31; d = w[i + 7] & 31;
        } else if (fg_x3(w[i + 8])) {                                       /* x3 after: add Xd, .. */
            at = i; s = (w[i + 4] >> 5) & 31; d = w[i + 8] & 31;
        } else continue;
        unsigned long pg = (unsigned long)&w[at] & ~0xfffUL, end = ((unsigned long)&w[at + 9] + 0xfff) & ~0xfffUL;
        if (mprotect((void *)pg, end - pg, PROT_READ | PROT_WRITE)) { T("swift ticks: mprotect %s\n", strerror(errno)); continue; }
        w[at] = 0xaa0003e0 | s << 16 | d;                                   /* mov Xd, Xs: the nanoseconds as they are */
        for (int k = 1; k < 9; k++) w[at + k] = 0xd503201f;                 /* nop */
        mprotect((void *)pg, end - pg, PROT_READ);
        n++;
        T("swift ticks: 0x%lx now mov x%u, x%u\n", (unsigned long)&w[at], d, s);
    }
    if (n != 2) fprintf(stderr, "[host] swift ticks: %d of libswift_Concurrency's 2 conversions rewritten\n", n);
}
/* ARM2X86_CACHE_PATCH=<part of a program's path>@<address>[:<old word>]=<word>[,<word>...][;...]: those arm64 words
   written over the shared cache's code at that address (the cache's own, unslid), in that program only (an empty part:
   every program), once the mapping that holds it is in. With :<old word> only where the first word is still that one
   (another runtime's cache is left alone, and says so). For a look a debugger would give: 12-01, os_log_type_enabled
   answering yes (mov w0, #1; ret) in SpringBoard, so its debug-level messages reach the log. 12-02: backboardd's
   IOSurfaceQueryTransactionList fails in the host kernel twice a frame and logs a fault each time (112 KB of log per 4
   tab taps); `@1f68de460:940041f2=d2800000` (its os_log_type_enabled call -> mov x0, #0) skips that one message. */
static int g_patch_done;
static void fg_cache_patch(void) {
    static const char *spec = (const char *)1;
    if (spec == (const char *)1) spec = getenv("ARM2X86_CACHE_PATCH");
    if (g_patch_done || !spec || !*spec || !g_cache_hdr) return;
    const unsigned char *h = (const unsigned char *)g_cache_hdr;
    uint32_t moff; uint64_t m0;
    memcpy(&moff, h + 16, 4); memcpy(&m0, h + moff, 8);
    unsigned long slide = g_cache_hdr - (unsigned long)m0;
    const char *prog = a2x_fg_program();
    int left = 0;
    for (const char *e = spec; *e; ) {
        const char *end = strchr(e, ';'); if (!end) end = e + strlen(e);
        const char *at = memchr(e, '@', (size_t)(end - e));
        char who[256] = "";
        if (at && (size_t)(at - e) < sizeof who) { memcpy(who, e, (size_t)(at - e)); who[at - e] = 0; }
        if (at && prog && strstr(prog, who)) {
            char *q; unsigned long a = strtoul(at + 1, &q, 16) + slide;
            uint32_t w[16]; int n = 0, chk = 0; uint32_t old = 0;
            if (*q == ':') { old = (uint32_t)strtoul(q + 1, &q, 16); chk = 1; }
            if (*q == '=') for (q++; n < 16 && q < end; ) { w[n++] = (uint32_t)strtoul(q, &q, 16); if (*q == ',') q++; else break; }
            if (n && chk && fg_readable(a, 4) && *(uint32_t *)a != old) {
                fprintf(stderr, "[host] cache patch: 0x%lx holds %08x, not %08x: left alone\n", a, *(uint32_t *)a, old);
            } else if (n && fg_readable(a, 4u * n)) {
                unsigned long pg = a & ~0xfffUL, pe = (a + 4u * n + 0xfff) & ~0xfffUL;
                if (!mprotect((void *)pg, pe - pg, PROT_READ | PROT_WRITE)) {
                    memcpy((void *)a, w, 4u * n);
                    mprotect((void *)pg, pe - pg, PROT_READ);
                    fprintf(stderr, "[host] cache patch: %d words at 0x%lx\n", n, a);
                } else left++;
            } else if (n) left++;
        }
        e = *end ? end + 1 : end;
    }
    if (!left) g_patch_done = 1;
}
static void *fg_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    unsigned long a = (unsigned long)addr;
    int want_x = (prot & PROT_EXEC) != 0;
    if (prot & PROT_EXEC) prot = (prot & ~PROT_EXEC) | PROT_READ;   /* the interpreter reads code; it never runs natively */
    pthread_mutex_lock(&g_almu);
    if (!(flags & MAP_FIXED) && (!a || !in_range(a, len) || overlaps(a, len))) { a = carve(len); flags |= MAP_FIXED; }
    else if (!(flags & MAP_FIXED)) flags |= MAP_FIXED;
    void *r = MAP_FAILED;
    if (a && in_range(a, len)) {
        r = mmap((void *)a, len, prot, flags, fd, off);
        if (r != MAP_FAILED) note((unsigned long)r, len);
    } else r = mmap(addr, len, prot, flags, fd, off);          /* outside the range on purpose: data, not code */
    pthread_mutex_unlock(&g_almu);
    T("mmap(%p, %#zx, %d, %#x, %d, %#llx) = %p\n", addr, len, prot, flags, fd, (long long)off, r);
    if (r != MAP_FAILED && fd >= 0 && !g_cache_hdr && len >= 0x200 && !memcmp(r, "dyld_v1", 7) && memmem(r, 16, "arm64", 5)) {
        uint32_t moff; uint64_t m0n;                    /* the cache's own first mapping, not dyld_sim's look at the header */
        memcpy(&moff, (char *)r + 16, 4); memcpy(&m0n, (char *)r + moff + 8, 8);
        if (moff + 16 <= len && len >= m0n) g_cache_hdr = (unsigned long)r;
    }
    if (r != MAP_FAILED && fd >= 0) fg_swift_ticks();
    if (r != MAP_FAILED && fd >= 0) fg_cache_patch();
    if (r != MAP_FAILED && fd >= 0 && want_x) {           /* a library outside the cache: its own code range */
        char fp[1024];
        if (fcntl(fd, F_GETPATH, fp) == 0 && !strstr(fp, "dyld_sim_shared_cache")) fg_code_add((unsigned long)r, len);
    }
    return r;
}
static int fg_open(const char *path, int flags, int mode) { int r = open(path, flags, mode); T("open(%s) = %d\n", path, r); return r; }
static int fg_close(int fd) { T("close(%d)\n", fd); return close(fd); }
static ssize_t fg_pread(int fd, void *b, size_t n, off_t o) { return pread(fd, b, n, o); }
static ssize_t fg_write(int fd, const void *b, size_t n) { return write(fd, b, n); }
static int fg_munmap(void *a, size_t n) {
    unsigned long x = (unsigned long)a;
    if (!in_range(x, n)) return munmap(a, n);
    pthread_mutex_lock(&g_almu); forget(x, n); rereserve(x, n); pthread_mutex_unlock(&g_almu);
    return 0;
}
static int fg_madvise(void *a, size_t n, int adv) { return madvise(a, n, adv); }
static int fg_stat(const char *p, struct stat *st) { int r = stat(p, st); T("stat(%s) = %d\n", p, r); return r; }
/* CODE SIGNATURES THE KERNEL WILL NOT TAKE. dyld_sim registers the simulator cache's signature (F_ADDFILESIGS_RETURN)
   before mapping it, and this Intel kernel rejects an arm64 simulator cache's (EBADEXEC: "code signature registration
   for shared cache failed", no cache, no libSystem). Here the guest's code is only ever read by the interpreter, never
   executed natively, so a signature guards nothing: a registration that fails is reported as done, covering the whole
   file (dyld next checks that fs_file_start reaches the signature's offset). Named "_fcntl" for the door's variadic
   fixup (a2x_name_native), so its third argument still comes from the guest stack. */
static int fg_fcntl_sig(int fd, int cmd, void *arg) {
    int r = fcntl(fd, cmd, arg);
    if (r == -1 && (cmd == F_ADDFILESIGS_RETURN || cmd == F_ADDFILESIGS || cmd == F_ADDFILESIGS_FOR_DYLD_SIM ||
                    cmd == F_CHECK_LV || cmd == F_ADDSIGS)) {
        T("fcntl(%d, %d) failed (errno %d): reported as done\n", fd, cmd, errno);
        if (cmd == F_ADDFILESIGS_RETURN && arg) {
            fsignatures_t *fs = arg;
            fs->fs_file_start = (off_t)(uintptr_t)fs->fs_blob_start + (off_t)fs->fs_blob_size;
        }
        return 0;
    }
    return r;
}
static int fg_fcntl(int fd, int cmd, void *arg) {
    int r = fcntl(fd, cmd, arg);
    T("fcntl(%d, %d, %p) = %d%s%s\n", fd, cmd, arg, r, cmd == F_GETPATH && r == 0 ? " " : "", cmd == F_GETPATH && r == 0 ? (char *)arg : "");
    return r;
}
static int fg_ioctl(int fd, unsigned long req, void *arg) { return ioctl(fd, req, arg); }
static int fg_issetugid(void) { return issetugid(); }
static char *fg_getcwd(char *b, size_t n) { return getcwd(b, n); }
static char *fg_realpath(const char *f, char *r) { return realpath(f, r); }
static kern_return_t fg_vm_allocate(vm_map_t t, vm_address_t *a, vm_size_t n, int flags) {
    kern_return_t r;
    pthread_mutex_lock(&g_almu);
    if (flags & VM_FLAGS_ANYWHERE) {
        unsigned long x = carve(n);
        vm_address_t v = x;
        r = x ? vm_allocate(t, &v, n, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE) : KERN_NO_SPACE;
        if (r == KERN_SUCCESS) { note(v, n); *a = v; }
    } else if (in_range(*a, n)) {
        r = overlaps(*a, n) ? KERN_NO_SPACE : vm_allocate(t, a, n, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
        if (r == KERN_SUCCESS) note(*a, n);
    } else r = vm_allocate(t, a, n, flags);
    pthread_mutex_unlock(&g_almu);
    T("vm_allocate(%#lx, %#lx, %#x) = %d\n", (unsigned long)*a, (unsigned long)n, flags, r);
    return r;
}
static kern_return_t fg_vm_deallocate(vm_map_t t, vm_address_t a, vm_size_t n) {
    if (!in_range(a, n)) return vm_deallocate(t, a, n);
    pthread_mutex_lock(&g_almu); forget(a, n); rereserve(a, n); pthread_mutex_unlock(&g_almu);
    return KERN_SUCCESS;
}
static kern_return_t fg_vm_protect(vm_map_t t, vm_address_t a, vm_size_t n, boolean_t m, vm_prot_t p) {
    return vm_protect(t, a, n, m, p | ((p & VM_PROT_EXECUTE) ? VM_PROT_READ : 0));
}
/* the guest's va_list is arm64's on Darwin: a plain pointer to consecutive 8-byte slots, one per argument (doubles too).
   Each conversion is printed by the native printf with its slot as the value. */
static void fg_vlog(const char *fmt, const uint64_t *ap) {
    char out[4096]; size_t o = 0;
    for (const char *p = fmt; *p && o < sizeof out - 1; p++) {
        if (*p != '%') { out[o++] = *p; continue; }
        if (p[1] == '%') { out[o++] = '%'; p++; continue; }
        char spec[32]; size_t n = 0; spec[n++] = *p++;
        while (*p && !strchr("diouxXcspfFeEgGaAn", *p) && n < sizeof spec - 2) spec[n++] = *p++;
        if (!*p) break;
        spec[n++] = *p; spec[n] = 0;
        uint64_t v = *ap++;
        int w;
        if (*p == 's') w = snprintf(out + o, sizeof out - o, spec, v ? (const char *)(uintptr_t)v : "(null)");
        else if (strchr("fFeEgGaA", *p)) { double d; memcpy(&d, &v, 8); w = snprintf(out + o, sizeof out - o, spec, d); }
        else if (*p == 'n') w = 0;
        else w = snprintf(out + o, sizeof out - o, spec, v);
        if (w > 0) o += (size_t)w < sizeof out - o ? (size_t)w : sizeof out - o - 1;
    }
    out[o] = 0;
    fprintf(stderr, "[dyld_sim] %s", out);
}
static int fg_mutex_lock(pthread_mutex_t *m) { return pthread_mutex_lock(m); }
static int fg_mutex_unlock(pthread_mutex_t *m) { return pthread_mutex_unlock(m); }
static mach_port_t fg_mach_thread_self(void) { return mach_thread_self(); }
static kern_return_t fg_port_deallocate(ipc_space_t t, mach_port_name_t n) { return mach_port_deallocate(t, n); }
static mach_port_t fg_task_self_trap(void) { return mach_task_self(); }
static kern_return_t fg_timebase(mach_timebase_info_t i) { return mach_timebase_info(i); }
static bool fg_cas_ptr(void *o, void *n, void *volatile *v) { return __atomic_compare_exchange_n(v, &o, n, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
static void fg_barrier(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }
static struct { uint32_t version, infoArrayCount; uint64_t infoArray, notification; uint8_t processDetachedFromSharedRegion, libSystemInitialized, pad[6];
                uint64_t dyldImageLoadAddress; } g_infos = { 17, 0, 0, 0, 0, 0, {0}, 0 };
static void *fg_process_info(void) { return &g_infos; }
static int *fg_errno(void) { return __error(); }
static uint64_t fg_abstime(void) { return mach_absolute_time(); }
static kern_return_t fg_thread_switch(mach_port_name_t t, int o, mach_msg_timeout_t ms) { return thread_switch(t, o, ms); }
static DIR *fg_opendir(const char *p) { return opendir(p); }
static int fg_readdir_r(DIR *d, struct dirent *e, struct dirent **r) { return readdir_r(d, e, r); }
static int fg_closedir(DIR *d) { return closedir(d); }
static void fg_noop(void) {}
extern int proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize);
static int fg_regionfilename(int pid, uint64_t a, void *b, uint32_t n) { return proc_regionfilename(pid, a, b, n); }
static int fg_getpid(void) { return getpid(); }
static kern_return_t fg_insert_right(ipc_space_t t, mach_port_name_t n, mach_port_t p, mach_msg_type_name_t y) { return mach_port_insert_right(t, n, p, y); }
static kern_return_t fg_port_allocate(ipc_space_t t, mach_port_right_t r, mach_port_name_t *n) { return mach_port_allocate(t, r, n); }
static mach_msg_return_t fg_mach_msg(mach_msg_header_t *m, mach_msg_option_t o, mach_msg_size_t s, mach_msg_size_t r,
                                     mach_port_name_t p, mach_msg_timeout_t t, mach_port_name_t n) { return mach_msg(m, o, s, r, p, t, n); }
extern void abort_with_payload(uint32_t, uint64_t, void *, uint32_t, const char *, uint64_t);
static void fg_abort_payload(uint32_t ns, uint64_t code, void *pl, uint32_t ps, const char *why, uint64_t fl) {
    fprintf(stderr, "[fullguest] dyld_sim aborted (namespace %u, code %llu): %s\n", ns, (unsigned long long)code, why ? why : "");
    abort_with_payload(ns, code, pl, ps, why, fl);
}
static kern_return_t fg_kr_success(void) { return KERN_SUCCESS; }
static kern_return_t fg_task_info(task_name_t t, task_flavor_t f, task_info_t i, mach_msg_type_number_t *n) { return task_info(t, f, i, n); }
static kern_return_t fg_thread_info(thread_inspect_t t, thread_flavor_t f, thread_info_t i, mach_msg_type_number_t *n) { return thread_info(t, f, i, n); }
static int fg_false(void) { return 0; }
/* amfi_check_dyld_policy_self(input, &output): every DYLD_* variable and fallback path allowed (0x3f) */
static int fg_amfi(uint64_t in, uint64_t *out) { (void)in; if (out) *out = 0x3f; return 0; }
static int fg_fstat(int fd, struct stat *st) { return fstat(fd, st); }
extern ssize_t fsgetpath(char *, size_t, fsid_t *, uint64_t);
static ssize_t fg_fsgetpath(char *b, size_t n, fsid_t *fs, uint64_t id) { return fsgetpath(b, n, fs, id); }
extern int getattrlistbulk(int, void *, void *, size_t, uint64_t);
static int fg_getattrlistbulk(int d, void *a, void *b, size_t n, uint64_t o) { return getattrlistbulk(d, a, b, n, o); }
static int fg_sysctlbyname(const char *nm, void *o, size_t *ol, void *n, size_t nl) { return sysctlbyname(nm, o, ol, n, nl); }

static void fill_helpers(unsigned long dyldsim_mh) {
    for (int i = 0; i < NSLOTS; i++) g_helpers[i] = (uintptr_t)g_stubs[i];
    g_infos.dyldImageLoadAddress = dyldsim_mh;
    g_helpers[0] = 18;
    g_helpers[1] = (uintptr_t)fg_open;          g_helpers[2] = (uintptr_t)fg_close;        g_helpers[3] = (uintptr_t)fg_pread;
    g_helpers[4] = (uintptr_t)fg_write;         g_helpers[5] = (uintptr_t)fg_mmap;         g_helpers[6] = (uintptr_t)fg_munmap;
    g_helpers[7] = (uintptr_t)fg_madvise;       g_helpers[8] = (uintptr_t)fg_stat;         g_helpers[9] = (uintptr_t)fg_fcntl;
    g_helpers[10] = (uintptr_t)fg_ioctl;        g_helpers[11] = (uintptr_t)fg_issetugid;   g_helpers[12] = (uintptr_t)fg_getcwd;
    g_helpers[13] = (uintptr_t)fg_realpath;     g_helpers[14] = (uintptr_t)fg_vm_allocate; g_helpers[15] = (uintptr_t)fg_vm_deallocate;
    g_helpers[16] = (uintptr_t)fg_vm_protect;   g_helpers[17] = (uintptr_t)fg_vlog;        g_helpers[18] = (uintptr_t)fg_vlog;
    g_helpers[19] = (uintptr_t)fg_mutex_lock;   g_helpers[20] = (uintptr_t)fg_mutex_unlock; g_helpers[21] = (uintptr_t)fg_mach_thread_self;
    g_helpers[22] = (uintptr_t)fg_port_deallocate; g_helpers[23] = (uintptr_t)fg_task_self_trap; g_helpers[24] = (uintptr_t)fg_timebase;
    g_helpers[25] = (uintptr_t)fg_cas_ptr;      g_helpers[26] = (uintptr_t)fg_barrier;     g_helpers[27] = (uintptr_t)fg_process_info;
    g_helpers[28] = (uintptr_t)fg_errno;        g_helpers[29] = (uintptr_t)fg_abstime;     g_helpers[30] = (uintptr_t)fg_thread_switch;
    g_helpers[31] = (uintptr_t)fg_opendir;      g_helpers[32] = (uintptr_t)fg_readdir_r;   g_helpers[33] = (uintptr_t)fg_closedir;
    g_helpers[34] = (uintptr_t)fg_noop;         g_helpers[35] = (uintptr_t)fg_noop;        g_helpers[36] = (uintptr_t)fg_regionfilename;
    g_helpers[37] = (uintptr_t)fg_getpid;       g_helpers[38] = (uintptr_t)fg_insert_right; g_helpers[39] = (uintptr_t)fg_port_allocate;
    g_helpers[40] = (uintptr_t)fg_mach_msg;     g_helpers[41] = (uintptr_t)fg_abort_payload;
    for (int i = 42; i <= 47; i++) g_helpers[i] = (uintptr_t)fg_kr_success;    /* task_register_dyld_*: the host keeps no list */
    g_helpers[48] = (uintptr_t)fg_task_info;    g_helpers[49] = (uintptr_t)fg_thread_info;
    g_helpers[50] = (uintptr_t)fg_false;        g_helpers[51] = (uintptr_t)fg_false;       g_helpers[52] = (uintptr_t)fg_false;
    g_helpers[53] = (uintptr_t)fg_amfi;
    for (int i = 54; i <= 56; i++) g_helpers[i] = (uintptr_t)fg_noop;           /* notifyMonitor*: no monitor */
    g_helpers[66] = (uintptr_t)fg_noop;                                          /* notifyMonitorOfDyldBeforeInitializers (v17) */
    g_helpers[59] = (uintptr_t)fg_fstat;        g_helpers[62] = (uintptr_t)fg_fsgetpath;   g_helpers[63] = (uintptr_t)fg_getattrlistbulk;
    g_helpers[67] = (uintptr_t)fg_sysctlbyname;
    /* VARIADIC ONES ARE libc's OWN. macOS's dyld puts libc's open, fcntl and ioctl in these slots, so dyld_sim calls them
          the variadic way: on arm64 the third argument goes on the STACK, and a fixed-argument wrapper here read x2,
          which held garbage (fcntl(F_GETPATH) got 0x4 for its buffer, failed, and dyld_sim found no shared cache). The
          real functions, named for the door (a2x_name_native), get its variadic fixups (vararg.c), which fetch it from
          the guest stack. */
    {
        void *o = dlsym(RTLD_DEFAULT, "open"), *f = dlsym(RTLD_DEFAULT, "fcntl"), *io = dlsym(RTLD_DEFAULT, "ioctl");
        extern void a2x_name_native(unsigned long addr, const char *name);   /* host.c: the door finds fixups by name */
        if (o) { g_helpers[1] = (uintptr_t)o; a2x_name_native((unsigned long)o, "_open"); }
        (void)f;
        g_helpers[9] = (uintptr_t)fg_fcntl_sig; a2x_name_native((unsigned long)fg_fcntl_sig, "_fcntl");
        if (io) { g_helpers[10] = (uintptr_t)io; a2x_name_native((unsigned long)io, "_ioctl"); }
    }
}

/* the value of a symbol in a file's symbol table (thin or fat arm64), 0 if absent */
struct nl64 { uint32_t strx; uint8_t type, sect; uint16_t desc; uint64_t value; };
struct symtab_cmd { uint32_t cmd, cmdsize, symoff, nsyms, stroff, strsize; };
unsigned long a2x_fg_symbol(const char *path, const char *name) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    long base = arm64_slice(fd);
    struct mh64 h;
    unsigned long v = 0;
    if (base >= 0 && pread(fd, &h, sizeof h, base) == sizeof h) {
        char *cmds = malloc(h.sizeofcmds);
        if (cmds && pread(fd, cmds, h.sizeofcmds, base + sizeof h) == (ssize_t)h.sizeofcmds) {
            const char *p = cmds;
            for (uint32_t i = 0; i < h.ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
                const struct symtab_cmd *st = (const struct symtab_cmd *)p;
                if (st->cmd != 2) continue;
                struct nl64 *syms = malloc((size_t)st->nsyms * sizeof *syms);
                char *strs = malloc(st->strsize);
                if (syms && strs && pread(fd, syms, (size_t)st->nsyms * sizeof *syms, base + st->symoff) > 0 &&
                    pread(fd, strs, st->strsize, base + st->stroff) > 0)
                    for (uint32_t k = 0; k < st->nsyms; k++)
                        if (syms[k].strx < st->strsize && !strcmp(strs + syms[k].strx, name)) { v = syms[k].value; break; }
                free(syms); free(strs);
            }
        }
        free(cmds);
    }
    close(fd);
    return v;
}

/* mach_o::UnsafeHeader::installName(): LC_ID_DYLIB's (or LC_ID_DYLINKER's) name, or null */
static const char *fg_install_name(const struct mach_header *mh) {
    if (!mh || (mh->magic != MH_MAGIC_64 && mh->magic != MH_MAGIC)) return 0;
    const struct load_command *lc = (const void *)((const char *)mh + (mh->magic == MH_MAGIC_64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header)));
    for (uint32_t i = 0; i < mh->ncmds && lc->cmdsize; i++, lc = (const void *)((const char *)lc + lc->cmdsize))
        if (lc->cmd == LC_ID_DYLIB || lc->cmd == LC_ID_DYLINKER) return (const char *)lc + ((const struct dylib_command *)lc)->dylib.name.offset;
    return 0;
}

/* dyld4::JustInTimeLoader::matchesPath(state, path), dyld_sim 1xxx's layout: the mach_header at +0x20, the path at the
   16-bit offset at +0x28 (bit 20 of that word: a dyld cache library, which also answers to its install name), a
   PseudoDylib at +0x68. 2: a pseudo-dylib, for dyld_sim's own code to answer (fg_matches_stub). */
static long fg_matches_path(const char *ldr, const void *state, const char *path) {
    (void)state;
    uint64_t w;
    memcpy(&w, ldr + 0x28, 8);
    if (!strcmp(path, ldr + (uint16_t)w)) return 1;
    if (w & (1u << 20)) {
        const struct mach_header *mh = *(const struct mach_header *const *)(ldr + 0x20);
        const char *n = fg_install_name(mh);
        if (n && !strcmp(n, path)) return 1;
    }
    return *(void *const *)(ldr + 0x68) ? 2 : 0;
}

/* The guest's door to it: matchesPath's first four instructions become a jump here (they are the frame setup, moved
   into the slow path, which goes on at the fifth) */
static const uint32_t fg_matches_stub[] = {
    0xa9bd7bfd, 0xa90107e0, 0xa9020fe2,     /* stp x29, x30, [sp, #-0x30]!; stp x0, x1, [sp, #0x10]; stp x2, x3, ... */
    0x580001f0, 0xd63f0200,                 /* ldr x16, native; blr x16 */
    0xf100081f, 0x54000060,                 /* cmp x0, #2; b.eq slow */
    0xa8c37bfd, 0xd65f03c0,                 /* ldp x29, x30, [sp], #0x30; ret */
    0xa94107e0, 0xa9420fe2, 0xa8c37bfd,     /* slow: the arguments back */
    0, 0, 0, 0,                             /* matchesPath's first four instructions */
    0x58000090, 0xd61f0200,                 /* ldr x16, resume; br x16 */
    0, 0, 0, 0,                             /* native, resume */
};

/* ── the argument block the kernel would have built ───────────────────────────────────────────────────────────── */
static char *put_str(char **top, const char *s) { size_t n = strlen(s) + 1; *top -= n; memcpy(*top, s, n); return *top; }

/* THE ENVIRONMENT AS EXEC DELIVERED IT. This host's own libraries run before main and may change environ: in a child of
   launchd_sim, whose bootstrap port is null by design, the x86 libxpc rewrote XPC_FLAGS to 0x2 ("null bootstrap"), and
   the guest's libxpc, reading it, gave xpcproxy_sim no launchd to ask (exit 66, every service, 11-29). The kernel's copy
   (KERN_PROCARGS2: argc, the exec path and its padding, argv, then the environment) is the one the guest is owed. */
static char **exec_env(void) {
    int mib_max[2] = { CTL_KERN, KERN_ARGMAX }, argmax = 0;
    size_t sz = sizeof argmax;
    if (sysctl(mib_max, 2, &argmax, &sz, 0, 0) || argmax <= 0) return 0;
    char *b = malloc((size_t)argmax);           /* kept: the strings stay referenced */
    if (!b) return 0;
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, getpid() };
    size_t n = (size_t)argmax;
    if (sysctl(mib, 3, b, &n, 0, 0) || n < 4) { free(b); return 0; }
    int argc; memcpy(&argc, b, 4);
    char *p = b + 4, *end = b + n;
    p += strnlen(p, (size_t)(end - p)) + 1;      /* the exec path */
    while (p < end && !*p) p++;                  /* its padding */
    for (int i = 0; i < argc && p < end; i++) p += strnlen(p, (size_t)(end - p)) + 1;
    int cnt = 0;
    for (char *q = p; q < end && *q; q += strnlen(q, (size_t)(end - q)) + 1) cnt++;
    char **env = malloc((size_t)(cnt + 1) * sizeof *env);
    if (!env) { free(b); return 0; }
    int k = 0;
    for (char *q = p; q < end && *q && k < cnt; q += strnlen(q, (size_t)(end - q)) + 1) env[k++] = q;
    env[k] = 0;
    return env;
}

/* A2X_PROF=<file, %d = pid> [A2X_PROF_ONLY=<part of the program's path>]: a sampling profile. Every millisecond of
   the process's CPU (ITIMER_PROF) the thread that was running writes two words: the guest pc it was at and the host pc
   the interpreter was at. /usr/bin/sample cannot do it here (on 27 it is arm64, itself a guest of the mac host). The
   guest pcs say which iOS code the time went to (fgsim/cachedis.py names them), the host pcs which part of the
   interpreter (nm). SIGPROF is the host's while this is on (guest_sys.c host_owned). */
int a2x_prof_on;
static int g_prof_fd = -1;
/* The tick finds the running thread's guest state through a pthread key, set once a thread's thread-locals exist
      (a2x_prof_thread, from each thread's start): the first touch of a __thread variable allocates them, and a tick that
      landed inside malloc and allocated again took malloc's lock twice - os_unfair_lock_recursive_abort, SIGILL. That
      was every SpringBoard death of 11-30 morning (all profiled), not the slots. A thread without the key counts 0. */
static pthread_key_t g_prof_key;
void a2x_prof_thread(void) {
    extern __thread const a64 *a64_cur_state;
    if (a2x_prof_on) pthread_setspecific(g_prof_key, (const void *)&a64_cur_state);
}
static void prof_tick(int sig, siginfo_t *si, void *ucv) {
    (void)sig; (void)si;
    const a64 *const *pp = (const a64 *const *)pthread_getspecific(g_prof_key);
    const a64 *s = pp ? *pp : 0;
    const ucontext_t *uc = ucv;
    uint64_t r[2] = { s ? s->pc : 0, uc && uc->uc_mcontext ? uc->uc_mcontext->__ss.__rip : 0 };
    int e = errno;
    (void)!write(g_prof_fd, r, sizeof r);
    errno = e;
}
static void prof_start(const char *gpath) {
    const char *p = getenv("A2X_PROF"), *only = getenv("A2X_PROF_ONLY");
    if (!p || !p[0] || (only && only[0] && !strstr(gpath, only))) return;
    char path[1024];
    snprintf(path, sizeof path, p, getpid());
    g_prof_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    if (g_prof_fd < 0) return;
    pthread_key_create(&g_prof_key, 0);
    a2x_prof_on = 1;
    a2x_prof_thread();
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = prof_tick; sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGPROF, &sa, 0);
    struct itimerval it = { { 0, 1000 }, { 0, 1000 } };
    setitimer(ITIMER_PROF, &it, 0);
}
int a2x_fullguest_main(const char *gpath, int gargc, char **gargv, char **envp) {
    { extern void a2x_fg_identity(const char *path); a2x_fg_identity(gpath); }   /* guest_sys.c: who this process is */
    snprintf(g_program, sizeof g_program, "%s", gpath);
    prof_start(gpath);
    char **kenv = envp;                         /* the vector exec built: the apple strings follow its terminator */
    { char **ee = exec_env(); if (ee) envp = ee; }
    extern void a2x_fg_open_log(const char *pattern);
    const char *lp = getenv("A2X_FG_LOG");
    if (lp && lp[0]) a2x_fg_open_log(lp);
    trace = getenv("A2X_FULLGUEST_TRACE") != 0;
    if (trace) {
        mach_port_t bp = MACH_PORT_NULL;
        kern_return_t kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp);
        T("bootstrap port %#x (kr %d), this host's bootstrap_port %#x\n", bp, kr, bootstrap_port);
        if (getenv("A2X_FG_TEST_CHILD_PORTS")) {        /* debugging: start as launchd_sim's children do, bootstrap in port 0 */
            mach_port_t reg[1] = { bp };
            mach_ports_register(mach_task_self(), reg, 1);
            task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, MACH_PORT_NULL);
            T("test: bootstrap moved to registered port 0\n");
        }
        mach_port_t *rp = 0; mach_msg_type_number_t rn = 0;
        if (mach_ports_lookup(mach_task_self(), &rp, &rn) == KERN_SUCCESS) {
            for (mach_msg_type_number_t i = 0; i < rn; i++) T("registered port %u: %#x\n", i, rp[i]);
            vm_deallocate(mach_task_self(), (vm_address_t)rp, rn * sizeof *rp);
        }
    }
    const char *root = getenv("A2X_SIM_ROOT");
    if (!root || !root[0]) root = getenv("DYLD_ROOT_PATH");       /* a simulator process started by launchd_sim has it */
    if (!root || !root[0]) { fprintf(stderr, "[fullguest] A2X_SIM_ROOT (the runtime's RuntimeRoot) is not set\n"); return 70; }
    snprintf(g_root, sizeof g_root, "%s", root);

    /* the guest range: everything above __ARMRSV up to this host's image, reserved before anything native lands */
    /* A host built for this mode reserves the whole range at link time (__ARMRSV, host.c A2X_GUEST_LEN); an ordinary one
       only its first 4 GB, so the rest is reserved here, in 256 MB pieces: a piece something native already holds is left
       to it (and noted). That piece is where an ordinary host's mmap(0) lands, and the simulator cache needs it. */
    unsigned long rsv_end = GUEST_LO;
    {
        const struct segment_command_64 *rsv = getsegbyname("__ARMRSV");
        if (rsv) rsv_end = rsv->vmaddr + rsv->vmsize;
    }
    if (rsv_end < GUEST_HI) T("__ARMRSV ends at 0x%lx: reserving the rest of the guest range at run time\n", rsv_end);
    {   /* what stays native: this host's image and the x86 shared cache (a64_rt.c in_arm_text) */
        extern int a2x_fg_all_guest;
        extern unsigned long a2x_fg_native[4][2];
        extern const struct mach_header_64 _mh_execute_header;
        extern const void *_dyld_get_shared_cache_range(size_t *length);   /* <mach-o/dyld_priv.h> */
        const struct segment_command_64 *t = getsegbyname("__TEXT"), *l = getsegbyname("__LINKEDIT");
        unsigned long lo = (unsigned long)&_mh_execute_header, hi = lo;
        if (t && l) hi = l->vmaddr + l->vmsize - t->vmaddr + lo;
        a2x_fg_native[0][0] = lo; a2x_fg_native[0][1] = hi;
        size_t csz = 0;
        const void *c = _dyld_get_shared_cache_range(&csz);
        if (c) { a2x_fg_native[1][0] = (unsigned long)c; a2x_fg_native[1][1] = (unsigned long)c + csz; }
        a2x_fg_all_guest = 1;
        T("native: this host 0x%lx-0x%lx, shared cache 0x%lx-0x%lx\n", lo, hi, a2x_fg_native[1][0], a2x_fg_native[1][1]);
    }
    for (unsigned long at = rsv_end > GUEST_LO + 0x100000000UL ? rsv_end : GUEST_LO + 0x100000000UL; at < GUEST_HI; at += 0x10000000UL) {
        vm_address_t r2 = at;
        if (vm_allocate(mach_task_self(), &r2, 0x10000000UL, VM_FLAGS_FIXED) == KERN_SUCCESS)
            vm_protect(mach_task_self(), r2, 0x10000000UL, 0, VM_PROT_NONE);
        else { fprintf(stderr, "[fullguest] 0x%lx-0x%lx is taken by native memory\n", at, at + 0x10000000UL); note(at, 0x10000000UL); }
    }
    __arm_text_base = GUEST_LO;
    __arm_text_size = GUEST_HI - GUEST_LO;

    unsigned long lo, hi;
    unsigned long mh = map_image(gpath, 0, &lo, &hi);
    if (!mh) return 71;
    char dsim[4096];
    snprintf(dsim, sizeof dsim, "%s/usr/lib/dyld_sim", root);
    unsigned long dlo, dhi;
    unsigned long dmh = map_image(dsim, DYLDSIM_BASE, &dlo, &dhi);
    if (!dmh) return 72;
    T("program header 0x%lx, dyld_sim header 0x%lx\n", mh, dmh);

    /* _dyld_sim_prepare, from dyld_sim's own export trie would be cleaner; its symbol table has it */
    unsigned long prepare = 0;
    /* DYLD_SIM'S HOT SPOT, NATIVE. Simulator dyld has no prebuilt loaders (SUPPORT_PREBUILTLOADERS is off for it), so every
       library is a JustInTimeLoader, and every lookup compares the wanted path with each loaded one. A cache library is
       loaded under its root-prefixed path, so its install name differs, and JustInTimeLoader::matchesPath builds a
       mach_o::Image of it (a walk of its segments) and asks its install name (another walk of the load commands), all
       interpreted, for each of ~1,000 loaders on each of thousands of lookups: SpringBoard spent over ten minutes in
       dyld. Both are done here instead: each function's first instructions become a jump to the native one. */
    {
        extern unsigned long a2x_fg_symbol(const char *path, const char *name);
        extern void a2x_name_native(unsigned long addr, const char *name);   /* host.c: named, it gets the C door (an
                                                                                unnamed target is taken for Swift) */
        a2x_name_native((unsigned long)(uintptr_t)fg_install_name, "_fg_install_name");
        a2x_name_native((unsigned long)(uintptr_t)fg_matches_path, "_fg_matches_path");
        unsigned long un = a2x_fg_symbol(dsim, "__ZNK6mach_o12UnsafeHeader11installNameEv");   /* not Header::installName:
                                                                                that one returns a string_view in x0:x1 */
        unsigned long mp = a2x_fg_symbol(dsim, "__ZNK5dyld416JustInTimeLoader11matchesPathERKNS_12RuntimeStateEPKc");
        uint32_t *stub = 0;
        if (mp) {
            void *m = mmap(0, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (m != MAP_FAILED) {
                stub = m;
                memcpy(stub, fg_matches_stub, sizeof fg_matches_stub);
                memcpy(stub + 12, (void *)(uintptr_t)(DYLDSIM_BASE + mp), 16);
                uint64_t native = (uint64_t)(uintptr_t)fg_matches_path, resume = DYLDSIM_BASE + mp + 16;
                memcpy(stub + 18, &native, 8);
                memcpy(stub + 20, &resume, 8);
                mprotect(m, 0x1000, PROT_READ);
            }
        }
        struct { unsigned long off; uint64_t to; const char *what; } jumps[] = {
            { un, (uint64_t)(uintptr_t)fg_install_name, "UnsafeHeader::installName" },
            { stub ? mp : 0, (uint64_t)(uintptr_t)stub, "JustInTimeLoader::matchesPath" },
        };
        for (unsigned i = 0; i < sizeof jumps / sizeof *jumps; i++) {
            if (!jumps[i].off) continue;
            uint32_t *at = (uint32_t *)(uintptr_t)(DYLDSIM_BASE + jumps[i].off);
            unsigned long pg = (unsigned long)at & ~0xfffUL;
            if (mprotect((void *)pg, 0x2000, PROT_READ | PROT_WRITE)) continue;
            at[0] = 0x58000050;                     /* ldr x16, #8 */
            at[1] = 0xd61f0200;                     /* br x16 */
            memcpy(at + 2, &jumps[i].to, 8);
            mprotect((void *)pg, 0x2000, PROT_READ | PROT_EXEC);
            T("%s -> native\n", jumps[i].what);
        }
    }
    /* NO CACHE LIBRARY OVERRIDDEN, AS FAR AS THE RUNTIMES ARE TOLD (12-02). The runtime's shared cache holds the host's
       libsystem_kernel, _platform and _pthread as they were where it was built, and dyld_sim loads this host's own,
       which differ: dyld_shared_cache_some_image_overridden() is then true, and on that answer the Swift runtime stops
       trusting dyld's prebuilt protocol conformance tables (each conformance not yet cached then scanned the records of
       all 314 images: 13.6% of the Music app's running time while it switched tabs) and libobjc its shared cache
       optimizations. Those three libraries carry no Swift or ObjC metadata, so the tables hold for everything else: the
       answer is no (mov w0, #0; ret). ARM2X86_SIM_OVERRIDES=1 keeps dyld's own. */
    if (!getenv("ARM2X86_SIM_OVERRIDES")) {
        extern unsigned long a2x_fg_symbol(const char *path, const char *name);
        unsigned long ov = a2x_fg_symbol(dsim, "__ZN5dyld44APIs39dyld_shared_cache_some_image_overriddenEv");
        uint32_t *at = ov ? (uint32_t *)(uintptr_t)(DYLDSIM_BASE + ov) : 0;
        unsigned long pg = (unsigned long)at & ~0xfffUL;
        if (at && !mprotect((void *)pg, 0x2000, PROT_READ | PROT_WRITE)) {
            at[0] = 0x52800000;                     /* mov w0, #0 */
            at[1] = 0xd65f03c0;                     /* ret */
            mprotect((void *)pg, 0x2000, PROT_READ | PROT_EXEC);
            T("dyld_shared_cache_some_image_overridden -> no\n");
        }
    }
    {
        extern unsigned long a2x_fg_symbol(const char *path, const char *name);
        unsigned long off = a2x_fg_symbol(dsim, "__dyld_sim_prepare");
        if (!off) { fprintf(stderr, "[fullguest] __dyld_sim_prepare not found in %s\n", dsim); return 73; }
        prepare = DYLDSIM_BASE + off;
    }

    /* the stack, and on it the kernel's block: [header][argc][argv...][0][envp...][0][apple...][0], strings above */
    void *stk = mmap((void *)(DYLDSIM_BASE - STACK_SIZE - 0x100000), STACK_SIZE, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stk == MAP_FAILED) { perror("[fullguest] stack"); return 74; }
    note((unsigned long)stk, STACK_SIZE);
    char *top = (char *)stk + STACK_SIZE;
    int nenv = 0; while (envp[nenv]) nenv++;
    char **sargv = malloc(sizeof(char *) * (gargc + 1)), **senv = malloc(sizeof(char *) * (nenv + 6)), *sapple[32];
    char rootenv[4200], ep[4200];
    for (int i = 0; i < gargc; i++) sargv[i] = put_str(&top, gargv[i]);
    int ne = 0;
    snprintf(rootenv, sizeof rootenv, "DYLD_ROOT_PATH=%s", root);
    senv[ne++] = put_str(&top, rootenv);
    /* the host's own DYLD_* and A2X_* stay out; A2X_SIMENV_X=v reaches the guest as X=v (DYLD_PRINT_* for dyld_sim's
       own logging, without the host's dyld printing too) */
    {
        extern int a2x_fg_echo;   /* guest_sys.c */
        const char *v = getenv("ARM2X86_FG_ECHO_STDERR");
        static char list[1024];               /* =@<file>: the list read as each process starts, so it can change */
        if (v && v[0] == '@') {               /* while the device runs (and one daemon restarted to pick it up) */
            int fd = open(v + 1, O_RDONLY);
            ssize_t n = fd >= 0 ? read(fd, list, sizeof list - 1) : -1;
            if (fd >= 0) close(fd);
            list[n > 0 ? n : 0] = 0;
            list[strcspn(list, "\r\n")] = 0;
            v = list;
        }
        a2x_fg_echo = v && !strcmp(v, "1");
        for (const char *w = v; w && *w && !a2x_fg_echo; w += strcspn(w, ","), w += *w == ',') {
            size_t n = strcspn(w, ",");
            for (const char *g = gpath; n && *g; g++) if (!strncmp(g, w, n)) { a2x_fg_echo = 1; break; }
        }
        if (a2x_fg_echo) senv[ne++] = put_str(&top, "OS_ACTIVITY_DT_MODE=YES");
    }
    /* THE PROGRAM'S OWN PATH FOR CoreFoundation. The kernel knows this process as this host, and CFBundle's main bundle
       followed it: SpringBoard read no BSServiceDomains from its Info.plist ("must have a valid domain for
       com.apple.frontboard.system-service", Domains = (empty)). CFProcessPath is CF's own override; a2x_fg_exec_rewrite
       keeps it out of the children, which get their own here. */
    {
        char cpp[4200];
        snprintf(cpp, sizeof cpp, "CFProcessPath=%s", gpath);
        senv[ne++] = put_str(&top, cpp);
    }
    for (int i = 0; i < nenv; i++) {
        if (!strncmp(envp[i], "A2X_SIMENV_", 11)) senv[ne++] = put_str(&top, envp[i] + 11);
        /* what a simulator can run is arm64 here: CoreSimulator, on an Intel Mac, tells every process x86_64, and
           macho_best_slice (installd) refused every app ("does not contain code for any platform and CPU architecture
           combination that is runnable on this device") */
        else if (!strncmp(envp[i], "SIMULATOR_ARCHS=", 16)) senv[ne++] = put_str(&top, "SIMULATOR_ARCHS=arm64");
        else if (strncmp(envp[i], "A2X_", 4) && strncmp(envp[i], "DYLD_", 5) && strncmp(envp[i], "CFProcessPath=", 14))
            senv[ne++] = put_str(&top, envp[i]);
    }
    /* THE APPLE STRINGS. The kernel puts more after the environment than the executable's path, and the guest's libSystem
       initializers read them: libpthread stops with "Token from the kernel is 0" without ptr_munge, libc takes its stack
       guard and libmalloc its entropy from here. This process was given a real set at exec (after its own envp); they are
       passed on, the path and the main stack replaced with the guest's. */
    int na = 0;
    snprintf(ep, sizeof ep, "executable_path=%s", gpath);
    sapple[na++] = put_str(&top, ep);
    {
        char ms[160];
        snprintf(ms, sizeof ms, "main_stack=0x%lx,0x%lx,0x%lx,0x%lx", (unsigned long)stk + STACK_SIZE, STACK_SIZE,
                 (unsigned long)stk, 0x1000UL);
        sapple[na++] = put_str(&top, ms);
        /* the secrets are made here, as the kernel makes them: this process's own copies were scrubbed by its libSystem
           as soon as it had read them (ptr_munge= and th_port= come back empty) */
        uint64_t r[4];
        arc4random_buf(r, sizeof r);
        char v[96];
        snprintf(v, sizeof v, "ptr_munge=0x%llx", (unsigned long long)(r[0] | 1)); sapple[na++] = put_str(&top, v);
        snprintf(v, sizeof v, "stack_guard=0x%llx", (unsigned long long)(r[1] | 0x100)); sapple[na++] = put_str(&top, v);
        snprintf(v, sizeof v, "malloc_entropy=0x%llx,0x%llx", (unsigned long long)r[2], (unsigned long long)r[3]); sapple[na++] = put_str(&top, v);
        snprintf(v, sizeof v, "th_port=0x%x", mach_thread_self()); sapple[na++] = put_str(&top, v);
        {   /* libmalloc's xzone allocator stops without it ("couldn't find executable_boothash"); the host's own copy is
               not always left readable. The kernel's is stable for one binary in one boot: so is this, the program's path
               hashed with the boot session */
            char boot[64] = ""; size_t bl = sizeof boot;
            sysctlbyname("kern.bootsessionuuid", boot, &bl, 0, 0);
            uint64_t h[2] = { 1469598103934665603ULL, 0x84222325cbf29ce4ULL };   /* 32 hex digits: libmalloc reads two */
            for (int k = 0; k < 2; k++) {
                for (const char *c = boot; *c; c++) { h[k] ^= (unsigned char)*c; h[k] *= 1099511628211ULL; }
                for (const char *c = gpath; *c; c++) { h[k] ^= (unsigned char)*c; h[k] *= 1099511628211ULL; }
            }
            snprintf(v, sizeof v, "executable_boothash=%016llx%016llx", (unsigned long long)h[0], (unsigned long long)h[1]);
            sapple[na++] = put_str(&top, v);
        }
        int kn = 0; while (kenv[kn]) kn++;
        for (char **ha = kenv + kn + 1; *ha && na < 30; ha++) {
            const char *eq = strchr(*ha, '=');
            if (!eq || !eq[1]) continue;                 /* a scrubbed one */
            if (strncmp(*ha, "executable_path=", 16) && strncmp(*ha, "main_stack=", 11) && strncmp(*ha, "executable_file=", 16) &&
                strncmp(*ha, "dyld_file=", 10) && strncmp(*ha, "executable_cdhash=", 18) && strncmp(*ha, "arm64e_abi=", 11) &&
                strncmp(*ha, "ptr_munge=", 10) && strncmp(*ha, "stack_guard=", 12) && strncmp(*ha, "malloc_entropy=", 15) &&
                strncmp(*ha, "th_port=", 8) && strncmp(*ha, "executable_boothash=", 20))
                sapple[na++] = put_str(&top, *ha);
        }
    }
    sapple[na] = 0;
    for (int i = 0; i < gargc; i++) T("argv[%d] %s\n", i, sargv[i]);
    if (getenv("ARM2X86_FG_TRACE_ENV")) for (int i = 0; i < ne; i++) T("env[%d] %s\n", i, senv[i]);
    for (int i = 0; i < na; i++) T("apple[%d] %s\n", i, sapple[i]);
    top = (char *)((uintptr_t)top & ~15UL);
    int words = 2 + gargc + 1 + ne + 1 + na + 1;
    unsigned long *blk = (unsigned long *)top - words - (words & 1);
    unsigned long *w = blk;
    *w++ = mh;                          /* dyld_sim writes the header here itself (KernelArgs.mainExecutable) */
    *w++ = (unsigned long)gargc;
    unsigned long *argv_at = w;
    for (int i = 0; i < gargc; i++) *w++ = (unsigned long)sargv[i];
    *w++ = 0;
    unsigned long *envp_at = w;
    for (int i = 0; i < ne; i++) *w++ = (unsigned long)senv[i];
    *w++ = 0;
    unsigned long *apple_at = w;
    for (int i = 0; i < na; i++) *w++ = (unsigned long)sapple[i];
    *w++ = 0;

    fill_helpers(dmh);
    /* the thread pointer the interpreter reports until the guest's libpthread sets its own (host.c measures the same) */
    {
        extern unsigned long __arm_tsd_off;
        unsigned long gself = 0, gport = 0;
        __asm__ volatile("movq %%gs:0, %0" : "=r"(gself));
        __asm__ volatile("movq %%gs:0x18, %0" : "=r"(gport));
        __arm_tsd_off = 0;
        for (unsigned long o = 0; o < 2048; o += 8) {
            const unsigned long *w2 = (const unsigned long *)(gself + o);
            if (w2[0] == gself && w2[3] == gport) { __arm_tsd_off = o; break; }
        }
    }
    /* THE MAIN THREAD'S pthread IS dyld's TO PROVIDE. libpthread's __pthread_init takes the main thread from TSD slot 0
          (its self pointer) and initializes that struct in place; on a Mac the host dyld set it up before dyld_sim ran.
          Handed this host's own TSD instead, the guest initialized the host's main-thread pthread with its own layout
          and signature, and the next native pthread_self() died "pthread_t was corrupted" (launchd_sim 11-29). So the
          guest gets a zeroed block of its own: tsd[0] the block itself, tsd[3] the thread's port, as the host's TSD
          carries them, at arm64 libpthread's TSD offset (0xe0; bsdthread_register reports the same, guest_thread.c). */
    {
        extern __thread unsigned long a2x_guest_tsd;
        enum { PTH_SIZE = 0x4000, PTH_TSD = 0xe0 };
        void *pth = mmap(0, PTH_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (pth == MAP_FAILED) { fprintf(stderr, "[fullguest] no memory for the main thread's pthread\n"); return 74; }
        unsigned long *tsd = (unsigned long *)((char *)pth + PTH_TSD);
        tsd[0] = (unsigned long)pth;
        tsd[3] = mach_thread_self();
        uint64_t tid = 0; pthread_threadid_np(0, &tid);
        *(uint64_t *)((char *)pth + 0xd8) = tid;        /* thread_id, which _pthread_wqthread_setup also fills at 0xd8 */
        a2x_guest_tsd = (unsigned long)tsd;
        extern unsigned long a2x_guest_main_tsd;       /* guest_sys.c: a signal on a thread that never ran the guest */
        a2x_guest_main_tsd = a2x_guest_tsd;
        T("main thread pthread at 0x%lx, TSD 0x%lx\n", (unsigned long)pth, a2x_guest_tsd);
    }
    static unsigned long start_glue;
    unsigned long *sp = blk - 2;        /* the ninth argument, &start_glue, is on the stack */
    sp[0] = (unsigned long)&start_glue;
    __arm_sp = (unsigned long)sp;

    unsigned long xs[32]; _Alignas(16) unsigned char vs[32 * 16];
    memset(xs, 0, sizeof xs); memset(vs, 0, sizeof vs);
    xs[0] = (unsigned long)gargc; xs[1] = (unsigned long)argv_at; xs[2] = (unsigned long)envp_at; xs[3] = (unsigned long)apple_at;
    xs[4] = mh; xs[5] = dmh; xs[6] = DYLDSIM_BASE; xs[7] = (unsigned long)g_helpers; xs[31] = (unsigned long)sp;
    T("calling _dyld_sim_prepare at 0x%lx\n", prepare);
    int r = __arm2x86_interp_run(prepare, xs, vs);
    if (r) { fprintf(stderr, "[fullguest] _dyld_sim_prepare did not complete (reason %d)\n", r); return 75; }
    unsigned long entry = xs[0];
    T("_dyld_sim_prepare returned main 0x%lx, start glue 0x%lx\n", entry, start_glue);

    memset(xs, 0, sizeof xs);
    xs[0] = (unsigned long)gargc; xs[1] = (unsigned long)argv_at; xs[2] = (unsigned long)envp_at; xs[3] = (unsigned long)apple_at;
    xs[31] = (unsigned long)sp;
    r = __arm2x86_interp_run(entry, xs, vs);
    if (r) { fprintf(stderr, "[fullguest] main did not complete (reason %d)\n", r); return 76; }
    unsigned long status = xs[0];
    T("main returned %lu\n", status);
    if (start_glue) {                   /* the glue calls exit(status): atexit handlers, stdio flush, all guest */
        memset(xs, 0, sizeof xs); xs[0] = status; xs[31] = (unsigned long)sp;
        __arm2x86_interp_run(start_glue, xs, vs);
    }
    return (int)status;
}

/* ── processes the guest starts ───────────────────────────────────────────────────────────────────────────────── */

/* 1 if path is an arm64 program built for the iOS simulator (LC_BUILD_VERSION platform 7) */
static int sim_program(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    long base = arm64_slice(fd);
    int yes = 0;
    struct mh64 h;
    if (base >= 0 && pread(fd, &h, sizeof h, base) == sizeof h && h.magic == 0xfeedfacf && h.sizeofcmds < (1u << 20)) {
        char *cmds = malloc(h.sizeofcmds);
        if (cmds && pread(fd, cmds, h.sizeofcmds, base + sizeof h) == (ssize_t)h.sizeofcmds) {
            const char *p = cmds;
            for (uint32_t i = 0; i < h.ncmds; i++, p += ((const struct lc *)p)->cmdsize)
                if (((const struct lc *)p)->cmd == 0x32 && ((const uint32_t *)p)[2] == 7) { yes = 1; break; }
        }
        free(cmds);
    }
    close(fd);
    return yes;
}

/* A SIMULATOR PROGRAM THE GUEST STARTS RUNS IN THIS HOST TOO. Passed to the kernel, an arm64 exec goes through Liberator's
   hook to its ordinary interpreter, which binds to native libraries and cannot run a simulator program. So posix_spawn,
   execve and __mac_execve of one are rewritten to start this host instead, in dispatched mode (the program in A2X_GUEST,
   argv untouched, argv[0] included) with full-guest mode and the runtime root in the environment, and this host's own
   switches (ARM2X86_*, A2X_FULLGUEST_TRACE, A2X_FG_LOG, A2X_FG_SLOTS*, A2X_PROF*) carried over, after the program's own environment so
   a value the guest set (launchctl setenv, SIMCTL_CHILD_) wins. Without A2X_FG_SLOTS here a switch given to launchd_sim's
   host never reached the program it names (11-30: SpringBoard ran interpreted on a fresh boot). Anything else is left
   to the kernel. A2X_PROF and A2X_PROF_ONLY came over only from 12-01: a profile asked of launchd_sim's host never
   reached backboardd. Returns 1 if the call's arguments in s were rewritten; the caller performs the call either way. */
int a2x_fg_exec_rewrite(a64 *s, long num) {
    int pi = num == 244 ? 1 : 0, ei = num == 244 ? 4 : 2;
    const char *path = (const char *)(uintptr_t)s->x[pi];
    if (!path || !sim_program(path)) return 0;
    static char self[4096];
    uint32_t n = sizeof self;
    if (!self[0] && _NSGetExecutablePath(self, &n) != 0) return 0;
    if (trace && num == 244 && s->x[2]) {
        /* struct _posix_spawn_args_desc: attr (size, ptr) at 0, file actions at 16, port actions at 32; the port actions
           are { int alloc, count; { int type; u32 mask; mach_port_t port; int behavior, flavor, which; } [] } */
        const unsigned long *ad = (const unsigned long *)(uintptr_t)s->x[2];
        const int *pa = (const int *)(uintptr_t)ad[5];
        T("posix_spawn attr %#lx bytes, file actions %#lx, port actions %#lx bytes\n", ad[0], ad[2], ad[4]);
        /* file actions: { int alloc, count; { int type; int fd; union { { int oflag; mode_t mode; char path[1024]; },
           int newfd, ... } } [] }, 1040 bytes each: 0 open, 1 close, 2 dup2, 3 inherit, 4 fileport_dup2, 7 close_from */
        const int *fa = (const int *)(uintptr_t)ad[3];
        if (fa && ad[2]) for (int i = 0; i < fa[1] && i < 8; i++) {
            const int *q = (const int *)((const char *)(fa + 2) + i * 1040);
            T("  file action %d: type %d fd %d arg %d%s%s\n", i, q[0], q[1], q[2], q[0] == 0 ? " path " : "",
              q[0] == 0 ? (const char *)(q + 4) : "");
        }
        if (pa && ad[4]) for (int i = 0; i < pa[1] && i < 40; i++) {
            const int *q = pa + 2 + i * 6;
            if (q[0] != 3) T("  port action %d: type %d mask %#x port %#x behavior %d flavor %d which %d\n", i, q[0], (unsigned)q[1],
              (unsigned)q[2], q[3], q[4], q[5]);
        }
    }
    char **env = (char **)(uintptr_t)s->x[ei];
    int ne = 0; while (env && env[ne]) ne++;
    extern char **environ;
    int nh = 0; while (environ[nh]) nh++;
    char **out = malloc(sizeof(char *) * (ne + nh + 8));
    if (!out) return 0;
    int k = 0;
    for (int i = 0; i < ne; i++)
        if (strncmp(env[i], "A2X_GUEST=", 10) && strncmp(env[i], "A2X_FULLGUEST", 13) && strncmp(env[i], "A2X_SIM_ROOT=", 13) &&
            strncmp(env[i], "CFProcessPath=", 14))
            out[k++] = env[i];
    char *g = malloc(strlen(path) + 16), *r = malloc(strlen(g_root) + 16);
    sprintf(g, "A2X_GUEST=%s", path);
    sprintf(r, "A2X_SIM_ROOT=%s", g_root);
    out[k++] = g; out[k++] = r; out[k++] = "A2X_FULLGUEST=1";
    for (int i = 0; i < nh; i++)
        if (!strncmp(environ[i], "ARM2X86_", 8) || !strncmp(environ[i], "A2X_FULLGUEST_TRACE=", 20) ||
            !strncmp(environ[i], "A2X_FG_LOG=", 11) || !strncmp(environ[i], "A2X_FG_SLOTS", 12) ||
            !strncmp(environ[i], "A2X_PROF", 8)) out[k++] = environ[i];
    out[k] = 0;
    T("%s %s -> this host (full-guest)\n", num == 244 ? "posix_spawn" : "exec", path);
    s->x[pi] = (unsigned long)self;
    s->x[ei] = (unsigned long)out;
    return 1;
}
