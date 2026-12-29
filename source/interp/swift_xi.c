/* swift_xi.c - lets native Optional witnesses read a nested-none value written by arm64 guest code.
 *
 * reuses: sl_display.c (same copy-on-write protect, patch, restore in this process only; Apple's files stay stock).
 * new-because: no existing host piece corrects a Swift enum tag; the difference sits in compiled Swift ABI, not in any import.
 *
 * THE DIFFERENCE, measured with one Swift source on both architectures: a heap reference's spare values are index << 1
 * on x86_64 (bit 0 is reserved for tagged pointers) and plain index on arm64. T?.none is index 0 and matches. T??.none is word 1
 * on arm64 and word 2 on x86_64. Native code reads word 1 as a real pointer, so Control Center died on address 0x11 comparing a
 * Text whose modifiers array was the word 1.
 * THE FIX: every Optional in the process shares one get witness and one enum tag witness (measured on Int, String, Bool, Text,
 * nested Text and ModifiedContent). Each starts with a 16-byte thunk, which now comes here first. A word that is below 2^31 and
 * odd in a heap reference's spare-value slot cannot be a valid reference, so it is an arm64 index, and the native witness reads a
 * private copy holding index << 1. The value itself is never written: guest code still reads what it wrote.
 * NOT COVERED: an even small word is ambiguous (arm64 index 2 reads as x86_64 index 1, which is T??.none read for T???.none and
 * stays a none); native concrete code that inlines its own tag test; a value native code writes and guest code then reads.
 */
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned (*sxi_get_t)(const void *, unsigned, const void *);
typedef unsigned (*sxi_tag_t)(const void *, const void *);
typedef void (*sxi_store_t)(void *, unsigned, unsigned, const void *);
typedef void (*sxi_inject_t)(void *, unsigned, const void *);
typedef struct { const void *v; unsigned long s; } sxi_mr_t;

#define SXI_OPTIONAL_KIND 0x202ul
#define SXI_STRUCT_KIND   0x200ul
#define SXI_ENUM_KIND     0x201ul
#define SXI_MAX_PAYLOAD   2048ul   /* chosen: a stack buffer per first sight of a type; a larger payload keeps native behaviour */
#define SXI_TABLE         8192u    /* chosen: a full table only costs a recount, never a wrong answer */
#define SXI_PROBES        8u

static sxi_get_t sxi_get_real;
static sxi_tag_t sxi_tag_real;
static sxi_store_t sxi_store_real;
static sxi_inject_t sxi_inject_real;
static sxi_get_t sxi_str_get_real;
static sxi_store_t sxi_str_store_real;
static uintptr_t sxi_core_lo, sxi_core_hi;
static _Atomic uint64_t sxi_table[SXI_TABLE];
static _Atomic int sxi_logged;
static __thread int sxi_in_measure;
static __thread int sxi_in_store;

static inline int sxi_in_core_text(const void *p) {
    uintptr_t a = (uintptr_t)p;
    return sxi_core_lo && a >= sxi_core_lo && a < sxi_core_hi;
}

static inline int sxi_in_guest_img(const void *p) {
    unsigned long a = (unsigned long)(uintptr_t)p;
    return a >= 0x100000000ul && a < 0x360000000ul;
}

static inline int sxi_in_host_text(const void *p) {
    unsigned long a = (unsigned long)(uintptr_t)p;
    return a >= 0x400000000ul && a < 0x400600000ul;
}

/* The offset of the word holding a heap reference's spare values, or -1. Asks the payload's own store witness: two consecutive
   spare values must land in one aligned word, two apart, with every other byte untouched. Raw pointers step by 1 and Bool lives
   in a byte; both fail this and keep native behaviour. */
static int sxi_slot_measure(const void *self) {
    const void *payload = ((const void *const *)self)[2];
    const unsigned long *pw = *(const unsigned long *const *)((const char *)payload - 8);
    unsigned long size = pw[8];
    unsigned xi = (unsigned)(pw[10] >> 32);
    if (xi < 3 || size < 8 || size > SXI_MAX_PAYLOAD) return -1;
    _Alignas(16) unsigned char a[SXI_MAX_PAYLOAD], b[SXI_MAX_PAYLOAD];
    memset(a, 0, size); memset(b, 0, size);
    sxi_store_t st = (sxi_store_t)pw[7];
    sxi_in_measure++;
    st(a, 2, 3, payload); st(b, 3, 3, payload);
    sxi_in_measure--;
    int slot = -1;
    for (unsigned long o = 0; o + 8 <= size; o += 8) {
        uint64_t x, y;
        memcpy(&x, a + o, 8); memcpy(&y, b + o, 8);
        if (x == y) { if (x) return -1; continue; }
        if (slot >= 0 || (x & 1) || y != x + 2) return -1;
        slot = (int)o;
    }
    for (unsigned long o = size & ~7ul; o < size; o++) if (a[o] != b[o] || a[o]) return -1;
    return slot;
}

/* True if Optional<Payload>'s payload is a native SwiftUI/SwiftUICore nominal type (e.g.
   LimitedAvailabilityToolbarContent, TupleToolbarContent, ModifiedContent) whose concrete
   x86_64 code in SwiftUI/SwiftUICore expects x86_64 extra inhabitants (2), not arm64 (1). */
static int sxi_is_swiftui_payload(const void *self) {
    const void *payload = ((const void *const *)self)[2];
    if (!payload) return 0;
    unsigned long kind = *(const unsigned long *)payload;
    if (kind == SXI_STRUCT_KIND || kind == SXI_ENUM_KIND) {
        const void *desc = ((const void *const *)payload)[1];
        if (sxi_in_guest_img(desc) || sxi_in_core_text(desc)) return 0;
        Dl_info di;
        if (dladdr(desc, &di) && di.dli_fname && strstr(di.dli_fname, "SwiftUI")) return 1;
    }
    return 0;
}

static int sxi_slot_info(const void *self, int *is_swiftui) {
    uint64_t key = (uint64_t)self;
    unsigned h = (unsigned)((key >> 4) ^ (key >> 17)) % SXI_TABLE;
    for (unsigned i = 0; i < SXI_PROBES; i++) {
        uint64_t e = atomic_load_explicit(&sxi_table[(h + i) % SXI_TABLE], memory_order_relaxed);
        if (!e) break;
        if ((e >> 16) == key) {
            if (is_swiftui) *is_swiftui = (int)((e >> 12) & 1);
            return (int)(e & 0xfff) - 1;
        }
    }
    int slot = sxi_slot_measure(self);
    int sui = (slot >= 0) ? sxi_is_swiftui_payload(self) : 0;
    uint64_t ne = (key << 16) | ((uint64_t)(sui & 1) << 12) | (uint64_t)((slot + 1) & 0xfff);
    for (unsigned i = 0; i < SXI_PROBES; i++) {
        uint64_t zero = 0;
        if (atomic_compare_exchange_strong(&sxi_table[(h + i) % SXI_TABLE], &zero, ne) || zero == ne) break;
    }
    if (is_swiftui) *is_swiftui = sui;
    return slot;
}

static int sxi_slot(const void *self) {
    return sxi_slot_info(self, NULL);
}

static void sxi_log(const void *self, uint64_t w, int slot) {
    if (atomic_fetch_add_explicit(&sxi_logged, 1, memory_order_relaxed) >= 4) return;
    typedef struct { const char *p; size_t n; } tn_t;
    tn_t (*nm)(const void *, int) = (tn_t (*)(const void *, int))dlsym(RTLD_DEFAULT, "swift_getTypeName");
    tn_t t = { "?", 1 };
    if (nm) t = nm(self, 1);
    fprintf(stderr, "[host] nested none from arm64 word %llu slot %d pid %d type %.*s\n", (unsigned long long)w, slot, getpid(), (int)(t.n > 200 ? 200 : t.n), t.p);
}

/* The value to hand the native witness: the original, or buf holding the x86_64 form of an arm64 spare value. */
static const void *sxi_view(const void *value, const void *self, unsigned char *buf) {
    if (*(const unsigned long *)self != SXI_OPTIONAL_KIND) return value;
    int slot = sxi_slot(self);
    if (slot < 0) return value;
    uint64_t w;
    memcpy(&w, (const char *)value + slot, 8);
    if (!(w & 1) || w >= 0x80000000ull) return value;
    const unsigned long *vwt = *(const unsigned long *const *)((const char *)self - 8);
    unsigned long sz = vwt[8];
    if (sz > SXI_MAX_PAYLOAD) sz = (unsigned long)slot + 8;
    memcpy(buf, value, sz);
    uint64_t x = w << 1;
    memcpy(buf + slot, &x, 8);
    sxi_log(self, w, slot);
    return buf;
}

/* After native Optional storeEnumTagSinglePayload / destructiveInjectEnumTag writes a nonzero even
   x86_64 extra inhabitant (index << 1, e.g. 2 for T??.none) into a heap-reference slot, convert it
   to arm64 format (index, e.g. 1) when called from guest code or on a guest-defined type/tuple so
   concrete arm64 guest checks (`cmp x1, #1`) match while native generic readers still decode it
   through sxi_view above. */
/* Walk caller frames ONLY while inside libswiftCore.dylib to verify whether guest code
   (via a2xhost-mac) invoked $sSqwst/$sSqwui directly or through a libswiftCore generic
   (e.g. Dictionary.subscript, Array.first, Optional.map). Stops immediately on any frame
   in SwiftUI / SwiftUICore / AppKit / Foundation so native framework Optionals are NEVER altered. */
static int sxi_caller_is_guest_or_stdlib(const void *ra0, const void *store_fp) {
    if (sxi_in_host_text(ra0)) return 1;
    if (!sxi_in_core_text(ra0)) return 0;
    /* Step out of sxi_store/sxi_inject's own frame first so we never mistake our own
       return address inside a2xhost-mac for a guest caller. */
    uintptr_t fp = (uintptr_t)store_fp;
    if (!fp || (fp & 7)) return 0;
    uintptr_t parent = ((const uintptr_t *)fp)[0];
    if (parent <= fp || parent - fp > 65536) return 0;
    fp = parent;
    for (int d = 0; d < 8 && fp && !(fp & 7); d++) {
        uintptr_t nfp = ((const uintptr_t *)fp)[0];
        uintptr_t ra  = ((const uintptr_t *)fp)[1];
        if (sxi_in_host_text((const void *)ra)) return 1;
        if (!sxi_in_core_text((const void *)ra)) return 0;
        if (nfp <= fp || nfp - fp > 65536) break;
        fp = nfp;
    }
    return 0;
}

static void sxi_fixup_store(void *value, const void *self, const void *retaddr, const void *store_fp, int is_inject) {
    if (sxi_in_measure) return;
    if (*(const unsigned long *)self != SXI_OPTIONAL_KIND) return;
    /* In sxi_store ($sSqwst), `self` IS the inner Optional<T> whose VWT[6] is our hooked $sSqwet
       (storing an outer enum tag like Optional<Optional<T>>.none).
       In sxi_inject ($sSqwui), `self` is the outer Optional<Payload>, so require Payload to be
       SXI_OPTIONAL_KIND (so Payload's VWT[6] is our hooked $sSqwet, never an unhooked native enum/tuple). */
    if (is_inject) {
        const void *payload = ((const void *const *)self)[2];
        if (!payload || *(const unsigned long *)payload != SXI_OPTIONAL_KIND) return;
    }
    /* Strict caller check: ONLY when called directly by guest code or through pure libswiftCore
       generics (Dictionary, Array.first, Optional, etc.). Never alter values created inside
       SwiftUI / SwiftUICore / AppKit / Foundation frames. */
    if (!sxi_caller_is_guest_or_stdlib(retaddr, store_fp)) return;
    int is_sui = 0;
    int slot = sxi_slot_info(self, &is_sui);
    if (slot < 0 || is_sui) return;
    uint64_t w;
    memcpy(&w, (const char *)value + slot, 8);
    if (!w || (w & 1) || w >= 0x80000000ull) return;
    uint64_t arm_w = w >> 1;
    memcpy((char *)value + slot, &arm_w, 8);
}

static unsigned sxi_get(const void *value, unsigned n, const void *self) {
    _Alignas(16) unsigned char buf[SXI_MAX_PAYLOAD + 8];
    return sxi_get_real(sxi_view(value, self, buf), n, self);
}

static unsigned sxi_tag(const void *value, const void *self) {
    _Alignas(16) unsigned char buf[SXI_MAX_PAYLOAD + 8];
    return sxi_tag_real(sxi_view(value, self, buf), self);
}

__attribute__((noinline))
static void sxi_store(void *value, unsigned whichCase, unsigned emptyCases, const void *self) {
    const void *ra = __builtin_return_address(0);
    const void *fp = __builtin_frame_address(0);
    sxi_in_store++;
    sxi_store_real(value, whichCase, emptyCases, self);
    sxi_in_store--;
    if (whichCase > 0 && sxi_in_store == 0) sxi_fixup_store(value, self, ra, fp, 0);
}

__attribute__((noinline))
static void sxi_inject(void *value, unsigned whichCase, const void *self) {
    const void *ra = __builtin_return_address(0);
    const void *fp = __builtin_frame_address(0);
    sxi_in_store++;
    sxi_inject_real(value, whichCase, self);
    sxi_in_store--;
    if (whichCase > 0 && sxi_in_store == 0) sxi_fixup_store(value, self, ra, fp, 1);
}

/* Direct String ($ss11_StringGutsVwet / $ss11_StringGutsVwst) hooks:
 * At -O, Swift inlines swift_storeEnumTagSinglePayloadGeneric / swift_getEnumTagSinglePayloadGeneric
 * inside guest generic enums (e.g. ChatThreadScrollPosition<ID>) so their VWT[6]/VWT[7] directly
 * invoke String->VWT[6]/VWT[7] ($ss11_StringGutsVwet / $ss11_StringGutsVwst) with whichCase >= 2.
 * - On read: an odd word < 2^31 at String._object (+8) can NEVER be a valid x86_64 String or x86_64
 *   extra inhabitant, so decoding (w << 1) in a stack copy is unconditionally safe for all callers.
 * - On store: ONLY when invoked directly by guest code (ra in a2xhost-mac) at outermost nesting
 *   (sxi_in_store == 0) and !sxi_in_measure, convert nonzero even x86_64 extra inhabitant (w >> 1)
 *   to arm64 form so concrete arm64 guest checks (`cmp x1, #1`) match. Native callers stay untouched. */
static unsigned sxi_str_get(const void *value, unsigned emptyCases, const void *self) {
    if (value && emptyCases > 0) {
        uint64_t w;
        memcpy(&w, (const char *)value + 8, 8);
        if ((w & 1) && w < 0x80000000ull) {
            uint64_t tmp[2];
            memcpy(tmp, value, 16);
            tmp[1] = w << 1;
            return sxi_str_get_real(tmp, emptyCases, self);
        }
    }
    return sxi_str_get_real(value, emptyCases, self);
}

__attribute__((noinline))
static void sxi_str_store(void *value, unsigned whichCase, unsigned emptyCases, const void *self) {
    const void *ra = __builtin_return_address(0);
    sxi_in_store++;
    sxi_str_store_real(value, whichCase, emptyCases, self);
    sxi_in_store--;
    if (value && whichCase >= 2 && !sxi_in_measure && sxi_in_store == 0 && sxi_in_host_text(ra)) {
        uint64_t w;
        memcpy(&w, (const char *)value + 8, 8);
        if (w && !(w & 1) && w < 0x80000000ull) {
            uint64_t arm_w = w >> 1;
            memcpy((char *)value + 8, &arm_w, 8);
        }
    }
}

/* The real function behind a thunk: push rbp; mov rbp,rsp; pop rbp; jmp rel32; 6-byte nop. 0 when the bytes differ. */
static void *sxi_thunk_target(const unsigned char *t) {
    static const unsigned char head[6] = { 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xe9 };
    static const unsigned char tail[6] = { 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00 };
    if (memcmp(t, head, 6) || memcmp(t + 10, tail, 6)) return 0;
    int32_t rel;
    memcpy(&rel, t + 6, 4);
    return (void *)(t + 10 + rel);
}

static int sxi_patch(unsigned char *t, void *to) {
    unsigned char code[14] = { 0xff, 0x25, 0, 0, 0, 0 };   /* jmp *0(%rip); the address follows */
    memcpy(code + 6, &to, 8);
    mach_vm_address_t pg = (mach_vm_address_t)t & ~(mach_vm_address_t)(vm_page_size - 1);
    mach_vm_size_t len = ((mach_vm_address_t)t + sizeof code - pg + vm_page_size - 1) & ~(mach_vm_size_t)(vm_page_size - 1);
    kern_return_t kr = mach_vm_protect(mach_task_self(), pg, len, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr) { fprintf(stderr, "[swiftxi] REFUSED: mach_vm_protect rw: %s\n", mach_error_string(kr)); return 0; }
    memcpy(t, code, sizeof code);
    kr = mach_vm_protect(mach_task_self(), pg, len, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr) fprintf(stderr, "[swiftxi] restoring r-x FAILED: %s\n", mach_error_string(kr));
    return 1;
}

/* Called once for every guest before guest code runs. Foundation already brought the runtime in, so nothing new is loaded. */
void a2x_swiftxi_arm(void) {
    if (getpid() == 1) return;
    const char *off = A2X_DBGENV("A2X_SWIFTXI");
    if (off && off[0] == '0') return;
    void *core = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_NOW | RTLD_NOLOAD);
    if (!core) return;
    sxi_mr_t (*opt)(unsigned long, const void *) = (sxi_mr_t (*)(unsigned long, const void *))dlsym(core, "$sSqMa");
    const void *si = dlsym(core, "$sSiN"), *ss = dlsym(core, "$sSSN");
    if (!opt || !si || !ss) { fprintf(stderr, "[swiftxi] REFUSED: runtime symbols missing\n"); return; }
    const void *oi = opt(0, si).v, *os = opt(0, ss).v;
    const unsigned long *a = *(const unsigned long *const *)((const char *)oi - 8), *b = *(const unsigned long *const *)((const char *)os - 8);
    if (a[6] != b[6] || a[11] != b[11]) { fprintf(stderr, "[swiftxi] REFUSED: Optional witnesses are not shared\n"); return; }
    unsigned char *tg = (unsigned char *)a[6], *tt = (unsigned char *)a[11];
    void *rg = sxi_thunk_target(tg), *rt = sxi_thunk_target(tt);
    if (!rg || !rt) { fprintf(stderr, "[swiftxi] REFUSED: witness entry bytes differ, nothing changed\n"); return; }
    sxi_get_real = (sxi_get_t)rg;
    sxi_tag_real = (sxi_tag_t)rt;
    if (sxi_patch(tg, (void *)sxi_get)) sxi_patch(tt, (void *)sxi_tag);
    {
        Dl_info cdi;
        if (dladdr((const void *)si, &cdi) && cdi.dli_fbase) {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)cdi.dli_fbase;
            const struct load_command *lc = (const struct load_command *)(const void *)(mh + 1);
            for (uint32_t i = 0; mh->magic == MH_MAGIC_64 && i < mh->ncmds; i++) {
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *sc = (const struct segment_command_64 *)(const void *)lc;
                    if (!strcmp(sc->segname, "__TEXT")) {
                        sxi_core_lo = (uintptr_t)mh;
                        sxi_core_hi = sxi_core_lo + (uintptr_t)sc->vmsize;
                        break;
                    }
                }
                lc = (const struct load_command *)(const void *)((const char *)lc + lc->cmdsize);
            }
        }
    }
    if (a[7] == b[7] && a[13] == b[13]) {
        unsigned char *ts = (unsigned char *)a[7], *ti = (unsigned char *)a[13];
        void *rs = sxi_thunk_target(ts), *ri = sxi_thunk_target(ti);
        if (rs && ri) {
            sxi_store_real = (sxi_store_t)rs;
            sxi_inject_real = (sxi_inject_t)ri;
            if (sxi_patch(ts, (void *)sxi_store)) sxi_patch(ti, (void *)sxi_inject);
        }
    }
    {
        const unsigned long *sw = *(const unsigned long *const *)((const char *)ss - 8);
        unsigned char *stg = (unsigned char *)sw[6], *sts = (unsigned char *)sw[7];
        void *rsg = sxi_thunk_target(stg), *rss = sxi_thunk_target(sts);
        if (rsg && rss) {
            sxi_str_get_real = (sxi_get_t)rsg;
            sxi_str_store_real = (sxi_store_t)rss;
            if (sxi_patch(stg, (void *)sxi_str_get)) sxi_patch(sts, (void *)sxi_str_store);
        }
    }
}


/* ==== GENERIC GUEST ENUM/STRUCT SINGLE-PAYLOAD EXTRA-INHABITANT BRIDGES ==========================================
 * A guest generic enum (e.g. `enum ChatThreadScrollPosition<ID> { case anchored(id: ID, offset: CGFloat); case bottom }`)
 * compiles its own arm64 VWT witnesses (`wet`/`wst`) calling `_swift_getEnumTagSinglePayloadGeneric` and
 * `_swift_storeEnumTagSinglePayloadGeneric` in libswiftCore.dylib. Because those runtime functions run x86_64
 * element witnesses (e.g. String), storing `Optional<ChatThreadScrollPosition<String>>.none` writes x86_64 `2`
 * instead of arm64 `1`, which concrete arm64 guest checks (`cmp x1, #1`) misread as `.some` and crash in
 * `swift_retain(0)` (SIGSEGV fault 0x8).
 * Routing the guest's GOT imports of these two functions through rf_table.h fixes every guest generic enum/struct
 * symmetrically (both store and read) with ZERO effect on native SwiftUI/AppKit/Foundation types. */
extern __thread unsigned char __arm2x86_rf[];
#define SXI_RX(i) (((uint64_t *)__arm2x86_rf)[i])

typedef unsigned (*sxi_gget_t)(const void *, unsigned, const void *, void *);
typedef void (*sxi_gstore_t)(void *, unsigned, unsigned, const void *, void *);

static int sxi_slot_measure_type(const void *type) {
    if (!type) return -1;
    const unsigned long *tw = *(const unsigned long *const *)((const char *)type - 8);
    if (!tw) return -1;
    unsigned long size = tw[8];
    unsigned xi = (unsigned)(tw[10] >> 32);
    if (xi < 3 || size < 8 || size > SXI_MAX_PAYLOAD) return -1;
    _Alignas(16) unsigned char a[SXI_MAX_PAYLOAD], b[SXI_MAX_PAYLOAD];
    memset(a, 0, size); memset(b, 0, size);
    sxi_store_t st = (sxi_store_t)tw[7];
    if (!st) return -1;
    sxi_in_measure++;
    st(a, 2, 3, type); st(b, 3, 3, type);
    sxi_in_measure--;
    int slot = -1;
    for (unsigned long o = 0; o + 8 <= size; o += 8) {
        uint64_t x, y;
        memcpy(&x, a + o, 8); memcpy(&y, b + o, 8);
        if (x == y) { if (x) return -1; continue; }
        if (slot >= 0 || (x & 1) || y != x + 2) return -1;
        slot = (int)o;
    }
    for (unsigned long o = size & ~7ul; o < size; o++) if (a[o] != b[o] || a[o]) return -1;
    return slot;
}

static int sxi_slot_for_type(const void *type) {
    /* Bit 0 = 1 keeps direct type keys disjoint from Optional<T> entries (which carry bit-12 SwiftUI flag). */
    uint64_t key = (uint64_t)type | 1ull;
    unsigned h = (unsigned)((key >> 4) ^ (key >> 17)) % SXI_TABLE;
    for (unsigned i = 0; i < SXI_PROBES; i++) {
        uint64_t e = atomic_load_explicit(&sxi_table[(h + i) % SXI_TABLE], memory_order_relaxed);
        if (!e) break;
        if ((e >> 16) == key) return (int)(e & 0xfff) - 1;
    }
    int slot = sxi_slot_measure_type(type);
    uint64_t ne = (key << 16) | (uint64_t)((slot + 1) & 0xfff);
    for (unsigned i = 0; i < SXI_PROBES; i++) {
        uint64_t zero = 0;
        if (atomic_compare_exchange_strong(&sxi_table[(h + i) % SXI_TABLE], &zero, ne) || zero == ne) break;
    }
    return slot;
}

void __arm2x86_rf_swift_getEnumTagSinglePayloadGeneric(void) {
    static sxi_gget_t real_fn;
    if (!real_fn) real_fn = (sxi_gget_t)dlsym(RTLD_DEFAULT, "swift_getEnumTagSinglePayloadGeneric");
    const void *value = (const void *)(uintptr_t)SXI_RX(0);
    unsigned emptyCases = (unsigned)SXI_RX(1);
    const void *type = (const void *)(uintptr_t)SXI_RX(2);
    void *getXI = (void *)(uintptr_t)SXI_RX(3);

    _Alignas(16) unsigned char buf[SXI_MAX_PAYLOAD + 8];
    const void *arg_val = value;
    if (value && type && emptyCases > 0 && !sxi_in_measure) {
        int slot = sxi_slot_for_type(type);
        if (slot >= 0) {
            uint64_t w;
            memcpy(&w, (const char *)value + slot, 8);
            if ((w & 1) && w < 0x80000000ull) {
                const unsigned long *tw = *(const unsigned long *const *)((const char *)type - 8);
                unsigned long sz = tw ? tw[8] : (unsigned long)slot + 8;
                if (sz > SXI_MAX_PAYLOAD) sz = (unsigned long)slot + 8;
                memcpy(buf, value, sz);
                uint64_t x = w << 1;
                memcpy(buf + slot, &x, 8);
                arg_val = buf;
            }
        }
    }
    SXI_RX(0) = (uint64_t)real_fn(arg_val, emptyCases, type, getXI);
}

void __arm2x86_rf_swift_storeEnumTagSinglePayloadGeneric(void) {
    static sxi_gstore_t real_fn;
    if (!real_fn) real_fn = (sxi_gstore_t)dlsym(RTLD_DEFAULT, "swift_storeEnumTagSinglePayloadGeneric");
    void *value = (void *)(uintptr_t)SXI_RX(0);
    unsigned whichCase = (unsigned)SXI_RX(1);
    unsigned emptyCases = (unsigned)SXI_RX(2);
    const void *type = (const void *)(uintptr_t)SXI_RX(3);
    void *storeXI = (void *)(uintptr_t)SXI_RX(4);

    sxi_in_store++;
    real_fn(value, whichCase, emptyCases, type, storeXI);
    sxi_in_store--;

    if (value && type && whichCase > 0 && !sxi_in_measure && sxi_in_store == 0) {
        int slot = sxi_slot_for_type(type);
        if (slot >= 0) {
            uint64_t w;
            memcpy(&w, (const char *)value + slot, 8);
            if (w && !(w & 1) && w < 0x80000000ull) {
                uint64_t arm_w = w >> 1;
                memcpy((char *)value + slot, &arm_w, 8);
            }
        }
    }
}

#ifdef SWIFTXI_SELFTEST
/* Run natively on the guest: the same types and words before and after arming, with the guard measured in both directions. */
static int fails;
static void arm(const char *name, unsigned got, unsigned want) {
    printf("%s  %s: got %u want %u\n", got == want ? "ok  " : "FAIL", name, got, want);
    if (got != want) fails++;
}
int main(void) {
    void *core = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_NOW);
    sxi_mr_t (*opt)(unsigned long, const void *) = (sxi_mr_t (*)(unsigned long, const void *))dlsym(core, "$sSqMa");
    sxi_mr_t (*ary)(unsigned long, const void *) = (sxi_mr_t (*)(unsigned long, const void *))dlsym(core, "$sSaMa");
    const void *si = dlsym(core, "$sSiN"), *sb = dlsym(core, "$sSbN");
    const void *as = ary(0, si).v, *o1 = opt(0, as).v, *o2 = opt(0, o1).v, *o3 = opt(0, o2).v, *ob = opt(0, sb).v;
    unsigned long *v2 = *(unsigned long **)((char *)o2 - 8);
    sxi_tag_t tag = (sxi_tag_t)v2[11];
    unsigned long w;
    w = 1; arm("before the fix, native reads arm64 Array??.none as a real value (control)", tag(&w, o2), 0);
    a2x_swiftxi_arm();
    w = 1; arm("arm64 Array??.none reads none", tag(&w, o2), 1);
    w = 2; arm("x86_64 Array??.none still reads none", tag(&w, o2), 1);
    w = 0; arm("Array??.some(.none) is still the payload case", tag(&w, o2), 0);
    w = 0; arm("Array?.none is unchanged", tag(&w, o1), 1);
    w = 1; arm("arm64 word 1 in Array? is treated as a none, never a pointer", tag(&w, o1), 2);
    w = 0x100000001ul; arm("an odd word above 2^31 is left alone (payload)", tag(&w, o2), 0);
    w = 0x7ff800000000ul; arm("a real pointer is the payload case", tag(&w, o2), 0);
    w = 3; arm("arm64 Array???.none, word 3, reads a none layer", tag(&w, o3) != 0, 1);
    unsigned char bv = 3; unsigned long *vb = *(unsigned long **)((char *)ob - 8);
    arm("Bool? byte values are not touched", ((sxi_tag_t)vb[11])(&bv, ob), 2);
    arm("Bool? has no heap slot", (unsigned)(sxi_slot(ob) + 1), 0);
    arm("Array? slot is word 0", (unsigned)sxi_slot(o1), 0);
    printf("%d failed\n", fails);
    return fails != 0;
}
#endif
