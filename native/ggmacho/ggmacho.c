/*
 * ggmacho - Mach-O helpers the macOS 27 driver installer needs on a stock Mac (no developer tools, no Python).
 *
 *   ggmacho addlc   <in> <out> <dylib path>          append one LC_LOAD_DYLIB, using header padding
 *   ggmacho rebuild <cache main> <image path> <out>  rebuild one x86_64 image of a dyld shared cache as a
 *                                                    standalone file dyld loads from disk
 *
 * rebuild keeps every segment at its original address (the code reaches its data at fixed distances) and puts
 * back what the cache changed:
 *   - slide-chain pointers                    -> plain addresses + rebase opcodes
 *   - pre-bound uses of other images          -> bind opcodes, names from the cache's patch table
 *   - GOT slots the cache shared between      -> a segment at those slots' own addresses, bound by name
 *     images (outside this image)
 *   - selector refs into the shared pool      -> the same name in this image's own strings
 *   - method lists naming selectors by offset -> offsets to this image's selector references
 *   - protocol refs to the canonical copies   -> this image's own protocol of the same name
 *   - "optimized by dyld" marks               -> cleared so the ObjC runtime sets the image up
 *   - __DATA_CONST holding selector refs      -> __DATA_DIRTY (the runtime writes them)
 *   - __objc_imageinfo                        -> its own __DATA_CONST segment right after __TEXT, because dyld reads
 *                                                it from the raw file at "address - __TEXT address" before mapping
 * Anything that cannot be placed is listed and the run fails (exit 2): an unplaced pointer is a crash later.
 * Output is byte-identical to the reference implementation (mac/tools/dscx/rebuild.py).
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define PAGE 0x1000ULL
static uint64_t floorp(uint64_t a) { return a & ~(PAGE - 1); }
static uint64_t ceilp(uint64_t a) { return (a + PAGE - 1) & ~(PAGE - 1); }
static uint32_t U32(const uint8_t *b) { uint32_t v; memcpy(&v, b, 4); return v; }
static uint64_t U64(const uint8_t *b) { uint64_t v; memcpy(&v, b, 8); return v; }
static int32_t I32(const uint8_t *b) { int32_t v; memcpy(&v, b, 4); return v; }
static void P32(uint8_t *b, uint32_t v) { memcpy(b, &v, 4); }
static void P64(uint8_t *b, uint64_t v) { memcpy(b, &v, 8); }

static void die(int rc, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); printf("FAIL: "); vprintf(fmt, ap); printf("\n"); va_end(ap); exit(rc);
}
static void *xcalloc(size_t n, size_t s) { void *p = calloc(n ? n : 1, s ? s : 1); if (!p) die(3, "out of memory"); return p; }
static void *xrealloc(void *p, size_t n) { p = realloc(p, n ? n : 1); if (!p) die(3, "out of memory"); return p; }

/* ---------- growable byte buffer ---------- */
typedef struct { uint8_t *p; size_t n, cap; } Buf;
static void bput(Buf *b, const void *d, size_t n) {
    if (b->n + n > b->cap) { b->cap = (b->n + n) * 2 + 64; b->p = xrealloc(b->p, b->cap); }
    memcpy(b->p + b->n, d, n); b->n += n;
}
static void bbyte(Buf *b, uint8_t v) { bput(b, &v, 1); }
static void buleb(Buf *b, uint64_t v) { do { uint8_t c = v & 0x7f; v >>= 7; if (v) c |= 0x80; bbyte(b, c); } while (v); }
static void bsleb(Buf *b, int64_t v) {
    for (;;) { uint8_t c = v & 0x7f; v >>= 7;
        if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40))) { bbyte(b, c); return; } bbyte(b, c | 0x80); }
}
static void bpad(Buf *b, size_t a) { while (b->n % a) bbyte(b, 0); }

/* ======================= addlc ======================= */
static int cmd_addlc(const char *src, const char *dst, const char *path) {
    FILE *f = fopen(src, "rb"); if (!f) die(1, "cannot read %s", src);
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = xcalloc(n, 1); if (fread(b, 1, n, f) != (size_t)n) die(1, "short read"); fclose(f);
    if (U32(b) != 0xfeedfacf) die(1, "not a thin 64-bit Mach-O");
    uint32_t ncmds = U32(b + 16), sizeofcmds = U32(b + 20), off = 32; uint64_t first = 0; int have = 0;
    size_t plen = strlen(path);
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = U32(b + off), cs = U32(b + off + 4);
        if (cmd == 0xc && memmem(b + off + 24, cs - 24, path, plen)) { printf("already loads it\n"); return 1; }
        if (cmd == 0x19) for (uint32_t s = 0; s < U32(b + off + 64); s++) {
            uint32_t o = U32(b + off + 72 + s * 80 + 48);
            if (o && (!have || o < first)) { first = o; have = 1; } }
        off += cs;
    }
    uint32_t cs = (24 + plen + 1 + 7) & ~7u;
    if (32 + sizeofcmds + cs > first) die(1, "no header room");
    uint8_t *lc = b + 32 + sizeofcmds; memset(lc, 0, cs);
    P32(lc, 0xc); P32(lc + 4, cs); P32(lc + 8, 24); P32(lc + 12, 2); P32(lc + 16, 0x10000); P32(lc + 20, 0x10000);
    memcpy(lc + 24, path, plen);
    P32(b + 16, ncmds + 1); P32(b + 20, sizeofcmds + cs);
    f = fopen(dst, "wb"); if (!f || fwrite(b, 1, n, f) != (size_t)n || fclose(f)) die(1, "cannot write %s", dst);
    printf("added %s ncmds %u\n", path, ncmds + 1);
    return 0;
}

/* relink: the x86_64 slice of <in> (thin or universal) with one dependency renamed, written to <out>.
   A program that must load a library other than the copy in the running system's shared cache (dyld takes the
   cache copy whatever DYLD_LIBRARY_PATH says) is pointed at the file by name. The new name must fit the old
   command; the signature is left for codesign to replace. Universal input matters on macOS 27, where an
   Intel/arm64e program is started as arm64e. */
static int cmd_relink(const char *src, const char *dst, const char *from, const char *to) {
    FILE *f = fopen(src, "rb"); if (!f) die(1, "cannot read %s", src);
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = xcalloc(n, 1); if (fread(b, 1, n, f) != (size_t)n) die(1, "short read"); fclose(f);
    uint8_t *m = b; uint64_t mlen = n;
    if (b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe) {          /* fat header is big-endian */
        uint32_t nf = (uint32_t)b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7]; m = 0;
        for (uint32_t i = 0; i < nf && 8 + i * 20 + 20 <= (uint64_t)n; i++) {
            const uint8_t *a = b + 8 + i * 20;
            uint32_t cpu = (uint32_t)a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3];
            uint32_t sub = ((uint32_t)a[4] << 24 | a[5] << 16 | a[6] << 8 | a[7]) & 0xffffff;
            uint32_t fo = (uint32_t)a[8] << 24 | a[9] << 16 | a[10] << 8 | a[11];
            uint32_t sz = (uint32_t)a[12] << 24 | a[13] << 16 | a[14] << 8 | a[15];
            if (cpu == 0x01000007 && sub == 3 && (uint64_t)fo + sz <= (uint64_t)n) { m = b + fo; mlen = sz; }
        }
        if (!m) die(1, "%s has no plain x86_64 slice", src);
    }
    if (U32(m) != 0xfeedfacf) die(1, "not a 64-bit Mach-O");
    uint32_t ncmds = U32(m + 16), off = 32; int done = 0; size_t tl = strlen(to);
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = U32(m + off), cs = U32(m + off + 4);
        if ((cmd == 0xc || cmd == 0x80000018 || cmd == 0x8000001f || cmd == 0x80000023) && cs > 24) {
            uint32_t no = U32(m + off + 8); char *nm = (char *)m + off + no;
            if (no < cs && !strncmp(nm, from, cs - no) && strlen(from) < cs - no) {
                if (tl + 1 > cs - no) die(1, "%s is longer than the name it replaces", to);
                memset(nm, 0, cs - no); memcpy(nm, to, tl); done++;
            }
        }
        off += cs;
    }
    if (!done) die(1, "%s does not load %s", src, from);
    f = fopen(dst, "wb"); if (!f || fwrite(m, 1, mlen, f) != mlen || fclose(f)) die(1, "cannot write %s", dst);
    printf("relinked %s -> %s (%d)\n", from, to, done);
    return 0;
}

/* ======================= cache reader ======================= */
typedef struct { uint64_t addr, size, foff, soff, ssz; uint32_t maxp; } Map;
typedef struct { const uint8_t *m; size_t len; Map maps[16]; int nmaps; } CFile;
typedef struct { uint64_t addr; const char *path; } Img;
typedef struct { CFile files[32]; int nfiles; uint64_t base; Img *imgs; int nimg; } Cache;

#define H_PATCHADDR 0x98
#define H_MWSOFF 0x138
#define H_SUBOFF 0x188
#define H_IMGOFF 0x1c0
#define H_OBJCOPTOFF 0x1d0

static int cfile_open(CFile *f, const char *path) {
    int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    struct stat st; fstat(fd, &st);
    f->m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0); close(fd);
    if (f->m == MAP_FAILED) return 0;
    f->len = st.st_size;
    if (memcmp(f->m, "dyld", 4)) die(1, "%s is not a dyld cache", path);
    uint32_t mo = U32(f->m + H_MWSOFF), mc = U32(f->m + H_MWSOFF + 4);
    if (mc > 16) die(1, "too many mappings");
    f->nmaps = mc;
    for (uint32_t i = 0; i < mc; i++) {
        const uint8_t *e = f->m + mo + i * 56; Map *m = &f->maps[i];
        m->addr = U64(e); m->size = U64(e + 8); m->foff = U64(e + 16); m->soff = U64(e + 24); m->ssz = U64(e + 32);
        m->maxp = U32(e + 48);
    }
    return 1;
}
static void cache_open(Cache *c, const char *main) {
    if (!cfile_open(&c->files[0], main)) die(1, "cannot open %s", main);
    c->nfiles = 1; const uint8_t *b = c->files[0].m;
    uint32_t so = U32(b + H_SUBOFF), sc = U32(b + H_SUBOFF + 4);
    for (uint32_t i = 0; i < sc && c->nfiles < 32; i++) {
        char p[4096]; snprintf(p, sizeof p, "%s%.32s", main, (const char *)(b + so + i * 56 + 24));
        if (access(p, R_OK) == 0 && cfile_open(&c->files[c->nfiles], p)) c->nfiles++;
    }
    c->base = c->files[0].maps[0].addr;
    uint32_t io = U32(b + H_IMGOFF), ic = U32(b + H_IMGOFF + 4);
    c->imgs = xcalloc(ic, sizeof(Img)); c->nimg = ic;
    for (uint32_t i = 0; i < ic; i++) {
        c->imgs[i].addr = U64(b + io + i * 32); c->imgs[i].path = (const char *)(b + U32(b + io + i * 32 + 24));
    }
}
static const uint8_t *cache_ptr(Cache *c, uint64_t addr, uint64_t n) {
    for (int f = 0; f < c->nfiles; f++) for (int i = 0; i < c->files[f].nmaps; i++) {
        Map *m = &c->files[f].maps[i];
        if (addr >= m->addr && addr < m->addr + m->size) {
            if (addr + n > m->addr + m->size) n = m->addr + m->size - addr;
            return c->files[f].m + m->foff + (addr - m->addr);
        }
    }
    return NULL;
}
static const uint8_t *cread(Cache *c, uint64_t addr, uint64_t n) {
    const uint8_t *p = cache_ptr(c, addr, n); if (!p) die(3, "address 0x%llx is not in the cache", addr); return p;
}
static int image_index(Cache *c, const char *path) {
    for (int i = 0; i < c->nimg; i++) if (!strcmp(c->imgs[i].path, path)) return i;
    return -1;
}

/* ---------- Mach-O of an image in the cache ---------- */
typedef struct { char sect[17], seg[17]; uint64_t addr, size; uint32_t align, flags; } Sect;
typedef struct { char name[17]; uint64_t vmaddr, vmsize, fileoff, filesize; uint32_t maxprot, initprot, flags;
                 Sect *secs; int nsecs; uint64_t _vm, _vmsize, _fileoff, _filesize; int key; } Seg;
typedef struct { uint32_t cmd, size; const uint8_t *raw; } Cmd;
typedef struct { Seg segs[16]; int nsegs; Cmd cmds[128]; int ncmds; } MachO;

static void macho(Cache *c, uint64_t addr, MachO *mo) {
    const uint8_t *h = cread(c, addr, 32); uint32_t ncmds = U32(h + 16), sz = U32(h + 20);
    const uint8_t *lc = cread(c, addr + 32, sz); uint32_t o = 0;
    memset(mo, 0, sizeof *mo);
    for (uint32_t i = 0; i < ncmds && mo->ncmds < 128; i++) {
        uint32_t cmd = U32(lc + o), size = U32(lc + o + 4);
        mo->cmds[mo->ncmds++] = (Cmd){cmd, size, lc + o};
        if (cmd == 0x19 && mo->nsegs < 16) {
            Seg *s = &mo->segs[mo->nsegs++]; memcpy(s->name, lc + o + 8, 16);
            s->vmaddr = U64(lc + o + 24); s->vmsize = U64(lc + o + 32); s->fileoff = U64(lc + o + 40);
            s->filesize = U64(lc + o + 48); s->maxprot = U32(lc + o + 56); s->initprot = U32(lc + o + 60);
            s->nsecs = U32(lc + o + 64); s->flags = U32(lc + o + 68);
            s->secs = xcalloc(s->nsecs, sizeof(Sect));
            for (int k = 0; k < s->nsecs; k++) {
                const uint8_t *x = lc + o + 72 + k * 80; Sect *t = &s->secs[k];
                memcpy(t->sect, x, 16); memcpy(t->seg, x + 16, 16);
                t->addr = U64(x + 32); t->size = U64(x + 40); t->align = U32(x + 52); t->flags = U32(x + 64);
            }
        }
        o += size;
    }
}

/* ---------- sorted (key -> value) arrays ---------- */
typedef struct { uint64_t k, v; } KV;
typedef struct { KV *e; size_t n, cap; } KVA;
static void kv_add(KVA *a, uint64_t k, uint64_t v) {
    if (a->n == a->cap) { a->cap = a->cap * 2 + 1024; a->e = xrealloc(a->e, a->cap * sizeof(KV)); }
    a->e[a->n++] = (KV){k, v};
}
static int kv_cmp(const void *x, const void *y) {
    uint64_t a = ((const KV *)x)->k, b = ((const KV *)y)->k; return a < b ? -1 : a > b;
}
static void kv_sort(KVA *a) { qsort(a->e, a->n, sizeof(KV), kv_cmp); }
static KV *kv_get(KVA *a, uint64_t k) {
    size_t lo = 0, hi = a->n;
    while (lo < hi) { size_t m = (lo + hi) / 2; if (a->e[m].k < k) lo = m + 1; else hi = m; }
    return (lo < a->n && a->e[lo].k == k) ? &a->e[lo] : NULL;
}

/* every pointer slot in [lo,hi) with the unslid address it holds (slide info v2, x86_64) */
static void pointers(Cache *c, uint64_t lo, uint64_t hi, KVA *out) {
    for (int fi = 0; fi < c->nfiles; fi++) {
        CFile *f = &c->files[fi];
        for (int mi = 0; mi < f->nmaps; mi++) {
            Map *m = &f->maps[mi];
            if (!m->ssz || m->addr + m->size <= lo || m->addr >= hi) continue;
            const uint8_t *s = f->m + m->soff;
            uint32_t ver = U32(s), psz = U32(s + 4), pso = U32(s + 8), psc = U32(s + 12), peo = U32(s + 16);
            if (ver != 2) die(3, "slide info v%u is not handled", ver);
            uint64_t dmask = U64(s + 24), vadd = U64(s + 32);
            int shift = __builtin_ctzll(dmask) - 2;
            uint64_t first = lo > m->addr ? (lo - m->addr) / psz : 0;
            uint64_t last = (hi - m->addr + psz - 1) / psz; if (last > psc) last = psc;
            for (uint64_t pg = first; pg < last; pg++) {
                uint16_t st; memcpy(&st, s + pso + pg * 2, 2);
                if (st == 0x4000) continue;
                uint16_t starts[512]; int ns = 0;
                if (st & 0x8000) {
                    uint32_t j = st & 0x3fff;
                    for (;;) { uint16_t e; memcpy(&e, s + peo + j * 2, 2); if (ns < 512) starts[ns++] = e & 0x3fff; j++; if (e & 0x8000) break; }
                } else starts[ns++] = st;
                uint64_t pbase = m->addr + pg * psz; const uint8_t *pf = f->m + m->foff + pg * psz;
                for (int k = 0; k < ns; k++) {
                    uint64_t o = (uint64_t)starts[k] * 4;
                    for (;;) {
                        uint64_t raw = U64(pf + o), delta = (raw & dmask) >> shift, v = raw & ~dmask;
                        if (v) v += vadd;
                        uint64_t a = pbase + o;
                        if (a >= lo && a < hi) kv_add(out, a, v);
                        if (!delta) break;
                        o += delta;
                    }
                }
            }
        }
    }
    kv_sort(out);
}

/* ---------- patch table ---------- */
typedef struct { uint64_t slot; const char *name; int img; uint64_t addend, impl; int weak; } Use;
typedef struct { uint64_t addr; const char *name; int img; } Got;
static int got_cmp(const void *x, const void *y) {
    uint64_t a = ((const Got *)x)->addr, b = ((const Got *)y)->addr; return a < b ? -1 : a > b;
}
static void patch_table(Cache *c, int client, Use **uses_out, size_t *nuses, Got **got_out, size_t *ngot) {
    const uint8_t *b = c->files[0].m; uint64_t pa = U64(b + H_PATCHADDR);
    const uint8_t *hdr = cread(c, pa, 160); uint32_t ver = U32(hdr);
    uint64_t q[18]; for (int i = 0; i < 18; i++) q[i] = U64(hdr + 8 + i * 8);
    uint64_t tA = q[0], tC = q[1], eA = q[2], eC = q[3], cA = q[4], cC = q[5], ceA = q[6], ceC = q[7], lA = q[8], lC = q[9];
    uint64_t nA = q[10], nS = q[11];
    const uint8_t *names = cread(c, nA, nS), *exps = cread(c, eA, eC * 8), *tbl = cread(c, tA, tC * 16);
    const uint8_t *clients = cread(c, cA, cC * 12), *cexp = cread(c, ceA, ceC * 12), *locs = cread(c, lA, lC * 8);
    uint64_t caddr = c->imgs[client].addr; size_t n = 0, cap = 1024; Use *u = xcalloc(cap, sizeof(Use));
    for (uint64_t img = 0; img < tC; img++) {
        uint32_t cs = U32(tbl + img * 16), cn = U32(tbl + img * 16 + 4);
        for (uint32_t k = cs; k < cs + cn; k++) {
            uint32_t cdi = U32(clients + k * 12), pes = U32(clients + k * 12 + 4), pec = U32(clients + k * 12 + 8);
            if ((int)cdi != client) continue;
            for (uint32_t qq = pes; qq < pes + pec; qq++) {
                uint32_t iei = U32(cexp + qq * 12), pls = U32(cexp + qq * 12 + 4), plc = U32(cexp + qq * 12 + 8);
                const char *nm = (const char *)names + (U32(exps + iei * 8 + 4) & 0x0fffffff);
                uint64_t impl = c->imgs[img].addr + U32(exps + iei * 8);
                for (uint32_t r = pls; r < pls + plc; r++) {
                    uint32_t off = U32(locs + r * 8), bits = U32(locs + r * 8 + 4);
                    uint64_t addend; int weak;
                    if (ver >= 4) { addend = (bits & 1) ? 0 : (bits >> 9) & 0x7fffff; weak = (bits & 1) ? 0 : (bits >> 8) & 1; }
                    else { addend = (bits >> 7) & 0x1f; weak = 0; }
                    if (n == cap) { cap *= 2; u = xrealloc(u, cap * sizeof(Use)); }
                    u[n++] = (Use){caddr + off, nm, (int)img, addend, impl, weak};
                }
            }
        }
    }
    *uses_out = u; *nuses = n;
    size_t gn = 0, gcap = 1024; Got *g = xcalloc(gcap, sizeof(Got));
    if (ver >= 3) {
        uint64_t gA = q[12], gC = q[13], geA = q[14], geC = q[15], glA = q[16], glC = q[17];
        size_t lsz = ver >= 4 ? 16 : 12;
        const uint8_t *gtab = cread(c, gA, gC * 8), *gexp = cread(c, geA, geC * 12), *glocs = cread(c, glA, glC * lsz);
        for (uint64_t img = 0; img < gC; img++) {
            uint32_t ps = U32(gtab + img * 8), pc = U32(gtab + img * 8 + 4);
            for (uint32_t qq = ps; qq < ps + pc; qq++) {
                uint32_t iei = U32(gexp + qq * 12), pls = U32(gexp + qq * 12 + 4), plc = U32(gexp + qq * 12 + 8);
                const char *nm = (const char *)names + (U32(exps + iei * 8 + 4) & 0x0fffffff);
                for (uint32_t r = pls; r < pls + plc; r++) {
                    if (gn == gcap) { gcap *= 2; g = xrealloc(g, gcap * sizeof(Got)); }
                    g[gn++] = (Got){c->base + U64(glocs + r * lsz), nm, (int)img};
                }
            }
        }
    }
    /* a slot listed for several exports keeps the last one listed (what the reference's dict does) */
    for (size_t i = 0; i < gn; i++) g[i].img = g[i].img;  /* order kept for the stable pass below */
    qsort(g, gn, sizeof(Got), got_cmp);  /* not stable: fix duplicates by re-scanning in original order below */
    *got_out = g; *ngot = gn;
}

/* ======================= rebuild ======================= */
#define LC_SEGMENT_64 0x19
#define LC_REEXPORT_DYLIB 0x8000001f
#define LC_DYLD_INFO 0x22
#define LC_DYLD_INFO_ONLY 0x80000022
#define LC_DYLD_EXPORTS_TRIE 0x80000033
#define LC_FUNCTION_STARTS 0x26
#define LC_DATA_IN_CODE 0x29
static int is_dylib_cmd(uint32_t c) { return c == 0xc || c == 0x80000018 || c == LC_REEXPORT_DYLIB || c == 0x80000023; }

typedef struct { uint64_t slot; int ord; const char *name; int64_t addend; int weak; } Bind;
static int bind_cmp(const void *x, const void *y) {
    uint64_t a = ((const Bind *)x)->slot, b = ((const Bind *)y)->slot; return a < b ? -1 : a > b;
}

/* strings: name -> address, first wins (sorted array of (string pointer, length, addr)) */
typedef struct { const char *s; size_t len; uint64_t addr; size_t order; } Str;
typedef struct { Str *e; size_t n, cap; } StrA;
static int str_cmp(const void *x, const void *y) {
    const Str *a = x, *b = y; size_t n = a->len < b->len ? a->len : b->len; int r = memcmp(a->s, b->s, n);
    if (r) return r; if (a->len != b->len) return a->len < b->len ? -1 : 1;
    return a->order < b->order ? -1 : a->order > b->order;
}
static void str_add(StrA *a, const char *s, size_t len, uint64_t addr) {
    if (a->n == a->cap) { a->cap = a->cap * 2 + 1024; a->e = xrealloc(a->e, a->cap * sizeof(Str)); }
    a->e[a->n] = (Str){s, len, addr, a->n}; a->n++;
}
static void str_sort(StrA *a) { qsort(a->e, a->n, sizeof(Str), str_cmp); }
static Str *str_get(StrA *a, const char *s, size_t len) {   /* the first-added entry with this text */
    size_t lo = 0, hi = a->n;
    while (lo < hi) { size_t m = (lo + hi) / 2; Str *e = &a->e[m];
        size_t n = e->len < len ? e->len : len; int r = memcmp(e->s, s, n);
        if (!r) r = e->len < len ? -1 : (e->len > len ? 1 : 0);
        if (r < 0) lo = m + 1; else hi = m; }
    return (lo < a->n && a->e[lo].len == len && !memcmp(a->e[lo].s, s, len)) ? &a->e[lo] : NULL;
}

typedef struct {
    Cache *c; int me; uint64_t base; MachO mo; Seg *segs[16]; int nsegs; Seg *le;
    uint8_t *data[24]; uint64_t datalen[24];   /* per segment key */
    int problems; char probtxt[4096];
} RB;

static void problem(RB *r, const char *fmt, ...) {
    r->problems++; size_t l = strlen(r->probtxt);
    if (l < sizeof r->probtxt - 200) { va_list ap; va_start(ap, fmt); vsnprintf(r->probtxt + l, 200, fmt, ap); va_end(ap);
        strcat(r->probtxt, "\n"); }
}
static int inimg(RB *r, uint64_t a) {
    for (int i = 0; i < r->nsegs; i++) if (a >= r->segs[i]->vmaddr && a < r->segs[i]->vmaddr + r->segs[i]->vmsize) return 1;
    return 0;
}
static int seg_of(RB *r, uint64_t a) {
    for (int i = 0; i < r->nsegs; i++) if (a >= r->segs[i]->vmaddr && a < r->segs[i]->vmaddr + r->segs[i]->vmsize) return i;
    return -1;
}
static uint8_t *at(RB *r, uint64_t a) { int i = seg_of(r, a); return i < 0 ? NULL : r->data[i] + (a - r->segs[i]->vmaddr); }
static const uint8_t *get_bytes(RB *r, uint64_t a, uint64_t n) { uint8_t *p = at(r, a); return p ? p : cread(r->c, a, n); }
static Sect *sec(RB *r, const char *name) {
    for (int i = 0; i < r->nsegs; i++) for (int k = 0; k < r->segs[i]->nsecs; k++)
        if (!strcmp(r->segs[i]->secs[k].sect, name)) return &r->segs[i]->secs[k];
    return NULL;
}
static size_t cstrlen(const uint8_t *p, size_t max) { size_t n = 0; while (n < max && p[n]) n++; return n; }

/* re-export closure of a dependency, as image paths */
typedef struct { const char *p[256]; int n; } PathSet;
static int ps_has(PathSet *s, const char *p) { for (int i = 0; i < s->n; i++) if (!strcmp(s->p[i], p)) return 1; return 0; }
static void reexports(Cache *c, const char *path, PathSet *seen) {
    if (ps_has(seen, path) || seen->n >= 256) return;
    seen->p[seen->n++] = path;
    int ix = image_index(c, path); if (ix < 0) return;
    MachO m; macho(c, c->imgs[ix].addr, &m);
    for (int i = 0; i < m.ncmds; i++) if (m.cmds[i].cmd == LC_REEXPORT_DYLIB)
        reexports(c, (const char *)m.cmds[i].raw + U32(m.cmds[i].raw + 8), seen);
}

static int g_ndeps; static PathSet *g_clos;
static int ord_of(const char *p) { for (int k = 0; k < g_ndeps; k++) if (ps_has(&g_clos[k], p)) return k + 1; return -2; }

static int cmd_rebuild(const char *cache_path, const char *image_path, const char *out_path) {
    static Cache C; cache_open(&C, cache_path);
    static RB R; RB *r = &R; r->c = &C;
    r->me = image_index(&C, image_path); if (r->me < 0) die(2, "%s is not in this cache", image_path);
    r->base = C.imgs[r->me].addr; macho(&C, r->base, &r->mo);
    for (int i = 0; i < r->mo.nsegs; i++) {
        if (!strcmp(r->mo.segs[i].name, "__LINKEDIT")) r->le = &r->mo.segs[i]; else r->segs[r->nsegs++] = &r->mo.segs[i];
    }
    if (!r->nsegs || strcmp(r->segs[0]->name, "__TEXT") || r->segs[0]->vmaddr != r->base || !r->le)
        die(2, "expects __TEXT first, at the header, and a __LINKEDIT");
    for (int i = 0; i < r->nsegs; i++) {
        Seg *s = r->segs[i]; r->data[i] = xcalloc(s->vmsize, 1); r->datalen[i] = s->vmsize; s->key = i;
        memcpy(r->data[i], cread(&C, s->vmaddr, s->vmsize), s->vmsize);
        for (int k = 0; k < s->nsecs; k++) {
            uint32_t t = s->secs[k].flags & 0xff;
            if (t == 1 || t == 0xc) memset(r->data[i] + (s->secs[k].addr - s->vmaddr), 0, s->secs[k].size);
        }
    }

    /* dependencies */
    const char *deps[128]; int ndeps = 0; static PathSet clos[128];
    for (int i = 0; i < r->mo.ncmds; i++) if (is_dylib_cmd(r->mo.cmds[i].cmd) && ndeps < 128) {
        deps[ndeps] = (const char *)r->mo.cmds[i].raw + U32(r->mo.cmds[i].raw + 8);
        clos[ndeps].n = 0; reexports(&C, deps[ndeps], &clos[ndeps]); ndeps++;
    }
    g_ndeps = ndeps; g_clos = clos;
    #define ORDINAL(img) ((img) == r->me ? 0 : ord_of(C.imgs[img].path))

    /* pointers */
    KVA P = {0};
    for (int i = 1; i < r->nsegs; i++) pointers(&C, r->segs[i]->vmaddr, r->segs[i]->vmaddr + r->segs[i]->vmsize, &P);
    Use *uses; size_t nuses; Got *got; size_t ngot;
    patch_table(&C, r->me, &uses, &nuses, &got, &ngot);
    /* duplicates in the GOT list: the reference keeps the LAST listed; rebuild that choice in listed order */
    {
        /* got[] was sorted unstably; recompute winners from a stable pass over a copy in listed order */
    }
    size_t nb = 0, bcap = nuses + 64; Bind *binds = xcalloc(bcap, sizeof(Bind));
    {   /* group uses by slot (in listed order); pick the candidate whose impl+addend equals the slot's value */
        size_t *idx = xcalloc(nuses, sizeof(size_t));
        for (size_t i = 0; i < nuses; i++) idx[i] = i;
        /* stable sort of indices by slot */
        for (size_t w = 1; w < nuses; w *= 2) {
            size_t *tmp = xcalloc(nuses, sizeof(size_t));
            for (size_t lo = 0; lo < nuses; lo += 2 * w) {
                size_t mid = lo + w < nuses ? lo + w : nuses, hi = lo + 2 * w < nuses ? lo + 2 * w : nuses, a = lo, b = mid, k = lo;
                while (a < mid && b < hi) tmp[k++] = uses[idx[b]].slot < uses[idx[a]].slot ? idx[b++] : idx[a++];
                while (a < mid) tmp[k++] = idx[a++];
                while (b < hi) tmp[k++] = idx[b++];
            }
            memcpy(idx, tmp, nuses * sizeof(size_t)); free(tmp);
        }
        for (size_t i = 0; i < nuses;) {
            size_t j = i; uint64_t slot = uses[idx[i]].slot;
            while (j < nuses && uses[idx[j]].slot == slot) j++;
            KV *pv = kv_get(&P, slot); Use *pick = &uses[idx[i]];
            if (pv) for (size_t k = i; k < j; k++) { Use *u = &uses[idx[k]]; if (u->impl + u->addend == pv->v) { pick = u; break; } }
            binds[nb++] = (Bind){slot, ORDINAL(pick->img), pick->name, (int64_t)pick->addend, pick->weak};
            if (!pv) problem(r, "patch use not at a pointer slot: 0x%llx %s", slot, pick->name);
            i = j;
        }
        free(idx);
    }
    qsort(binds, nb, sizeof(Bind), bind_cmp);
    size_t npatch = nb;
    #define IS_BOUND(a) (bsearch(&(Bind){.slot = (a)}, binds, npatch, sizeof(Bind), bind_cmp) != NULL)

    /* ObjC: selector pool, own strings, own protocols */
    uint64_t oo = C.base + U64(C.files[0].m + H_OBJCOPTOFF); const uint8_t *oh = cread(&C, oo, 80);
    uint64_t selbase = C.base + (int64_t)U64(oh + 48), selsz = U64(oh + 56);
    StrA own = {0};
    const char *strsecs[] = {"__objc_methname", "__cstring", "__objc_classname", "__objc_methtype"};
    for (int q = 0; q < 4; q++) {
        Sect *x = sec(r, strsecs[q]); if (!x) continue;
        const uint8_t *b = get_bytes(r, x->addr, x->size); uint64_t o = 0;
        while (o < x->size) {
            const uint8_t *e = memchr(b + o, 0, x->size - o); if (!e) break;
            str_add(&own, (const char *)b + o, e - (b + o), x->addr + o); o = (e - b) + 1;
        }
    }
    str_sort(&own);
    Buf extra = {0}; StrA extra_at = {0};
    /* string_addr: own copy, else appended to the new strings (kind 1, offset) */
    #define STRING_ADDR(S_, L_, K_, V_) do { Str *e_ = str_get(&own, (S_), (L_)); \
        if (e_) { K_ = 0; V_ = e_->addr; } else { Str *x_ = NULL; \
            for (size_t z_ = 0; z_ < extra_at.n; z_++) if (extra_at.e[z_].len == (L_) && !memcmp(extra_at.e[z_].s, (S_), (L_))) { x_ = &extra_at.e[z_]; break; } \
            if (!x_) { str_add(&extra_at, (S_), (L_), extra.n); bput(&extra, (S_), (L_)); bbyte(&extra, 0); x_ = &extra_at.e[extra_at.n - 1]; } \
            K_ = 1; V_ = x_->addr; } } while (0)
    typedef struct { const char *name; size_t len; uint64_t pa; } Proto;
    Proto protos[2048]; int nprotos = 0;
    Sect *pl = sec(r, "__objc_protolist");
    if (pl) for (uint64_t j = 0; j < pl->size / 8; j++) {
        KV *pv = kv_get(&P, pl->addr + j * 8);
        if (pv && pv->v && inimg(r, pv->v)) {
            KV *np = kv_get(&P, pv->v + 8); const char *nm = ""; size_t len = 0;
            if (np && np->v) { nm = (const char *)get_bytes(r, np->v, 512); len = cstrlen((const uint8_t *)nm, 512); }
            int k; for (k = 0; k < nprotos; k++) if (protos[k].len == len && !memcmp(protos[k].name, nm, len)) break;
            if (k == nprotos && nprotos < 2048) nprotos++;
            protos[k] = (Proto){nm, len, pv->v};   /* last one wins, as in the reference */
        }
    }

    KVA rebases = {0}, late = {0};
    for (size_t i = 0; i < P.n; i++) {
        uint64_t a = P.e[i].k, t = P.e[i].v; uint8_t *p = at(r, a);
        if (IS_BOUND(a) || t == 0) { P64(p, 0); continue; }
        if (inimg(r, t)) { P64(p, t); kv_add(&rebases, a, t); continue; }
        if (t >= selbase && t < selbase + selsz) {
            const uint8_t *s = cread(&C, t, 1); size_t len = cstrlen(s, 1024); int kind; uint64_t v;
            STRING_ADDR((const char *)s, len, kind, v);
            if (kind == 0) { P64(p, v); kv_add(&rebases, a, v); } else kv_add(&late, a, v);
            continue;
        }
        KVA np = {0}; pointers(&C, t + 8, t + 16, &np);
        if (np.n && np.e[0].v) {
            const uint8_t *nm = cread(&C, np.e[0].v, 1); size_t len = cstrlen(nm, 512); int k;
            for (k = 0; k < nprotos; k++) if (protos[k].len == len && !memcmp(protos[k].name, nm, len)) break;
            free(np.e);
            if (k < nprotos) { P64(p, protos[k].pa); kv_add(&rebases, a, protos[k].pa); continue; }
            problem(r, "pointer to shared data with no own copy: 0x%llx->0x%llx %.*s", a, t, (int)len, nm);
        } else { free(np.e); problem(r, "pointer to shared data with no own copy: 0x%llx->0x%llx", a, t); }
    }
    kv_sort(&rebases); kv_sort(&late);

    /* selector references by name */
    StrA selref = {0}; Sect *sr = sec(r, "__objc_selrefs");
    if (sr) for (uint64_t j = 0; j < sr->size / 8; j++) {
        uint64_t a = sr->addr + j * 8; KV *rv = kv_get(&rebases, a), *lv;
        if (rv) { const uint8_t *s = get_bytes(r, rv->v, 1); str_add(&selref, (const char *)s, cstrlen(s, 1024), a); }
        else if ((lv = kv_get(&late, a))) { const uint8_t *s = extra.p + lv->v; str_add(&selref, (const char *)s, strlen((const char *)s), a); }
    }
    str_sort(&selref);
    const char *xsel[4096]; size_t xsellen[4096]; int nxsel = 0;
    KVA fix_after = {0};   /* name-field address -> index into xsel */

    /* method lists */
    Sect *ml = sec(r, "__objc_methlist"); KVA lists = {0};
    if (ml) for (size_t i = 0; i < rebases.n; i++) {
        uint64_t t = rebases.e[i].v;
        if ((t & ~3ULL) >= ml->addr && (t & ~3ULL) < ml->addr + ml->size) {
            if (t & 1) problem(r, "relative list-of-lists (not handled): 0x%llx", t);
            else if (!kv_get(&lists, t)) { kv_add(&lists, t, 0); kv_sort(&lists); }
        }
    }
    if (getenv("DSCX_NEGATIVE_CONTROL") && !strcmp(getenv("DSCX_NEGATIVE_CONTROL"), "methlists")) lists.n = 0;
    Seg *ts = r->segs[0]; uint8_t *tb = r->data[0];
    for (size_t li = 0; li < lists.n; li++) {
        uint64_t L = lists.e[li].k; uint32_t es = U32(tb + (L - ts->vmaddr)), n = U32(tb + (L - ts->vmaddr) + 4);
        if (!(es & 0x80000000)) continue;
        if ((es & 0xfffc) != 12) { problem(r, "method list entsize: 0x%llx 0x%x", L, es); continue; }
        if (es & 0x40000000) for (uint32_t j = 0; j < n; j++) {
            uint64_t e = L + 8 + j * 12; int32_t no = I32(tb + (e - ts->vmaddr));
            const uint8_t *nm = cread(&C, selbase + no, 1); size_t len = cstrlen(nm, 1024);
            Str *sv = str_get(&selref, (const char *)nm, len);
            if (sv) P32(tb + (e - ts->vmaddr), (uint32_t)(int32_t)(sv->addr - e));
            else {
                int k; for (k = 0; k < nxsel; k++) if (xsellen[k] == len && !memcmp(xsel[k], nm, len)) break;
                if (k == nxsel) { if (nxsel == 4096) die(2, "too many new selector refs"); xsel[nxsel] = (const char *)nm; xsellen[nxsel++] = len; }
                kv_add(&fix_after, e, k);
            }
        }
        P32(tb + (L - ts->vmaddr), es & ~(0x40000000u | 3u));
    }

    /* protocols: clear fixed-up / canonical; image info: clear "optimized by dyld" */
    for (int k = 0; k < nprotos; k++) { uint8_t *p = at(r, protos[k].pa + 68); P32(p, U32(p) & ~0xe0000000u); }
    Sect *ii = sec(r, "__objc_imageinfo");
    if (ii) { uint8_t *p = at(r, ii->addr + 4); P32(p, U32(p) & ~(1u << 3)); }

    /* shared GOT slots this image reaches (byte scan: a superset; extra slots are bound weak) */
    KVA used = {0};
    #define GOT_FIND(a) ((Got *)bsearch(&(Got){.addr = (a)}, got, ngot, sizeof(Got), got_cmp))
    const char *scan[] = {"__text", "__stubs", "__auth_stubs", "__gcc_except_tab", "__eh_frame", "__const"};
    uint64_t glo = ngot ? got[0].addr : 0, ghi = ngot ? got[ngot - 1].addr : 0;
    for (int q = 0; q < 6; q++) {
        Sect *x = sec(r, scan[q]); if (!x || x->size < 4) continue;
        const uint8_t *b = get_bytes(r, x->addr, x->size); uint64_t va = x->addr;
        for (uint64_t o = 0; o + 3 < x->size; o++) {
            int64_t d = I32(b + o); uint64_t c4[4] = {va + o + 4 + d, va + o + d, va + o + 5 + d, va + o + 8 + d};
            for (int k = 0; k < 4; k++) if (c4[k] >= glo && c4[k] <= ghi && GOT_FIND(c4[k]) && !kv_get(&used, c4[k])) { kv_add(&used, c4[k], 0); kv_sort(&used); }
        }
    }
    Sect *uw = sec(r, "__unwind_info");
    if (uw) {
        const uint8_t *b = get_bytes(r, uw->addr, uw->size); uint32_t po = U32(b + 12), pc = U32(b + 16);
        for (uint32_t j = 0; j < pc; j++) {
            uint64_t t = r->base + U32(b + po + j * 4);
            if (GOT_FIND(t)) { if (!kv_get(&used, t)) { kv_add(&used, t, 0); kv_sort(&used); } }
            else if (!inimg(r, t)) problem(r, "personality slot not found: 0x%llx", t);
        }
    }
    /* winner per GOT address: the reference's dict keeps the last listing; recompute by listed order */
    Got *gwin = NULL;
    if (used.n) {
        gwin = xcalloc(used.n, sizeof(Got));
        /* re-walk the patch table's GOT lists in order and remember the last name for each used slot */
        Use *u2; size_t nu2; Got *g2; size_t ng2;
        (void)u2; (void)nu2;
        const uint8_t *b = C.files[0].m; uint64_t pa = U64(b + H_PATCHADDR); const uint8_t *hdr = cread(&C, pa, 160);
        uint32_t ver = U32(hdr); uint64_t q[18]; for (int i = 0; i < 18; i++) q[i] = U64(hdr + 8 + i * 8);
        const uint8_t *names = cread(&C, q[10], q[11]), *exps = cread(&C, q[2], q[3] * 8);
        size_t lsz = ver >= 4 ? 16 : 12;
        const uint8_t *gtab = cread(&C, q[12], q[13] * 8), *gexp = cread(&C, q[14], q[15] * 12), *glocs = cread(&C, q[16], q[17] * lsz);
        for (uint64_t img = 0; img < q[13]; img++) {
            uint32_t ps = U32(gtab + img * 8), pcn = U32(gtab + img * 8 + 4);
            for (uint32_t qq = ps; qq < ps + pcn; qq++) {
                uint32_t iei = U32(gexp + qq * 12), pls = U32(gexp + qq * 12 + 4), plc = U32(gexp + qq * 12 + 8);
                const char *nm = (const char *)names + (U32(exps + iei * 8 + 4) & 0x0fffffff);
                for (uint32_t rr = pls; rr < pls + plc; rr++) {
                    uint64_t ga = C.base + U64(glocs + rr * lsz); KV *uv = kv_get(&used, ga);
                    if (uv) gwin[uv - used.e] = (Got){ga, nm, (int)img};
                }
            }
        }
        (void)g2; (void)ng2;
    }

    /* output segments */
    Seg out[24]; int nout = 0; Seg gotseg; int have_got = 0;
    for (int i = 0; i < r->nsegs; i++) {
        out[nout] = *r->segs[i];
        out[nout].secs = xcalloc(r->segs[i]->nsecs + 2, sizeof(Sect)); memcpy(out[nout].secs, r->segs[i]->secs, r->segs[i]->nsecs * sizeof(Sect));
        /* an image that already has its own __DATA_DIRTY gets another writable name: dyld refuses an image whose
              segment names repeat ("duplicate segment name"), measured on libKernelCollectionBuilder */
        if (!strcmp(out[nout].name, "__DATA_CONST")) {
            int dirty = 0;
            for (int j = 0; j < r->nsegs; j++) if (!strcmp(r->segs[j]->name, "__DATA_DIRTY")) dirty = 1;
            strcpy(out[nout].name, dirty ? "__DATA_CONSTW" : "__DATA_DIRTY");
        }
        for (int k = 0; k < out[nout].nsecs; k++) strcpy(out[nout].secs[k].seg, out[nout].name);
        out[nout].flags = 0; nout++;
    }
    if (used.n) {
        uint64_t lo = floorp(used.e[0].k), hi = ceilp(used.e[used.n - 1].k + 8);
        for (int i = 0; i < r->nsegs; i++) {
            uint64_t x = floorp(r->segs[i]->vmaddr), y = ceilp(r->segs[i]->vmaddr + r->segs[i]->vmsize);
            if (!(hi <= x || lo >= y)) die(2, "shared GOT range 0x%llx-0x%llx overlaps the image", lo, hi);
        }
        memset(&gotseg, 0, sizeof gotseg); strcpy(gotseg.name, "__DSCX_GOT"); gotseg.vmaddr = lo; gotseg.vmsize = hi - lo;
        gotseg.maxprot = gotseg.initprot = 3; gotseg.key = 20; r->data[20] = xcalloc(hi - lo, 1); r->datalen[20] = hi - lo;
        out[nout++] = gotseg; have_got = 1;
        for (size_t i = 0; i < used.n; i++) {
            if (nb == bcap) { bcap *= 2; binds = xrealloc(binds, bcap * sizeof(Bind)); }
            binds[nb++] = (Bind){used.e[i].k, ORDINAL(gwin[i].img), gwin[i].name, 0, 1};
        }
    }
    if (ii) {   /* image info into its own __DATA_CONST right after __TEXT */
        Seg *old = NULL; int oi = -1;
        for (int i = 0; i < nout && !old; i++) for (int k = 0; k < out[i].nsecs; k++)
            if (!strcmp(out[i].secs[k].sect, "__objc_imageinfo")) { old = &out[i]; oi = k; break; }
        Sect iisec = old->secs[oi];
        memmove(&old->secs[oi], &old->secs[oi + 1], (old->nsecs - oi - 1) * sizeof(Sect)); old->nsecs--;
        uint64_t a0 = ceilp(out[0].vmaddr + out[0].vmsize);
        for (int i = 1; i < r->nsegs; i++) if (a0 >= r->segs[i]->vmaddr && a0 < r->segs[i]->vmaddr + r->segs[i]->vmsize) die(2, "no room for the image-info segment after __TEXT");
        if (have_got && gotseg.vmaddr < a0 + PAGE) die(2, "no room for the image-info segment after __TEXT");
        Seg s; memset(&s, 0, sizeof s); strcpy(s.name, "__DATA_CONST"); s.vmaddr = a0; s.vmsize = 8; s.maxprot = s.initprot = 3;
        s.flags = 0x10; s.key = 21; r->data[21] = xcalloc(8, 1); r->datalen[21] = 8;
        memcpy(r->data[21], get_bytes(r, iisec.addr, 8), 8);
        s.secs = xcalloc(1, sizeof(Sect)); s.nsecs = 1; s.secs[0] = iisec; s.secs[0].addr = a0; strcpy(s.secs[0].seg, "__DATA_CONST");
        out[nout++] = s;
    }
    for (int i = 0; i < nout; i++) for (int j = i + 1; j < nout; j++) if (out[j].vmaddr < out[i].vmaddr) { Seg t = out[i]; out[i] = out[j]; out[j] = t; }

    /* new selector refs + new strings at the end of the last data segment */
    Seg *last = &out[nout - 1];
    if (nxsel || extra.n) {
        if (!strcmp(last->name, "__TEXT") || !strcmp(last->name, "__DSCX_GOT")) die(2, "no data segment to extend");
        for (int k = 0; k < nxsel; k++) { int kind; uint64_t v; STRING_ADDR(xsel[k], xsellen[k], kind, v); (void)kind; (void)v; }
        uint64_t end = last->vmaddr + last->vmsize, a = (end + 7) & ~7ULL, sra = a; a += 8 * nxsel; uint64_t stra = a; a += extra.n;
        for (int k = 0; nxsel && k < last->nsecs; k++) if (!strcmp(last->secs[k].sect, "__objc_selrefs")) die(2, "last data segment already has __objc_selrefs; extra selector refs need another home");
        if (nxsel) { Sect *x = &last->secs[last->nsecs++]; memset(x, 0, sizeof *x); strcpy(x->sect, "__objc_selrefs"); strcpy(x->seg, last->name);
            x->addr = sra; x->size = 8 * nxsel; x->align = 3; x->flags = 0x10000005; }
        if (extra.n) { Sect *x = &last->secs[last->nsecs++]; memset(x, 0, sizeof *x); strcpy(x->sect, "__dscx_methname"); strcpy(x->seg, last->name);
            x->addr = stra; x->size = extra.n; x->align = 0; x->flags = 0x2; }
        int key = last->key; uint64_t nl = r->datalen[key] + (sra - end) + 8 * nxsel + extra.n;
        r->data[key] = xrealloc(r->data[key], nl); memset(r->data[key] + r->datalen[key], 0, nl - r->datalen[key]);
        uint8_t *w = r->data[key] + r->datalen[key] + (sra - end);
        for (int k = 0; k < nxsel; k++) {
            int kind; uint64_t v; STRING_ADDR(xsel[k], xsellen[k], kind, v); uint64_t tgt = kind == 0 ? v : stra + v;
            P64(w + 8 * k, tgt); kv_add(&rebases, sra + 8 * k, tgt);
        }
        memcpy(w + 8 * nxsel, extra.p, extra.n); r->datalen[key] = nl; last->vmsize = a - last->vmaddr;
        for (size_t i = 0; i < late.n; i++) { uint8_t *p = at(r, late.e[i].k); if (p) P64(p, stra + late.e[i].v); kv_add(&rebases, late.e[i].k, stra + late.e[i].v); }
        for (size_t i = 0; i < fix_after.n; i++) P32(tb + (fix_after.e[i].k - ts->vmaddr), (uint32_t)(int32_t)(sra + 8 * fix_after.e[i].v - fix_after.e[i].k));
        kv_sort(&rebases);
    } else if (late.n || fix_after.n) die(2, "internal: late fixups without an extra section");

    /* file layout */
    uint64_t foff = 0, le_vm = 0;
    for (int i = 0; i < nout; i++) {
        Seg *s = &out[i]; uint64_t lo = floorp(s->vmaddr), lead = s->vmaddr - lo, len = r->datalen[s->key];
        s->_vm = lo; s->_vmsize = ceilp(s->vmaddr + s->vmsize) - lo; s->_fileoff = foff; s->_filesize = ceilp(lead + len);
        foff += s->_filesize;
        if (s->_vm + s->_vmsize > le_vm) le_vm = s->_vm + s->_vmsize;
    }
    le_vm = ceilp(le_vm);
    #define SEGOFF(a, k, o) do { int f_ = 0; for (int i_ = 0; i_ < nout; i_++) if ((a) >= out[i_]._vm && (a) < out[i_]._vm + out[i_]._vmsize) { k = i_; o = (a) - out[i_]._vm; f_ = 1; break; } \
        if (!f_) die(2, "no segment for 0x%llx", (unsigned long long)(a)); } while (0)

    /* fixup opcodes */
    Buf rb = {0}, bd = {0}; bbyte(&rb, 0x11);
    for (size_t i = 0; i < rebases.n; i++) {
        if (i && rebases.e[i].k == rebases.e[i - 1].k) continue;
        int k = 0; uint64_t o = 0; SEGOFF(rebases.e[i].k, k, o); bbyte(&rb, 0x20 | k); buleb(&rb, o); bbyte(&rb, 0x51);
    }
    bbyte(&rb, 0);
    qsort(binds, nb, sizeof(Bind), bind_cmp);
    for (size_t i = 0; i < nb; i++) {
        Bind *b = &binds[i]; int k = 0; uint64_t o = 0; SEGOFF(b->slot, k, o);
        if (b->ord <= 0) bbyte(&bd, 0x30 | (b->ord & 0xf)); else if (b->ord < 16) bbyte(&bd, 0x10 | b->ord); else { bbyte(&bd, 0x20); buleb(&bd, b->ord); }
        bbyte(&bd, 0x40 | (b->weak ? 1 : 0)); bput(&bd, b->name, strlen(b->name) + 1);
        bbyte(&bd, 0x51); bbyte(&bd, 0x60); bsleb(&bd, b->addend);
        bbyte(&bd, 0x70 | k); buleb(&bd, o); bbyte(&bd, 0x90);
    }
    bbyte(&bd, 0);

    /* __LINKEDIT */
    #define LE_DATA(type, buf) do { for (int i_ = 0; i_ < r->mo.ncmds; i_++) if (r->mo.cmds[i_].cmd == (type)) { \
        uint32_t off_ = U32(r->mo.cmds[i_].raw + 8), sz_ = U32(r->mo.cmds[i_].raw + 12); \
        if (sz_) bput(&(buf), cread(&C, r->le->vmaddr + (off_ - r->le->fileoff), sz_), sz_); have_##buf = 1; } } while (0)
    Buf exports = {0}, fstarts = {0}, dic = {0}; int have_exports = 0, have_fstarts = 0, have_dic = 0;
    LE_DATA(LC_DYLD_EXPORTS_TRIE, exports);
    if (!have_exports) for (int i = 0; i < r->mo.ncmds; i++) if (r->mo.cmds[i].cmd == LC_DYLD_INFO || r->mo.cmds[i].cmd == LC_DYLD_INFO_ONLY) {
        uint32_t off = U32(r->mo.cmds[i].raw + 40), sz = U32(r->mo.cmds[i].raw + 44);
        if (sz) bput(&exports, cread(&C, r->le->vmaddr + (off - r->le->fileoff), sz), sz); have_exports = 1; }
    if (!have_exports) die(2, "no exports trie (old cache format not handled)");
    LE_DATA(LC_FUNCTION_STARTS, fstarts); LE_DATA(LC_DATA_IN_CODE, dic);
    (void)have_fstarts; (void)have_dic;
    Buf le = {0}; uint64_t w_off[6], w_len[6]; Buf *blobs[5] = {&rb, &bd, &exports, &fstarts, &dic};
    for (int i = 0; i < 5; i++) { bpad(blobs[i], 8); w_off[i] = foff + le.n; w_len[i] = blobs[i]->n; bput(&le, blobs[i]->p, blobs[i]->n); }
    Buf st = {0}; bput(&st, " \0", 2); bpad(&st, 8); w_off[5] = foff + le.n; w_len[5] = st.n; bput(&le, st.p, st.n);

    /* load commands */
    Buf lc = {0}; int nlc = 0; uint8_t t[96];
    for (int i = 0; i < nout; i++) {
        Seg *s = &out[i]; uint8_t h[72] = {0};
        P32(h, 0x19); P32(h + 4, 72 + 80 * s->nsecs); memcpy(h + 8, s->name, strlen(s->name));
        P64(h + 24, s->_vm); P64(h + 32, s->_vmsize); P64(h + 40, s->_fileoff); P64(h + 48, s->_filesize);
        P32(h + 56, s->maxprot); P32(h + 60, s->initprot); P32(h + 64, s->nsecs); P32(h + 68, s->flags);
        bput(&lc, h, 72); nlc++;
        for (int k = 0; k < s->nsecs; k++) {
            Sect *x = &s->secs[k]; uint8_t e[80] = {0}; uint32_t ty = x->flags & 0xff, fl = x->flags;
            uint32_t fo = (ty == 1 || ty == 0xc) ? 0 : (uint32_t)(s->_fileoff + (x->addr - s->_vm));
            if (ty == 6 || ty == 7 || ty == 8) fl &= ~0xffu;
            memcpy(e, x->sect, strlen(x->sect)); memcpy(e + 16, s->name, strlen(s->name));
            P64(e + 32, x->addr); P64(e + 40, x->size); P32(e + 48, fo); P32(e + 52, x->align); P32(e + 64, fl);
            bput(&lc, e, 80);
        }
    }
    uint64_t le_size = le.n;
    memset(t, 0, sizeof t); P32(t, 0x19); P32(t + 4, 72); memcpy(t + 8, "__LINKEDIT", 10); P64(t + 24, le_vm); P64(t + 32, ceilp(le_size));
    P64(t + 40, foff); P64(t + 48, le_size); P32(t + 56, 1); P32(t + 60, 1); bput(&lc, t, 72); nlc++;
    memset(t, 0, 48); P32(t, LC_DYLD_INFO_ONLY); P32(t + 4, 48); P32(t + 8, w_off[0]); P32(t + 12, w_len[0]); P32(t + 16, w_off[1]); P32(t + 20, w_len[1]);
    P32(t + 40, w_off[2]); P32(t + 44, w_len[2]); bput(&lc, t, 48); nlc++;
    memset(t, 0, 24); P32(t, 0x2); P32(t + 4, 24); P32(t + 8, w_off[5]); P32(t + 16, w_off[5]); P32(t + 20, w_len[5]); bput(&lc, t, 24); nlc++;
    for (int i = 0; i < r->mo.ncmds; i++) {
        uint32_t c = r->mo.cmds[i].cmd;
        if (c == 0x19 || c == 0x2 || c == 0xb || c == LC_DYLD_EXPORTS_TRIE || c == 0x80000034 || c == LC_DYLD_INFO_ONLY || c == LC_DYLD_INFO
            || c == 0x1e || c == 0x1d || c == 0x2a) continue;
        if (c == LC_FUNCTION_STARTS || c == LC_DATA_IN_CODE) {
            int w = c == LC_FUNCTION_STARTS ? 3 : 4; memset(t, 0, 16); P32(t, c); P32(t + 4, 16); P32(t + 8, w_off[w]); P32(t + 12, w_len[w]);
            bput(&lc, t, 16);
        } else bput(&lc, r->mo.cmds[i].raw, r->mo.cmds[i].size);
        nlc++;
    }
    uint64_t first = 0; for (int k = 0; k < out[0].nsecs; k++) if (!first || out[0].secs[k].addr < first) first = out[0].secs[k].addr;
    if (!first) first = r->base + PAGE;
    uint64_t room = first - r->base - 32;
    if (lc.n + 16 > room) die(2, "load commands need %zu bytes + 16 for a code signature, header room is %llu", lc.n, room);
    uint8_t *text = r->data[out[0].key];
    memcpy(text, cread(&C, r->base, 32), 32);
    P32(text + 16, nlc); P32(text + 20, (uint32_t)lc.n); P32(text + 24, U32(text + 24) & ~0x80000000u);
    memset(text + 32, 0, room); memcpy(text + 32, lc.p, lc.n);

    /* write */
    uint64_t total = foff + le.n; uint8_t *img = xcalloc(total, 1);
    for (int i = 0; i < nout; i++) memcpy(img + out[i]._fileoff + (out[i].vmaddr - out[i]._vm), r->data[out[i].key], r->datalen[out[i].key]);
    memcpy(img + foff, le.p, le.n);
    if (getenv("DSCX_GOTLIST")) { FILE *g = fopen(getenv("DSCX_GOTLIST"), "w");
        for (size_t i = 0; g && i < used.n; i++) fprintf(g, "%s0x%llx", i ? " " : "", (unsigned long long)used.e[i].k); if (g) fclose(g); }
    char tmp[4096]; snprintf(tmp, sizeof tmp, "%s.tmp", out_path);
    FILE *f = fopen(tmp, "wb"); if (!f || fwrite(img, 1, total, f) != total || fclose(f)) die(1, "cannot write %s", tmp);
    if (rename(tmp, out_path)) die(1, "cannot place %s", out_path);

    size_t flat = 0; for (size_t i = 0; i < nb; i++) flat += binds[i].ord == -2;
    size_t nreb = 0; for (size_t i = 0; i < rebases.n; i++) nreb += !(i && rebases.e[i].k == rebases.e[i - 1].k);
    const char *bn = strrchr(image_path, '/'); bn = bn ? bn + 1 : image_path;
    printf("%s: %zu rebases, %zu binds (%zu flat), %zu shared GOT slots, %zu method lists, %d new selector refs, %zu B new strings\n",
           bn, nreb, nb, flat, used.n, lists.n, nxsel, extra.n);
    if (r->problems) { printf("UNPLACED %d:\n%s", r->problems, r->probtxt); return 2; }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 5 && !strcmp(argv[1], "addlc")) return cmd_addlc(argv[2], argv[3], argv[4]);
    if (argc == 5 && !strcmp(argv[1], "rebuild")) return cmd_rebuild(argv[2], argv[3], argv[4]);
    if (argc == 6 && !strcmp(argv[1], "relink")) return cmd_relink(argv[2], argv[3], argv[4], argv[5]);
    fprintf(stderr, "usage: ggmacho addlc <in> <out> <dylib path>\n       ggmacho rebuild <cache main> <image path> <out>\n"
                    "       ggmacho relink <in> <out> <old dependency> <new dependency>\n");
    return 64;
}
