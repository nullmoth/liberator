/* slotcert.c - the slot templates checked against the interpreter. Each form below is an instruction pattern whose
   register and immediate fields are drawn at random per trial; every trial runs the same instruction, from the same
   random state and memory, once through its slot (slot_run, which stops at the BRK after it) and once through
   a64_step, and compares x0-x30, sp, nzcv, fpsr, v0-v31, the x6/x7 write marks and the data the instruction can reach.
   An instruction with no template runs through the helper, which is a64_step itself, so it passes trivially: the
   report says how many trials each form spent in a template.
     slotcert [-n TRIALS] [-seed N] [-opt N] [-break] [FORM...]     (no FORM: all of them)
   Built on the VM against the host's own objects (they need no host to run these):
     clang $CF -c a64_all.c a64slot.c slotcert.c && clang++ -arch x86_64 a64_all.o a64slot.o slotcert.o -o slotcert */
#include "a64i.h"
#include "a64slot.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#define B(i, hi, lo) (((i) >> (lo)) & ((1u << ((hi) - (lo) + 1)) - 1))
#define BIT(i, n) (((i) >> (n)) & 1u)

#define CODE 0x3a0000000ull                 /* the instruction, a BRK, then the literal pool */
#define DATA 0x3b0000000ull                 /* what a base register points into */
#define DLEN 0x2000ull

static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint64_t r64(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static unsigned rb(unsigned bits) { return (unsigned)(r64() & ((1ull << bits) - 1)); }

/* kind: what the fields mean and how the state is set up for them */
enum { K_PLAIN, K_BASE, K_LIT, K_CAS, K_BFM, K_IMM12, K_RND, K_RNDB, K_EXCL };
struct form { const char *name; uint32_t fixed; int kind; unsigned size; uint32_t rnd; };   /* rnd: bits drawn at random (K_RND, K_RNDB) */
static const struct form F[] = {
    {"mrs-tpidrro", 0xd53bd060, K_PLAIN, 0},
    {"ldaprb", 0x38bfc000, K_BASE, 1}, {"ldaprh", 0x78bfc000, K_BASE, 2},
    {"ldapr-w", 0xb8bfc000, K_BASE, 4}, {"ldapr-x", 0xf8bfc000, K_BASE, 8},
    {"ldr-lit-w", 0x18000000, K_LIT, 4}, {"ldr-lit-x", 0x58000000, K_LIT, 8}, {"ldrsw-lit", 0x98000000, K_LIT, 4},
    {"casb", 0x08a07c00, K_CAS, 1}, {"cash", 0x48a07c00, K_CAS, 2}, {"cas-w", 0x88a07c00, K_CAS, 4}, {"cas-x", 0xc8a07c00, K_CAS, 8},
    {"ldaddb", 0x38200000, K_CAS, 1}, {"ldaddh", 0x78200000, K_CAS, 2}, {"ldadd-w", 0xb8200000, K_CAS, 4}, {"ldadd-x", 0xf8200000, K_CAS, 8},
    {"swpb", 0x38208000, K_CAS, 1}, {"swph", 0x78208000, K_CAS, 2}, {"swp-w", 0xb8208000, K_CAS, 4}, {"swp-x", 0xf8208000, K_CAS, 8},
    {"bfm-w", 0x33000000, K_BFM, 4}, {"bfm-x", 0xb3400000, K_BFM, 8},
    {"ubfm-w", 0x53000000, K_BFM, 4}, {"ubfm-x", 0xd3400000, K_BFM, 8},
    {"sbfm-w", 0x13000000, K_BFM, 4}, {"sbfm-x", 0x93400000, K_BFM, 8},
    {"add-imm-x", 0x91000000, K_IMM12, 8},                  /* the negative control's form: -break must fail it */
    /* vImage's vector forms (every Q, size, lane, shift and register the mask allows; unallocated draws are skipped) */
    {"umov", 0x0e003c00, K_RND, 0, 0x401f03ff}, {"ins-gen", 0x4e001c00, K_RND, 0, 0x001f03ff},
    {"ins-elem", 0x6e000400, K_RND, 0, 0x001f7bff}, {"dup-elem", 0x0e000400, K_RND, 0, 0x401f03ff},
    {"dup-gen", 0x0e000c00, K_RND, 0, 0x401f03ff}, {"rev16", 0x0e201800, K_RND, 0, 0x400003ff},
    {"xtn", 0x0e212800, K_RND, 0, 0x40c003ff}, {"shr", 0x0f000400, K_RND, 0, 0x607f03ff},
    {"sra", 0x0f001400, K_RND, 0, 0x607f03ff}, {"shll", 0x0f00a400, K_RND, 0, 0x607f03ff},
    {"mla-mls", 0x0e209400, K_RND, 0, 0x60df03ff}, {"mul", 0x0e209c00, K_RND, 0, 0x60df03ff},
    {"max", 0x0e206400, K_RND, 0, 0x60df03ff}, {"min", 0x0e206c00, K_RND, 0, 0x60df03ff},
    {"stlr-ldar", 0x089ffc00, K_RNDB, 0, 0xc04003ff},           /* size, L, Rn, Rt: STLR STLRB STLRH, LDAR... */
    {"stllr-ldlar", 0x089f7c00, K_RNDB, 0, 0xc04003ff},
    {"dmb-dsb", 0xd503309f, K_RND, 0, 0x00000f20},              /* every option, DSB and DMB (op2 4, 5) */
    {"xtn-sat", 0x0e214800, K_RND, 0, 0x60c003ff},             /* SQXTN UQXTN (10100), every Q size U */
    {"sqxtun", 0x2e212800, K_RND, 0, 0x40c003ff},
    {"ldxr", 0x085f7c00, K_EXCL, 0, 0xc04083ff},                /* size, L=1, o0 (LDAXR), Rn, Rt */
    {"stxr", 0x08007c00, K_EXCL, 0, 0xc01f83ff},                /* size, Rs, o0 (STLXR), Rn, Rt */
    {"ld1-lane", 0x0d400000, K_RNDB, 0, 0x4000ffff}, {"st1-lane", 0x0d000000, K_RNDB, 0, 0x4000ffff},
    {"ld1-lane-post", 0x0dc00000, K_RNDB, 0, 0x401fffff}, {"st1-lane-post", 0x0d800000, K_RNDB, 0, 0x401fffff},
};
#define NF (int)(sizeof F / sizeof F[0])

/* one instruction of form f, with the state that makes its memory operand land in DATA */
static uint32_t make(const struct form *f, a64 *s, uint8_t *data, uint32_t *code) {
    uint32_t i = f->fixed;
    unsigned rt = rb(5), rn = rb(5), rm = rb(5);
    switch (f->kind) {
    case K_PLAIN: i |= rt; break;
    case K_BASE: case K_CAS: {
        i |= rt | rn << 5;
        if (f->kind == K_CAS) {
            i |= rm << 16;
            if (f->fixed & 0x00800000) i |= (uint32_t)rb(1) << 22 | (uint32_t)rb(1) << 15;   /* CAS: L, o0 */
            else i |= (uint32_t)rb(2) << 22;                                                  /* LDADD/SWP: A, R */
        }
        uint64_t off = (r64() % (DLEN - 16)) & ~(uint64_t)(f->size - 1), a = DATA + off;
        if (rn != 31 && rn != 29 && rb(1)) a |= (uint64_t)rb(8) << 56;                         /* a Swift tag */
        if (rn == 31) s->sp = a; else s->x[rn] = a;
        if (f->kind == K_CAS && rm != 31 && rm != rn && rb(1)) {                                /* half the CASes succeed */
            uint64_t v = 0; memcpy(&v, data + off, f->size);
            if (f->size < 8 && rb(1)) v |= r64() << (8 * f->size);                            /* bits the compare ignores */
            s->x[rm] = v;
        }
        break;
    }
    case K_LIT: {
        unsigned k = 2 + rb(9);                                                                /* words 2..513 after it */
        i |= rt | k << 5;
        (void)code;
        break;
    }
    case K_IMM12: i |= rt | rn << 5 | (uint32_t)rb(12) << 10; break;
    case K_RND: i |= (uint32_t)r64() & f->rnd; break;
    case K_RNDB: {
        i |= (uint32_t)r64() & f->rnd;
        rn = B(i, 9, 5); rm = B(i, 20, 16);
        uint64_t a = DATA + ((r64() % (DLEN - 16)) & ~7ull);
        if (rn != 31 && rn != 29 && rb(1)) a |= (uint64_t)rb(8) << 56;
        if (rn == 31) s->sp = a; else s->x[rn] = a;
        if (BIT(i, 23) && rm != 31 && rm != rn) s->x[rm] = (uint64_t)((int64_t)(r64() % 512) - 256);   /* post-index by Xm */
        break;
    }
    case K_EXCL: {                                          /* half the STXRs find their reservation, half of those intact */
        i |= (uint32_t)r64() & f->rnd;
        rn = B(i, 9, 5);
        unsigned n = 1u << B(i, 31, 30);
        uint64_t off = (r64() % (DLEN - 16)) & ~(uint64_t)(n - 1), a = DATA + off;
        if (rn != 31 && rn != 29 && rb(1)) a |= (uint64_t)rb(8) << 56;
        if (rn == 31) s->sp = a; else s->x[rn] = a;
        s->excl_addr = rb(1) ? a : r64(); s->excl_size = rb(2) ? (int)n : (int)(1u << rb(2)); s->excl_pair = rb(3) == 0;
        uint64_t v = 0; memcpy(&v, data + off, n); s->excl_val[0] = rb(1) ? v : r64() & (n == 8 ? ~0ull : (1ull << 8 * n) - 1);
        s->excl_val[1] = r64();
        break;
    }
    case K_BFM: {
        unsigned immr = f->size == 8 ? rb(6) : rb(5), imms = f->size == 8 ? rb(6) : rb(5);
        i |= rt | rn << 5 | immr << 16 | imms << 10;
        break;
    }
    }
    return i;
}

static int same(const a64 *a, const a64 *b, const uint8_t *da, const uint8_t *db, char *why, size_t wn) {
    for (int r = 0; r < 31; r++) if (a->x[r] != b->x[r]) { snprintf(why, wn, "x%d %llx vs %llx", r, (unsigned long long)a->x[r], (unsigned long long)b->x[r]); return 0; }
    if (a->sp != b->sp) { snprintf(why, wn, "sp %llx vs %llx", (unsigned long long)a->sp, (unsigned long long)b->sp); return 0; }
    if (a->nzcv != b->nzcv) { snprintf(why, wn, "nzcv %llx vs %llx", (unsigned long long)a->nzcv, (unsigned long long)b->nzcv); return 0; }
    if (a->fpsr != b->fpsr) { snprintf(why, wn, "fpsr"); return 0; }
    if (memcmp(a->v, b->v, sizeof a->v)) { snprintf(why, wn, "v registers"); return 0; }
    if (a->excl_size != b->excl_size || (a->excl_size && (a->excl_addr != b->excl_addr || a->excl_val[0] != b->excl_val[0] || a->excl_pair != b->excl_pair))) {
        snprintf(why, wn, "reservation %d/%llx/%llx/%d vs %d/%llx/%llx/%d", a->excl_size, (unsigned long long)a->excl_addr, (unsigned long long)a->excl_val[0],
                 a->excl_pair, b->excl_size, (unsigned long long)b->excl_addr, (unsigned long long)b->excl_val[0], b->excl_pair); return 0; }
    unsigned wa = a->argw | a->argwx[0] | a->argwx[1] << 1, wb = b->argw | b->argwx[0] | b->argwx[1] << 1;
    if (wa != wb) { snprintf(why, wn, "x6/x7 marks %u vs %u", wa, wb); return 0; }
    for (unsigned k = 0; k < DLEN; k++) if (da[k] != db[k]) { snprintf(why, wn, "memory at +%#x: %02x vs %02x", k, da[k], db[k]); return 0; }
    return 1;
}

int main(int argc, char **argv) {
    long trials = 20000; int opt = OPT_INPLACE | OPT_NOZX, want[NF], nwant = 0;
    memset(want, 0, sizeof want);
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "-n") && a + 1 < argc) trials = atol(argv[++a]);
        else if (!strcmp(argv[a], "-seed") && a + 1 < argc) rs = strtoull(argv[++a], 0, 0) | 1;
        else if (!strcmp(argv[a], "-opt") && a + 1 < argc) opt = atoi(argv[++a]);
        else if (!strcmp(argv[a], "-break")) slot_break = 1;
        else { for (int k = 0; k < NF; k++) if (!strcmp(argv[a], F[k].name)) { want[k] = 1; nwant++; } }
    }
    uint32_t *code = mmap((void *)CODE, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    uint8_t *data = mmap((void *)DATA, DLEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    if (code == MAP_FAILED || data == MAP_FAILED) { perror("mmap"); return 2; }
    static uint8_t snap[DLEN], after[DLEN];
    slot_opt = opt; slot_lazy = 0; slot_learn = 0;
    for (int k = 0; k < 1024; k++) code[k] = (uint32_t)r64();
    code[0] = 0xd503201f; code[1] = 0xd4200000;                                               /* NOP; BRK #0 */
    if (slot_image_add(CODE, 0x1000) < 0) { fprintf(stderr, "slot_image_add failed\n"); return 2; }
    int bad = 0;
    for (int k = 0; k < NF; k++) {
        if (nwant && !want[k]) continue;
        long fails = 0, tmpl = 0, skip = 0;
        for (long t = 0; t < trials; t++) {
            a64 s0; memset(&s0, 0, sizeof s0);
            for (int r = 0; r < 31; r++) s0.x[r] = r64();
            s0.sp = r64() & ~15ull; s0.nzcv = (uint64_t)rb(4) << 28; s0.tsd = r64();
            for (int r = 0; r < 32; r++) for (int b = 0; b < 16; b++) s0.v[r][b] = (uint8_t)r64();
            for (unsigned b = 0; b < DLEN; b++) data[b] = (uint8_t)r64();
            uint32_t i = make(&F[k], &s0, data, code);
            void *mk; slot_overflow_mark(&mk);                                                 /* each trial's code, given back */
            if (getenv("SLOTCERT_TRACE")) { fprintf(stderr, "%s %08x\n", F[k].name, i); fflush(stderr); }
            code[0] = i; slot_patch(CODE);
            struct slot_stats st0, st1; slot_stats_get(&st0);
            memcpy(snap, data, DLEN);
            a64 s1 = s0; s1.pc = CODE;
            uint64_t r = slot_run(&s1);
            slot_stats_get(&st1);
            if (st1.helper == st0.helper) tmpl++;
            memcpy(after, data, DLEN); memcpy(data, snap, DLEN);
            a64 s2 = s0; s2.pc = CODE;
            int ev = a64_step(&s2, i);
            if (ev == A64_NEXT) s2.pc = CODE + 4;
            else { skip++; if (st1.helper == st0.helper) tmpl--; slot_overflow_reset(mk); continue; }   /* unallocated: nothing to compare */
            char why[160] = "";
            if (r != SLOT_EXIT || s1.pc != CODE + 4) snprintf(why, sizeof why, "slot_run gave %#llx, pc %#llx", (unsigned long long)r, (unsigned long long)s1.pc);
            else if (ev != A64_NEXT) snprintf(why, sizeof why, "a64_step gave %d", ev);
            else same(&s1, &s2, after, data, why, sizeof why);
            if (why[0]) { if (fails++ < 3) printf("  FAIL %s %08x: %s\n", F[k].name, i, why); }
            slot_overflow_reset(mk);
        }
        printf("%-13s %6ld trials, %6ld in the template, %5ld unallocated, %ld wrong\n", F[k].name, trials - skip, tmpl, skip, fails);
        if (fails) bad = 1;
    }
    return bad;
}
