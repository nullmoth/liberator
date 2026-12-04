/* a64slot.c - fixed-slot execution of arm64 code on x86-64.

   Every arm64 instruction at address A in an image's text gets one 32-byte slot of x86 code at
       slot(A) = SB + (A - TB) * 8.
   Any arm64 address (a function start, a branch into the middle of a function, a return address) is turned into
   an x86 address by that arithmetic, so the processor follows direct branches itself and indirect branches cost one
   range check. There is no lookup table and no dispatch loop between instructions.

   Semantics have one source: the interpreter's decoders (a64_*_spec) say what an instruction is, and any instruction
   without a template runs through the interpreter's own a64_step from inside its slot ("helper" slots), with the
   guest registers written back to the state first. Anything that must leave (a system call, a trap, a branch out of
   the image) is an "exit" slot: control returns to the caller with s->pc at that instruction, not yet executed, so
   the interpreter runs it exactly as it would have anyway. The certifier (slotcert.c) checks every template against
   a64_step on random states.

   Register file while in slots:
     rbx = the a64 state.  rax, rcx, rdx, r11 = scratch.
     Ten guest registers live in host registers (the most used ones in the M6 census): sp, x0, x1, x2, x8, x9, x19,
     x20, x21, x30. The rest live in the state. All mapped registers are written back before any C call.
   Flags while in slots: s->nzcv holds an x86 flag image (AH from LAHF, AL = OF), with the carry stored INVERTED
   relative to arm64 C (x86 "borrow" form), so every arm64 condition is a single x86 condition code. slot_run()
   converts on the way in and out; the helper converts around each a64_step. */
#include "a64_priv.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <pthread.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif
#include "a64slot.h"
#include "a64_esttab.h"

enum { RAX = 0, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };
#define SLOT 32
#define GSP 31                      /* index of the guest stack pointer in map[] / goff() */

/* THE MAPPING IS PER IMAGE, chosen from that image's own register use when it is converted (rmap_choose). A
      fixed set (sp x0 x1 x2 x8 x9 x19 x20 x21 x30, from the M6 census over whole programs) left a leaf kernel's
      x10-x17 in memory and measured 3.72x native on the PC. Eleven host registers carry guest registers; rax, rcx
      and rdx are scratch and rbx is the state. */
static const int HOSTREGS[] = {RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15};
#define NHOST ((int)(sizeof HOSTREGS / sizeof HOSTREGS[0]))
struct rmap { int8_t g2h[32]; int n; int8_t g[16], h[16]; };
static const struct rmap *CM;           /* the map of the image being emitted */
static uint64_t KMASK;                  /* the TBI mask of the image being emitted (tbi_reg), 0 = none */

static int32_t goff(int g) { return g == GSP ? (int32_t)offsetof(a64, sp) : (int32_t)(offsetof(a64, x) + 8 * g); }
#define OFF_PC   ((int32_t)offsetof(a64, pc))
#define OFF_NZ   ((int32_t)offsetof(a64, nzcv))
#define OFF_ARGW ((int32_t)offsetof(a64, argw))
#define OFF_HOSTSP ((int32_t)offsetof(a64, hostsp))
#define OFF_LK   ((int32_t)offsetof(a64, lk))
#define OFF_ARGWX ((int32_t)offsetof(a64, argwx))
int slot_opt;                           /* OPT_* for images added from now on (a64slot.h) */
static int OPT;                         /* the options of the image being emitted */
static int ZXD;                         /* the template's last op already zero-extended its 32-bit result (OPT_NOZX) */

/* ───────────────────────── the x86 encoder ───────────────────────── */
typedef struct { uint8_t buf[512]; int n; uint64_t va; unsigned seq; } E;   /* va = run address of buf[0]; seq counts every byte emitted, never rewound */
static uint64_t ecur(E *e) { return e->va + (uint64_t)e->n; }
/* LZCNT (CPUID 0x80000001 ECX bit 5). Older CPUs decode its bytes as BSR, so the CLZ template is used only when set. */
static int slot_has_lzcnt(void) {
    static int v = -1;
    if (v < 0) {
        unsigned a = 0x80000000u, b, c, d;
        __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0));
        if (a < 0x80000001u) v = 0;
        else { a = 0x80000001u; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = (c >> 5) & 1; }
    }
    return v;
}
/* a template past its buffer, or a short jump past 127 bytes, would be wrong code: stop loudly instead */
static void emit_bug(const char *what) { fprintf(stderr, "a64slot: %s\n", what); abort(); }
static void b1(E *e, unsigned v) { if (e->n >= (int)sizeof e->buf) emit_bug("template too long"); e->buf[e->n++] = (uint8_t)v; e->seq++; }
static void b4(E *e, uint32_t v) { if (e->n > (int)sizeof e->buf - 4) emit_bug("template too long"); memcpy(e->buf + e->n, &v, 4); e->n += 4; e->seq++; }
static void b8(E *e, uint64_t v) { if (e->n > (int)sizeof e->buf - 8) emit_bug("template too long"); memcpy(e->buf + e->n, &v, 8); e->n += 8; e->seq++; }
static void rex(E *e, int w, int r, int x, int b, int force) {
    unsigned v = 0x40 | (w ? 8 : 0) | ((r & 8) ? 4 : 0) | ((x & 8) ? 2 : 0) | ((b & 8) ? 1 : 0);
    if (v != 0x40 || force) b1(e, v);
}
typedef struct { int base, index, scale; int32_t disp; } M;    /* index -1 = none; scale = 0..3 (log2) */
static M mb(int base, int32_t disp) { M m = {base, -1, 0, disp}; return m; }
static void modrm_mem(E *e, int reg, M m) {
    int mod = (m.disp == 0 && (m.base & 7) != 5) ? 0 : (m.disp >= -128 && m.disp <= 127) ? 1 : 2;
    if (m.index < 0 && (m.base & 7) != 4) {
        b1(e, (unsigned)(mod << 6 | (reg & 7) << 3 | (m.base & 7)));
    } else {
        int idx = m.index < 0 ? 4 : m.index;
        b1(e, (unsigned)(mod << 6 | (reg & 7) << 3 | 4));
        b1(e, (unsigned)(m.scale << 6 | (idx & 7) << 3 | (m.base & 7)));
    }
    if (mod == 1) b1(e, (unsigned)(uint8_t)m.disp); else if (mod == 2) b4(e, (uint32_t)m.disp);
}
/* opcode bytes (1 or 2; 0x0f first), reg field, memory operand */
static void op_m(E *e, int pfx66, int w, int force, unsigned o1, int o2, int reg, M m) {
    if (pfx66) b1(e, 0x66);
    rex(e, w, reg, m.index < 0 ? 0 : m.index, m.base, force);
    b1(e, o1); if (o2 >= 0) b1(e, (unsigned)o2);
    modrm_mem(e, reg, m);
}
static void op_r(E *e, int w, int force, unsigned o1, int o2, int reg, int rm) {
    rex(e, w, reg, 0, rm, force);
    b1(e, o1); if (o2 >= 0) b1(e, (unsigned)o2);
    b1(e, (unsigned)(0xc0 | (reg & 7) << 3 | (rm & 7)));
}
/* ALU r/m <- reg: add 01, or 09, and 21, sub 29, xor 31, cmp 39, test 85, mov 89 */
static void alu_rr(E *e, unsigned opc, int w, int dst, int src) { op_r(e, w, 0, opc, -1, src, dst); }
static void mov_rr(E *e, int w, int dst, int src) { if (dst != src || !w) alu_rr(e, 0x89, w, dst, src); }
/* ALU with immediate: /0 add /1 or /4 and /5 sub /6 xor /7 cmp */
static void alu_ri(E *e, int ext, int w, int dst, int32_t imm) {
    if (imm >= -128 && imm <= 127) { op_r(e, w, 0, 0x83, -1, ext, dst); b1(e, (unsigned)(uint8_t)imm); }
    else { op_r(e, w, 0, 0x81, -1, ext, dst); b4(e, (uint32_t)imm); }
}
static void mov_ri(E *e, int dst, uint64_t v) {
    if (v <= 0xffffffffull) { rex(e, 0, 0, 0, dst, 0); b1(e, 0xb8 + (dst & 7)); b4(e, (uint32_t)v); }
    else if ((int64_t)v == (int32_t)v) { op_r(e, 1, 0, 0xc7, -1, 0, dst); b4(e, (uint32_t)v); }
    else { rex(e, 1, 0, 0, dst, 0); b1(e, 0xb8 + (dst & 7)); b8(e, v); }
}
static void ld64(E *e, int dst, M m) { op_m(e, 0, 1, 0, 0x8b, -1, dst, m); }
static void st64(E *e, M m, int src) { op_m(e, 0, 1, 0, 0x89, -1, src, m); }
/* shift by immediate: /0 rol /1 ror /4 shl /5 shr /7 sar ; by cl: D3 */
static void sh_ri(E *e, int ext, int w, int r, unsigned n) { if (n) { op_r(e, w, 0, 0xc1, -1, ext, r); b1(e, n); } }
static void sh_rcl(E *e, int ext, int w, int r) { op_r(e, w, 0, 0xd3, -1, ext, r); }
static void unary(E *e, int ext, int w, int r) { op_r(e, w, 0, 0xf7, -1, ext, r); }    /* /2 not /3 neg /4 mul /5 imul /6 div /7 idiv */
static void imul_rr(E *e, int w, int dst, int src) { op_r(e, w, 0, 0x0f, 0xaf, dst, src); }
static void cmov(E *e, int cc, int w, int dst, int src) { op_r(e, w, 0, 0x0f, 0x40 + cc, dst, src); }
static void lea(E *e, int dst, M m) { op_m(e, 0, 1, 0, 0x8d, -1, dst, m); }
/* EVERY rel32 IS CHECKED. Code lives in separate mappings (slots, stubs, skills); a jump that does not fit in
      +-2 GB was silently truncated before, and where it landed depended on where the OS put the mappings - suspected
      cause of an intermittent total failure (1.85M mismatches once, then 6 clean runs) on 11-16. All code now comes
      from one arena (code_alloc), and a distance that still does not fit stops the process with its numbers. */
static uint32_t rel32(uint64_t from, uint64_t to) {
    int64_t d = (int64_t)(to - from);
    if (d != (int32_t)d) { fprintf(stderr, "a64slot: rel32 out of range: %llx -> %llx\n", (unsigned long long)from, (unsigned long long)to); abort(); }
    return (uint32_t)(int32_t)d;
}
static void jmp_to(E *e, uint64_t t) { b1(e, 0xe9); b4(e, rel32(ecur(e) + 4, t)); }
static void call_to(E *e, uint64_t t) { b1(e, 0xe8); b4(e, rel32(ecur(e) + 4, t)); }
static void jcc_to(E *e, int cc, uint64_t t) { b1(e, 0x0f); b1(e, 0x80 + (unsigned)cc); b4(e, rel32(ecur(e) + 4, t)); }
/* short forward jump, patched by fix8() */
static int jcc8(E *e, int cc) { b1(e, cc < 0 ? 0xeb : 0x70 + (unsigned)cc); b1(e, 0); return e->n; }
static void fw_drop(void);
static void fix8(E *e, int at) { if (e->n - at > 127) emit_bug("short jump out of range"); e->buf[at - 1] = (uint8_t)(e->n - at); fw_drop(); }   /* a join: see FW */
/* the same with a 32-bit displacement, for a jump over more than 127 bytes */
static int jcc32(E *e, int cc) { b1(e, 0x0f); b1(e, 0x80 + (unsigned)cc); b4(e, 0); return e->n; }
static void fix32(E *e, int at) { int32_t r = e->n - at; memcpy(e->buf + at - 4, &r, 4); fw_drop(); }

/* ───────────────────────── guest registers and flags ───────────────────────── */
/* THE EMISSION CONTEXT. Ordinary slots: every field 0. A learned skill (slot_consolidate) sets them per instruction:
      fuse_out  the setter leaves its flags in EFLAGS (borrow form) and does NOT write the image (the next instruction
                reads them, nothing after it does, and nothing can enter between the two);
      fuse_in   the reader finds its flags in EFLAGS and does NOT load the image;
      noflag    zeroes and +1s are done with mov/lea so they cannot disturb live EFLAGS;
      tgt       where a direct branch to an arm64 address goes (the skill's own copy of that instruction);
      edge      a fused B.cond after which the flags are live on one way only: 1 = taken (the save is in a thunk on the
                way there), 2 = not taken (the save follows the jcc), EFS below. */
static struct { int fuse_out, fuse_in, noflag, edge; uint64_t (*tgt)(uint64_t); } X;
static uint64_t branch_to(const void *m, uint64_t t);

/* STORE FORWARDING (12-02). A guest register without a host one is written to the state and, often by the very next
      instruction, read back: objc_msgSend's skill stored x14 (the isa) and loaded it again at once, x11 twice more -
      each a store-to-load round trip of ~5 cycles on the pointer chase. FW remembers the last such store: the host
      register h still holds the value as long as nothing was emitted since (e->seq) and no jump lands between (fix8
      and fix32 drop it; a skill carries it to its next instruction only when that one is no branch target). Then the
      read is a register move, or nothing; the store stays, so the state is always whole. ARM2X86_SLOTS_FWD=0: off */
static struct { const E *e; unsigned seq; int g, h; } FW;
static int FW_CARRY;                    /* a skill hands FW to the instruction it emits next */
static void fw_drop(void) { FW.e = 0; }
static int fw_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_FWD"); on = !v || atoi(v) > 0; }
    return on;
}
/* read a guest register into host register h. sp=1: register 31 is the stack pointer; sp=0: it reads zero. */
static void gld(E *e, int h, int r, int sp) {
    if (r == 31 && !sp) { if (X.noflag) mov_ri(e, h, 0); else alu_rr(e, 0x31, 0, h, h); return; }
    int g = r == 31 ? GSP : r;
    if (CM->g2h[g] >= 0) { mov_rr(e, 1, h, CM->g2h[g]); return; }
    if (FW.e == e && FW.seq == e->seq && FW.g == g) {                 /* just stored from FW.h: still there */
        if (h != FW.h) mov_rr(e, 1, h, FW.h);
        FW.seq = e->seq;
        return;
    }
    ld64(e, h, mb(RBX, goff(g)));
}
/* write host register h to a guest register at width w (0 = W, zero the top half). Never touches the flags
   except through the argw mark, so callers save the flags BEFORE calling this. */
static void gst(E *e, int r, int h, int w, int sp) {
    if (r == 31 && !sp) return;
    int g = r == 31 ? GSP : r;
    /* OPT_NOZX: a 32-bit x86 op already cleared the top half, so the extra mov is skipped when the template says so */
    if (!w && !((OPT & OPT_NOZX) && ZXD)) mov_rr(e, 0, h, h);
    ZXD = 0;
    if (CM->g2h[g] >= 0) mov_rr(e, 1, CM->g2h[g], h);
    else { st64(e, mb(RBX, goff(g)), h); if (fw_on()) { FW.e = e; FW.seq = e->seq; FW.g = g; FW.h = h; } }
    /* MEASURED 11-16: an `or byte [argw]` per x6/x7 write chained every write of the hash loop through one byte of
          memory (11 a round). A plain byte store per register has no read and no flags. The runtime folds argwx into
          argw (a64_rt must read argw | argwx[0] | argwx[1] << 1 and clear all three at a call boundary). */
    if (r == 6 || r == 7) { op_m(e, 0, 0, 0, 0xc6, -1, 0, mb(RBX, OFF_ARGWX + (r - 6))); b1(e, 1); }
}
static void spill_all(E *e) { for (int i = 0; i < CM->n; i++) st64(e, mb(RBX, goff(CM->g[i])), CM->h[i]); }
static void reload_all(E *e) { for (int i = 0; i < CM->n; i++) ld64(e, CM->h[i], mb(RBX, goff(CM->g[i]))); }
/* x30 <- host register h (BL / BLR) */
static void set_lr(E *e, int h) { if (CM->g2h[30] >= 0) mov_rr(e, 1, CM->g2h[30], h); else st64(e, mb(RBX, goff(30)), h); }
/* op reg, [rip + target]: a constant beside the code, so no scratch register is needed to hold it */
static void op_rip(E *e, int w, unsigned opc, int reg, uint64_t target) {
    rex(e, w, reg, 0, 0, 0); b1(e, opc); b1(e, (unsigned)(0x05 | (reg & 7) << 3));
    b4(e, rel32(ecur(e) + 4, target));
}
/* the current x86 flags -> the state (clobbers rax) */
static void flags_save(E *e) {
    b1(e, 0x9f);                                    /* lahf */
    b1(e, 0x0f); b1(e, 0x90); b1(e, 0xc0);          /* seto al */
    /* a 32-bit store and load, not 16: AX is a partial register, and on Intel a 16-bit write after LAHF/SETO
          costs merge uops on every flag-setting instruction. The upper bytes are don't-care (the image is AX). */
    op_m(e, 0, 0, 0, 0x89, -1, RAX, mb(RBX, OFF_NZ));   /* mov [nz], eax */
}
/* the state -> x86 flags (clobbers rax) */
static void flags_load(E *e) {
    op_m(e, 0, 0, 0, 0x8b, -1, RAX, mb(RBX, OFF_NZ));   /* mov eax, [nz] (a full write: no merge) */
    b1(e, 0x04); b1(e, 0x7f);                       /* add al, 0x7f: OF = (al == 1) */
    b1(e, 0x9e);                                    /* sahf */
}
/* arm64 condition -> x86 condition code, with the carry in borrow form. 14/15 = always (-1). */
static const int CC[16] = {4, 5, 3, 2, 8, 9, 0, 1, 7, 6, 0xd, 0xc, 0xf, 0xe, -1, -1};
static uint16_t img_of(unsigned n, unsigned z, unsigned c, unsigned v) {
    return (uint16_t)(((n << 7) | (z << 6) | 0x02 | (c ? 0 : 1)) << 8 | v);
}
static void arm2img(a64 *s) {
    uint64_t f = s->nzcv;
    s->nzcv = img_of((unsigned)(f >> 31) & 1, (unsigned)(f >> 30) & 1, (unsigned)(f >> 29) & 1, (unsigned)(f >> 28) & 1);
}
static void img2arm(a64 *s) {
    unsigned ah = (unsigned)(s->nzcv >> 8) & 0xff, al = (unsigned)s->nzcv & 1;
    s->nzcv = (uint64_t)(((ah >> 7) & 1) << 31 | ((ah >> 6) & 1) << 30 | ((~ah) & 1) << 29 | al << 28);
}

/* ───────────────────────── images and their stubs ───────────────────────── */
typedef struct {
    uint64_t tb, tlen;          /* arm64 text */
    uint64_t sb;                /* slot base */
    struct rmap map;            /* which guest registers live in host registers inside this image */
    int opt;                    /* OPT_* this image was converted with */
    uint64_t enter;             /* reload this image's registers, then jmp rax */
    uint64_t exit;              /* leave before the instruction whose address is in rdx */
    uint64_t helper;            /* run the instruction at rdx through a64_step (entered by call) */
    uint64_t ijmp, icall;       /* indirect branch: rax = target, rdx = the branch's address */
    uint64_t lookj, lookc;      /* the same, when the target is not in this image */
    uint64_t *fret; size_t nfret;   /* sorted: BL targets whose caller reads the flags after the call (outlined callees) */
    uint64_t konst;             /* tb, tlen, sb as data for RIP-relative operands */
    uint8_t *ovf, *ovf_end;     /* this image's overflow area (templates longer than a slot) */
    uint64_t hot;               /* a loop got hot: the engine learns its function (entered like the helper) */
    uint64_t check;             /* debug (ARM2X86_SLOTS_CHECK): the state, logged from C, then the template */
    uint8_t *lab;               /* per instruction: 1 = a label (branch target / return point: patchable NOP first),
                                   2 = a backward direct branch, 4 = a direct call, 8 = a function start (each of
                                   these counts down in cnt[]) */
    uint32_t *cnt;              /* per instruction: the back-edge countdown */
    uint8_t *hcur, *hend;       /* the hot-call stubs */
    uint8_t lazy;               /* slots converted a page at a time, on the first fault into the page (slot_lazy) */
    uint64_t slen;              /* the slots' length, page-rounded when lazy */
    uint8_t *pdone;             /* lazy: per slot page, converted */
    uint8_t *scur, *send;       /* lazy: this image's own room for skills, within rel32 of its slots */
    uint32_t mapid;             /* the same for images whose maps are the same (a branch between them needs no remap) */
    uint64_t retmiss;           /* CALLRET: a RET whose x30 is not the top pair's (rax = x30, rdx = the RET) */
    uint64_t ijmpf, icallf;     /* ILK's miss: rax = target, rcx = its table entry, rdx = the branch (shared map only) */
} img_t;
static uint64_t slot_resolve(const img_t *m, uint64_t S); static int hops_on(void);
#define MAXIMG 2048                         /* SpringBoard runs code from ~260 images, the cache has 1785 */
static img_t imgs[MAXIMG];
static int nimg;
static uint64_t ENTER, EXIT_TAIL;
static uint64_t (*slot_enter)(a64 *, uint64_t slot, uint64_t enter_stub);
/* CALLRET (lazy slots with the fixed map; ARM2X86_SLOTS_CALLRET=0 turns it off): A GUEST CALL IS AN x86 CALL, so its return rides the
      CPU's return predictor instead of one shared indirect jmp per image (ijmp's jmp rax took every RET of the image).
      BL / BLR push the guest return address, then call: the host stack holds pairs {host return point, guest return
      address} above the base ENTER set (state->hostsp, the previous one saved under it, then a guard pair). RET compares
      x30 with the top pair's guest address: the same -> ret 8 (to the instruction after the call, which goes on at x30);
      not -> the image's retmiss stub, then ijmp as before. A pair's host point is a function of its guest address alone
      (the code after the call that pushed it continues at that address, in the one map), so a match is right whichever
      pair it is; a pair that is never popped (longjmp, a tail-calling coroutine) only costs predictions, and the exits
      reset the stack to the base. */
static int CALLRET;
#define CR_GUARD 0xfffffffffffffff1ull          /* the base pair's guest address: no RET can mean it (non-canonical) */
#define CR_CAP (256u << 10)                     /* pairs above this much host stack are dropped at the next retmiss */
static uint64_t *cr_guard_cell;                 /* the base pair's host address: a stub that exits at CR_GUARD */
static struct rmap FIXED_MAP; static int fixed_set;  /* ARM2X86_SLOTS_MAP=fixed: the one map of every image */
static int cr_on(void) { return CALLRET && fixed_set && !(OPT & OPT_RSP) && FIXED_MAP.g2h[30] >= 0; }
static int cr_ok(void) { return cr_on() && !memcmp(CM->g2h, FIXED_MAP.g2h, sizeof FIXED_MAP.g2h); }
static void remap(E *e, const struct rmap *from, const struct rmap *to);
static uint64_t stub_target(uint64_t a);
/* CALLRET in the stubs: pairs past CR_CAP dropped back to the base (rcx is free on the way into ijmp and icall). The
   check runs on every indirect branch: a Swift async function "returns" by tail-calling its caller's continuation
   through BR, so each of its calls leaves a pair no RET pops. */
static void cr_cap(E *e) {
    ld64(e, RCX, mb(RBX, OFF_HOSTSP));
    alu_rr(e, 0x29, 1, RCX, RSP);                                    /* sub rcx, rsp: the pairs' bytes */
    alu_ri(e, 7, 1, RCX, (int32_t)CR_CAP);
    int ok = jcc8(e, 6);                                             /* jbe */
    ld64(e, RSP, mb(RBX, OFF_HOSTSP));
    fix8(e, ok);
}
static uint8_t *code_lo;
static struct slot_stats st;
int slot_break;

/* CODE IS READ THROUGH slot_word(). Inside the generic host a guest code page can be SEALED (PROT_NONE, so a native
   jump into guest code faults and is redirected); the host keeps a read-only alias of it. Reading the page itself
   faulted 64 times a page while an image was converted (measured 11-16, awk). The interpreter's a64_fetch reads the
   same way. Outside the host (certifier, bench) there is no seal and the word is read in place. */
#if A2X_SLOTS
extern unsigned char *a2x_pg_sealed;
extern unsigned long a2x_alias_delta;
static uint32_t slot_word(uint64_t a) {
    if (a2x_pg_sealed && a - 0x100000000ull < 0x80000000ull && a2x_pg_sealed[(a - 0x100000000ull) >> 12] == 1) a += a2x_alias_delta;
    uint32_t w; memcpy(&w, (const void *)(uintptr_t)a, 4); return w;
}
#else
static uint32_t slot_word(uint64_t a) { uint32_t w; memcpy(&w, (const void *)(uintptr_t)a, 4); return w; }
#endif
/* n words from a into one buffer the converter reuses (conversion is single-threaded: the host holds its lock) */
static uint32_t *words_buf; static size_t words_cap;
static const uint32_t *slot_words(uint64_t a, size_t n) {
    uint32_t *buf = words_buf;
    if (n > words_cap) { free(words_buf); words_cap = n; buf = words_buf = malloc(n * 4); if (!buf) { words_cap = 0; return 0; } }
    for (size_t k = 0; k < n; k++) buf[k] = slot_word(a + 4 * k);
    return buf;
}

/* which image a code address is in: asked on every entry from the interpreter and every indirect branch that leaves an
   image (a call through a stub into another library). A page cache answers first: one word per entry, the page and
   the image index packed together so a racing reader sees one or the other, never half of each (images are never
   removed); then a binary search of the images by address. 12-02: the cache was 4096 entries at the page number's
   low bits, so in a 1.5 GB shared cache code 16 MB apart took turns in one entry, and each miss walked the ~190
   images: slot_lookup_c was 9% of the Music app's running time while it switched tabs. */
#define IMGC 4096                      /* 32 KB a table: a bigger one missed the CPU's caches (12-02: 2 x 512 KB was slower) */
static uint64_t img_cache[IMGC];
static uint64_t img_none[IMGC];        /* page << 16 | the image count then: a page in no image, while no image is added
                                          (native code, the host's own: every call out of the guest asks) */
static int *img_order;                 /* [count, image indices by tb...], rebuilt whole on each add and published at
                                          once; an old one stays valid (a reader may still hold it) */
static int img_last_at_or_below(const int *ord, uint64_t a) {   /* an index into ord, 0 = none */
    int lo = 1, hi = ord[0];
    while (lo <= hi) { int mid = (lo + hi) >> 1; if (imgs[ord[mid]].tb <= a) lo = mid + 1; else hi = mid - 1; }
    return hi;
}
static const img_t *img_find(uint64_t a) {
    uint64_t pg = a >> 12;
    unsigned h = (unsigned)((pg * 0x9e3779b97f4a7c15ull) >> 52);
    uint64_t e = __atomic_load_n(&img_cache[h], __ATOMIC_RELAXED);
    if ((e >> 12) == pg && (e & 4095)) { const img_t *m = &imgs[(e & 4095) - 1]; if (a - m->tb < m->tlen) return m; }
    int ni = __atomic_load_n(&nimg, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&img_none[h], __ATOMIC_RELAXED) == (pg << 16 | (uint64_t)ni)) return 0;
    const int *ord = __atomic_load_n(&img_order, __ATOMIC_ACQUIRE);
    int found = -1;
    if (ord && ord[0] == ni) {
        int k = img_last_at_or_below(ord, a);
        if (k >= 1 && a - imgs[ord[k]].tb < imgs[ord[k]].tlen) found = ord[k];
        else {
            /* in no image: remembered for the page only when no image touches any of it (one image's tail and the
               next one's head can share a page) */
            uint64_t p0 = pg << 12;
            int j = img_last_at_or_below(ord, p0 + 4095);
            if (j < 1 || imgs[ord[j]].tb + imgs[ord[j]].tlen <= p0)
                __atomic_store_n(&img_none[h], pg << 16 | (uint64_t)ni, __ATOMIC_RELAXED);
            return 0;
        }
    } else                             /* the index is behind (an image is being added): the walk */
        for (int i = 0; i < ni; i++) if (a - imgs[i].tb < imgs[i].tlen) { found = i; break; }
    if (found < 0) return 0;
    __atomic_store_n(&img_cache[h], pg << 12 | (uint64_t)(found + 1), __ATOMIC_RELAXED);
    return &imgs[found];
}
static int img_by_tb(const void *x, const void *y) {
    uint64_t a = imgs[*(const int *)x].tb, b = imgs[*(const int *)y].tb;
    return a < b ? -1 : a > b;
}
static void img_order_rebuild(void) {  /* under slot_mu, after an image is counted */
    int n = nimg, *o = malloc((size_t)(n + 1) * sizeof *o);
    if (!o) return;
    o[0] = n;
    for (int i = 0; i < n; i++) o[i + 1] = i;
    qsort(o + 1, (size_t)n, sizeof *o, img_by_tb);
    __atomic_store_n(&img_order, o, __ATOMIC_RELEASE);
}

/* C side of a helper slot: run one instruction through the interpreter. 0 = carry on with the next slot;
   SLOT_EXIT = leave with s->pc at the next unexecuted instruction; SLOT_EVENT|ev = it executed a control
   transfer (only reachable if the classifier sent a branch here). */
/* the helper census (slot_census = 1): which instructions the helper runs, by address, so the next templates are chosen
   from what real programs execute, not from what we guess they do */
int slot_census;
int slot_census_shift = 24;            /* ARM2X86_SLOTS_CENSUS=<n>, 10..32: a dump every 2^n helper calls */
#define CEN_N 4096
static struct { uint64_t a, n; uint32_t w; } cen[CEN_N];
void slot_census_dump(FILE *f, int top);
/* a long-lived process (SpringBoard) never reaches the dump at exit: every 2^24 helper calls the census so far goes to
   the log and starts over, so the log reads as what the helper ran in each stretch (an unfold, a fold) */
static void census_hit(uint64_t A, uint32_t w) {
    static unsigned long calls;
    if (!(__atomic_add_fetch(&calls, 1, __ATOMIC_RELAXED) & ((1ul << slot_census_shift) - 1))) {
        extern FILE *a2x_errf(void);
        fprintf(a2x_errf(), "[census] after %lu helper calls:\n", calls);
        slot_census_dump(a2x_errf(), 40);
        memset(cen, 0, sizeof cen);         /* racing hits only lose a count: it is a census */
    }
    for (unsigned h = (unsigned)(A >> 2) & (CEN_N - 1), k = 0; k < 16; k++, h = (h + 1) & (CEN_N - 1)) {
        if (cen[h].a == A) { cen[h].n++; return; }
        if (!cen[h].a) { cen[h].a = A; cen[h].w = w; cen[h].n = 1; return; }
    }
}
void slot_census_dump(FILE *f, int top) {
    for (int t = 0; t < top; t++) {
        int b = -1;
        for (int i = 0; i < CEN_N; i++) if (cen[i].n && (b < 0 || cen[i].n > cen[b].n)) b = i;
        if (b < 0) break;
        fprintf(f, "[census] %#llx %08x %llu\n", (unsigned long long)cen[b].a, cen[b].w, (unsigned long long)cen[b].n);
        cen[b].n = 0;
    }
}
static uint64_t slot_hot_c(a64 *s, uint64_t A);
/* ARM2X86_SLOTS_CHECK=<address>: that instruction's slot spills the registers and logs the guest state first, then
   runs its template as usual (with ARM2X86_SLOTS_FORCE on it, the helper logs the same) - to tell a wrong template
   from registers and state that disagree */
uint64_t slot_check_at[8], slot_check_mem;
static int is_check(uint64_t A) { for (int i = 0; i < 8 && slot_check_at[i]; i++) if (slot_check_at[i] == A) return 1; return 0; }
static void check_log(const char *who, const a64 *s, uint64_t A) {
    static unsigned long n;
    unsigned long k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (slot_check_mem && A == slot_check_mem) {                         /* the 9 words at x20 (a Swift Hasher) */
        const uint64_t *w = (const uint64_t *)(uintptr_t)s->x[20];
        fprintf(stderr, "[check] mem %llx #%lu %llx %llx %llx %llx %llx %llx %llx %llx %llx\n", (unsigned long long)A, k,
                (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3],
                (unsigned long long)w[4], (unsigned long long)w[5], (unsigned long long)w[6], (unsigned long long)w[7],
                (unsigned long long)w[8]);
        const uint64_t *o = (const uint64_t *)(uintptr_t)(s->x[21] & 0x00ffffffffffffffull);   /* and 0xa0 bytes of self (x21) */
        fprintf(stderr, "[check] self #%lu", k);
        for (int q = 0; q < 20; q++) fprintf(stderr, " %llx", (unsigned long long)o[q]);
        fprintf(stderr, "\n");
    }
    if (k <= 400)
        fprintf(stderr, "[check] %s %llx #%lu x8 %llx x22 %llx x23 %llx x0 %llx x1 %llx x21 %llx sp %llx nz %llx\n", who,
                (unsigned long long)A, k, (unsigned long long)s->x[8], (unsigned long long)s->x[22], (unsigned long long)s->x[23],
                (unsigned long long)s->x[0], (unsigned long long)s->x[1], (unsigned long long)s->x[21], (unsigned long long)s->sp,
                (unsigned long long)s->nzcv);
}
/* debug (ARM2X86_SLOTS_VERIFY=1): every template of the vector groups 1 and 2 (slot_nov) runs between two calls of the
   check stub: before it the interpreter runs the same instruction on a copy of the state, after it the two results are
   compared and a difference logged with the inputs ([verify] lines, at most 4 per instruction, 400 in all) */
static int slot_verify = -1;                 /* 1: groups 1 and 2; 2: every data-processing template (no memory, no branch) */
static int verify_on(void) {
    if (slot_verify < 0) { const char *v = getenv("ARM2X86_SLOTS_VERIFY"); slot_verify = v ? (atoi(v) == 2 ? 2 : 1) : 0; }
    return slot_verify;
}
static __thread a64 *vexp; static __thread int vexp_ok; static __thread uint64_t vexp_A;
static __thread uint8_t (*vpre)[16];
static uint64_t slot_check_c(a64 *s, uint64_t A) {
    if (!verify_on()) { check_log("template", s, A); return 0; }
    if (!vexp) { vexp = malloc(sizeof *vexp); vpre = malloc(32 * 16); if (!vexp || !vpre) { slot_verify = 0; return 0; } }
    if (!(A & 1)) {
        static unsigned long checks;
        if (!(__atomic_add_fetch(&checks, 1, __ATOMIC_RELAXED) & ((1ul << 12) - 1))) {
            extern FILE *a2x_errf(void); fprintf(a2x_errf(), "[verify] %lu checks\n", checks); fflush(a2x_errf()); }
        memcpy(vexp, s, sizeof *s); memcpy(vpre, s->v, 32 * 16);
        img2arm(vexp); vexp->pc = A;
        vexp_ok = a64_step(vexp, slot_word(A)) == A64_NEXT; vexp_A = A;
        return 0;
    }
    A &= ~1ull;
    if (!vexp_ok || vexp_A != A) return 0;
    static unsigned total; static uint64_t seen[256]; static uint8_t cnt[256];
    {   /* the general registers, sp and the flags: a template may only write its vector register */
        arm2img(vexp);
        int bad = -1;
        for (int r = 0; r < 31 && bad < 0; r++) if (s->x[r] != vexp->x[r]) bad = r;
        if (bad < 0 && s->sp != vexp->sp) bad = 31;
        if (bad < 0 && ((uint32_t)s->nzcv ^ (uint32_t)vexp->nzcv) & 0xc101) bad = 32;   /* N Z !C V; lahf's AF and PF are noise */
        if (bad >= 0 && total < 400) {
            total++;
            extern FILE *a2x_errf(void);
            fprintf(a2x_errf(), "[verify] %llx %08x %s%d got %016llx want %016llx\n", (unsigned long long)A, slot_word(A),
                    bad == 32 ? "nzcv" : bad == 31 ? "sp" : "x", bad, (unsigned long long)(bad == 32 ? s->nzcv : bad == 31 ? s->sp : s->x[bad]),
                    (unsigned long long)(bad == 32 ? vexp->nzcv : bad == 31 ? vexp->sp : vexp->x[bad]));
            fflush(a2x_errf());
        }
    }
    for (int r = 0; r < 32; r++) {
        if (!memcmp(s->v[r], vexp->v[r], 16)) continue;
        unsigned h = (unsigned)((A >> 2) * 2654435761u) >> 24;
        if (seen[h] != A) { seen[h] = A; cnt[h] = 0; }
        if (cnt[h] >= 4 || total >= 400) return 0;
        cnt[h]++; total++;
        uint32_t w = slot_word(A);
        unsigned rd = w & 31, rn = (w >> 5) & 31, rm = (w >> 16) & 31;
        uint64_t g[2], x[2], pn[2], pm[2], pd[2];
        memcpy(g, s->v[r], 16); memcpy(x, vexp->v[r], 16); memcpy(pn, vpre[rn], 16); memcpy(pm, vpre[rm], 16); memcpy(pd, vpre[rd], 16);
        extern FILE *a2x_errf(void);
        fprintf(a2x_errf(), "[verify] %llx %08x v%d got %016llx:%016llx want %016llx:%016llx | n %016llx:%016llx m %016llx:%016llx d %016llx:%016llx\n",
                (unsigned long long)A, w, r, (unsigned long long)g[1], (unsigned long long)g[0], (unsigned long long)x[1], (unsigned long long)x[0],
                (unsigned long long)pn[1], (unsigned long long)pn[0], (unsigned long long)pm[1], (unsigned long long)pm[0],
                (unsigned long long)pd[1], (unsigned long long)pd[0]);
        fflush(a2x_errf());
    }
    return 0;
}
__thread uint64_t slot_ev_pc;
static uint64_t slot_helper_c(a64 *s, uint64_t A) {
    slot_ev_pc = A;
    uint32_t insn = slot_word(A);
    if (slot_census) census_hit(A, insn);
    unsigned gen = __atomic_load_n(&a64_code_gen, __ATOMIC_ACQUIRE);
    if (is_check(A)) check_log("helper", s, A);
    img2arm(s);
    s->pc = A;
    int ev = a64_step(s, insn);
    arm2img(s);
    st.helper++;
    if (ev == A64_NEXT) {
        s->pc = A + 4;
        /* code changed under us (IC IVAU): the slots of the changed code are stale, so leave and let the caller
           reconvert before running on */
        if (__atomic_load_n(&a64_code_gen, __ATOMIC_ACQUIRE) != gen) return SLOT_EXIT;
        return 0;
    }
    if ((ev == A64_UNDEF || ev == A64_BRK) && s->pc == A) return SLOT_EXIT;
    return SLOT_EVENT | (uint64_t)ev;
}
/* C side of an indirect branch that left its own image: {slot of the target, that image's enter stub}, or {0, 0}.
   Two words come back in rax:rdx. */
struct slot_pair { uint64_t slot, enter; };
/* Each thread remembers the targets it went to, exactly: a call into another library and the return from it come here
   every time (objc_msgSend, swift_retain and their returns: 12-02, img_find and this were 13% of the Music app's
   running time while it switched tabs). A slot never moves once placed, so an entry stays right. The image's lookj and
   lookc stubs read the same table first (s->lk, set here on a run's first miss) and come here only on a miss. */
struct lk_ent { uint64_t t, slot, enter, mapid; };
/* 16384 entries (512 KB a thread), at Knuth's multiplicative hash of the target's low 32 bits (the top LK_BITS bits
   of the 32-bit product: the stubs' imul ecx, eax, imm32 and shr ecx, 32 - LK_BITS). 12-03: with 4096 the Music app
   missed ~515,000 times in a pass of eight tab taps (ILK puts in-image targets in the table too), 16384: ~147,000. 12-02: 1024 entries at (t >> 2) & 1023 missed
   ~600,000 times a second in an app switching tabs, nearly all collisions: function entries are 16-byte aligned, so a
   quarter of the entries took everything. (The top bits of a 64-bit product with a 32-bit multiplier were worse: they
   moved once every 2 MB of address.) */
#ifndef LK_BITS
#define LK_BITS 14
#endif
#define LK_N (1u << LK_BITS)
#define LK_MUL 0x9e3779b1u
static inline unsigned lk_index(uint64_t t) { return ((uint32_t)t * LK_MUL) >> (32 - LK_BITS); }
/* each thread's table is mapped, not a __thread array: dyld zero-fills a thread's whole TLS block when it is first
   touched, which would make every thread of every process pay 512 KB; untouched pages of a mapping cost nothing */
static __thread struct lk_ent *lk_tab;
static pthread_key_t lk_key; static pthread_once_t lk_once = PTHREAD_ONCE_INIT;
static void lk_free(void *p) { munmap(p, LK_N * sizeof(struct lk_ent)); }
static void lk_key_init(void) { pthread_key_create(&lk_key, lk_free); }
static struct lk_ent *lk_mine(void) {
    if (!lk_tab) {
        void *p = mmap(0, LK_N * sizeof(struct lk_ent), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { fprintf(stderr, "a64slot: no memory for the lookup table\n"); abort(); }
        pthread_once(&lk_once, lk_key_init);
        pthread_setspecific(lk_key, p);
        lk_tab = (struct lk_ent *)p;
    }
    return lk_tab;
}
/* SLOT HOPS for the table: an entry made before its function was learned points at the slot, whose jmp into the skill
   it then takes on every branch. The function starts learned since go round a ring; each thread, on its way into
   the slots, points its own entries for them past the jmp (slot_resolve). More than the ring holds: the table is
   cleared and fills again. */
#define LR_N 1024
static uint64_t lr_ring[LR_N], lr_gen;
static __thread uint64_t lk_seen;
static struct slot_pair slot_lookup_c(uint64_t t, a64 *s) {
    struct lk_ent *tab = s->lk;
    if (!tab) s->lk = tab = lk_mine();
    struct lk_ent *en = &tab[lk_index(t)];
    if (en->t == t && t) return (struct slot_pair){en->slot, en->enter};
    const img_t *m = img_find(t);
    struct slot_pair r = {0, 0};
    st.ilookup++;
    /* ARM2X86_SLOTS_LKSTATS=1: every 2^20 misses, how many were in an image (a table collision) and how many in none
       (a native target: a slot exit each time), and the commonest targets of the latter */
    { static int on = -1; if (on < 0) on = getenv("ARM2X86_SLOTS_LKSTATS") != 0;
      if (on) {
          static uint64_t n_img, n_none, tg[64], tn[64];
          if (m) __atomic_add_fetch(&n_img, 1, __ATOMIC_RELAXED);
          else {
              __atomic_add_fetch(&n_none, 1, __ATOMIC_RELAXED);
              unsigned hh = (unsigned)((t >> 2) * 2654435761u) >> 26;
              if (tg[hh] == t || !tg[hh]) { tg[hh] = t; tn[hh]++; }
          }
          if (!((n_img + n_none) & ((1u << 20) - 1))) {
              extern FILE *a2x_errf(void);
              fprintf(a2x_errf(), "[lk] misses: %llu in an image, %llu in none; top native targets:", (unsigned long long)n_img, (unsigned long long)n_none);
              for (int r2 = 0; r2 < 6; r2++) { int b = -1; for (int j = 0; j < 64; j++) if (tn[j] && (b < 0 || tn[j] > tn[b])) b = j;
                  if (b < 0) break; fprintf(a2x_errf(), " %#llx %llu", (unsigned long long)tg[b], (unsigned long long)tn[b]); tn[b] = 0; }
              fprintf(a2x_errf(), "\n");
              memset(tg, 0, sizeof tg); memset(tn, 0, sizeof tn);
          }
      } }
    if (!m || (t & 3)) return r;
    r.slot = slot_resolve(m, m->sb + (t - m->tb) * 8); r.enter = m->enter;
    en->t = 0; en->slot = r.slot; en->enter = r.enter; en->mapid = m->mapid; en->t = t;
    return r;
}

/* ONE ARENA for all generated code: reserved once (1 GiB of address space; pages are only backed when written), handed
   out by a bump pointer, so any two pieces of generated code are within rel32 reach of each other. */
#define ARENA (1ull << 30)
/* LAZY SLOTS (11-29, the iOS simulator): its code is one 1.5 GB shared cache, of which a process runs a few percent, so
   an image is reserved, not converted: its slots start PROT_NONE and a page of them (128 instructions) is converted
   when something first runs into it (slot_lazy_fault, from host.c's fault handler). The arena is then 32 GiB of
   address space (backed only where written), each image carries its own exit tail and skill room, so nothing in it
   needs rel32 reach to anything outside it. */
int slot_lazy;
int slot_eager;                          /* debug (A2X_FG_SLOTS_EAGER): images found lazily, each converted whole */
static uint64_t arena_size(void) { return slot_lazy ? 32ull << 30 : ARENA; }
static uint8_t *arena, *arena_cur;
static uint8_t *code_alloc(size_t n) {
    if (!arena) {
        /* MEASURED 11-16 on macOS 27.2 (Intel): a plain anonymous rwx mapping is refused (EACCES) with or without the
              cs entitlements; the same request with MAP_JIT is granted and executes. Tahoe grants both. */
        void *p = mmap(0, arena_size(), PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
        if (p == MAP_FAILED) p = mmap(0, arena_size(), PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) return 0;
        arena = arena_cur = (uint8_t *)p;
    }
    n = (n + 4095) & ~(size_t)4095;
    if ((size_t)(arena + arena_size() - arena_cur) < n) return 0;
    uint8_t *r = arena_cur; arena_cur += n;
    return r;
}
static uint8_t *place(E *e, uint8_t *at) { memcpy(at, e->buf, (size_t)e->n); return at + e->n; }
static void call_c(E *e, uint64_t fn) { mov_ri(e, RAX, fn); b1(e, 0xff); b1(e, 0xd0); }   /* call rax */

static const int SAVED_REGS[] = {RBX, RBP, R12, R13, R14, R15};
/* leave the slots: the shared tail (one jmp), or the tail itself where a lazy image may sit beyond rel32 of it */
static void cr_unwind(E *e) {                       /* CALLRET: back to the base, past the guard pair, the old base back */
    ld64(e, RSP, mb(RBX, OFF_HOSTSP));
    alu_ri(e, 0, 1, RSP, 16);
    op_m(e, 0, 0, 0, 0x8f, -1, 0, mb(RBX, OFF_HOSTSP));             /* pop qword [hostsp] */
}
static void exit_tail(E *e) {
    if (!slot_lazy) { jmp_to(e, EXIT_TAIL); return; }
    if (CALLRET) cr_unwind(e); else alu_ri(e, 0, 1, RSP, 8);
    for (int i = 5; i >= 0; i--) { rex(e, 0, 0, 0, SAVED_REGS[i], 0); b1(e, 0x58 + (SAVED_REGS[i] & 7)); }
    b1(e, 0xc3);
}
/* the two stubs every image shares: they touch no guest register */
static int stubs_init(void) {
    if (code_lo) return 0;
    code_lo = code_alloc(1 << 12);
    if (!code_lo) return -1;
    uint8_t *p = code_lo;
    E e;
    static const int SAVED[] = {RBX, RBP, R12, R13, R14, R15};
    { const char *cr = getenv("ARM2X86_SLOTS_CALLRET"), *mp = getenv("ARM2X86_SLOTS_MAP");
      CALLRET = (!cr || atoi(cr) > 0) && slot_lazy && !(slot_opt & OPT_RSP) && mp && !strcmp(mp, "fixed");
      cr_guard_cell = (uint64_t *)(void *)(code_lo + 4096 - 8);
      if (CALLRET) { extern FILE *a2x_errf(void); fprintf(a2x_errf(), "[slots] callret: guest calls by call, returns by ret\n"); } }
    /* slot_enter(state, slot, image enter stub): save the callee-saved registers and go through the image's
       enter stub. Six pushes + the return address leave rsp 8 off; the sub makes it 16-aligned for every C call.
       CALLRET: the previous base instead of the sub, then the guard pair, and this base in the state. */
    e.n = 0; e.va = (uint64_t)p; ENTER = e.va;
    for (int i = 0; i < 6; i++) { rex(&e, 0, 0, 0, SAVED[i], 0); b1(&e, 0x50 + (SAVED[i] & 7)); }
    if (CALLRET) {
        op_m(&e, 0, 0, 0, 0xff, -1, 6, mb(RDI, OFF_HOSTSP));              /* push qword [hostsp] */
        b1(&e, 0x6a); b1(&e, (uint8_t)CR_GUARD);                          /* push CR_GUARD (sign-extended) */
        op_rip(&e, 0, 0xff, 6, (uint64_t)(uintptr_t)cr_guard_cell);      /* push qword [guard cell] */
        st64(&e, mb(RDI, OFF_HOSTSP), RSP);
    } else alu_ri(&e, 5, 1, RSP, 8);
    mov_rr(&e, 1, RBX, RDI);
    mov_rr(&e, 1, RAX, RSI);
    b1(&e, 0xff); b1(&e, 0xe2);                     /* jmp rdx */
    slot_enter = (uint64_t (*)(a64 *, uint64_t, uint64_t))(uintptr_t)e.va;
    p = place(&e, p);
    /* leave: the state is already written and the result is in rax */
    e.n = 0; e.va = (uint64_t)p; EXIT_TAIL = e.va;
    if (CALLRET) cr_unwind(&e); else alu_ri(&e, 0, 1, RSP, 8);
    for (int i = 5; i >= 0; i--) { rex(&e, 0, 0, 0, SAVED[i], 0); b1(&e, 0x58 + (SAVED[i] & 7)); }
    b1(&e, 0xc3);
    p = place(&e, p);
    return 0;
}

/* Count how often each guest register is named in the image and give the busiest ones host registers. A static
   count, not a time-weighted one: the hot loop's registers are not known at conversion time. */
static void rcount(uint64_t cnt[32], const uint32_t *w, size_t n, const uint64_t *wt) {
    for (size_t k = 0; k < n; k++) {
        uint64_t one = wt ? wt[k] : 1;
        if (!one) continue;
        uint32_t i = w[k];
        struct a64_dec d;
        int id = a64_spec(i, &d);
        unsigned rd = B(i, 4, 0), rn = B(i, 9, 5), rm = B(i, 20, 16);
        switch (id) {
        case A64X_LDST_PAIR: case A64X_LDST_REG:
            cnt[rn == 31 ? GSP : rn] += one;
            if (!(d.f & 1)) { if (rd != 31) cnt[rd] += one; if (id == A64X_LDST_PAIR && d.ra != 31) cnt[d.ra] += one; }
            if (id == A64X_LDST_REG && d.op == 3 && rm != 31) cnt[rm] += one;
            break;
        case A64X_B: if (d.op) cnt[30] += one; break;
        case A64X_BCOND: break;                                       /* no register (its low fields are the condition) */
        case A64X_CB: case A64X_TB: if (rd != 31) cnt[rd] += one; break;
        case A64X_ADR: case A64X_MOVW: if (rd != 31) cnt[rd] += one; break;
        case A64X_ADDSUB_IMM: case A64X_LOGIC_IMM:
            cnt[rn == 31 ? GSP : rn] += one; cnt[rd == 31 ? GSP : rd] += one; break;
        default:
            if ((B(i, 28, 25) & 0x7) == 0x7) break;                  /* FP/SIMD: vector registers */
            if (rd != 31) cnt[rd] += one;
            if (rn != 31) cnt[rn] += one;
            if (rm != 31) cnt[rm] += one;
            if (B(i, 31, 25) == 0x6b) cnt[30] += one;                     /* blr/ret */
            break;
        }
    }
}
static void rmap_choose_w(struct rmap *mp, const uint32_t *w, size_t n, const uint64_t *wt) {
    uint64_t cnt[32] = {0};
    rcount(cnt, w, n, wt);
    cnt[GSP] += 1;                                                   /* ties go to sp */
    if (OPT & OPT_RSP) cnt[GSP] = 0;                                 /* sp lives in rsp: not one of the eleven */
    if (0) {}
    memset(mp->g2h, -1, sizeof mp->g2h);
    mp->n = 0;
    for (int k = 0; k < NHOST; k++) {
        int best = -1;
        for (int g = 0; g < 32; g++) if (mp->g2h[g] < 0 && cnt[g] && (best < 0 || cnt[g] > cnt[best])) best = g;
        if (best < 0) break;
        mp->g2h[best] = (int8_t)HOSTREGS[k];
        mp->g[mp->n] = (int8_t)best; mp->h[mp->n] = (int8_t)HOSTREGS[k]; mp->n++;
        cnt[best] = 0;
    }
    /* OPT_RSP: the guest stack pointer IS the host rsp, and it is reloaded LAST (after it, the host stack is gone
          until a stub switches back to state->hostsp). Nothing in a slot pushes or calls in this mode: the helper is
          reached by jmp with the resume address in rcx, and every stub that calls C runs on the host stack. */
    if (OPT & OPT_RSP) { mp->g2h[GSP] = RSP; mp->g[mp->n] = GSP; mp->h[mp->n] = RSP; mp->n++; }
}

/* ARM2X86_SLOTS_MAP=fixed: every image the same map (the busiest registers of whole programs, M6's census and x22), so
   a call into another library and its return need no spill and no reload; hot loops still get their own map when
   they are learned (12-02: the spill and the reload were 11% of an app's time while it switched tabs). */
static void rmap_choose(struct rmap *mp, const uint32_t *w, size_t n) {
    static int fixed = -1;
    if (fixed < 0) { const char *e = getenv("ARM2X86_SLOTS_MAP"); fixed = e && !strcmp(e, "fixed"); }
    if (!fixed || (OPT & OPT_RSP)) { rmap_choose_w(mp, w, n, 0); return; }
    static int8_t G[16] = {0, 8, 19, 20, GSP, 1, 21, 30, 9, 2, 22}; static int ng = 11, parsed;
    /* ARM2X86_SLOTS_FIXREGS=<registers, "sp" for the stack pointer, x30 among them for CALLRET>: another set, in
       order of who gets a host register first (12-03: a register census of the Music app's sampled instructions) */
    if (!parsed) {
        parsed = 1;
        const char *v = getenv("ARM2X86_SLOTS_FIXREGS");
        if (v && *v) {
            int8_t t[16]; int n = 0, ok = 1, seen = 0;
            for (const char *q = v; *q && n < 16; ) {
                int g = !strncmp(q, "sp", 2) ? GSP : (int)strtol(q + (*q == 'x'), 0, 10);
                if (g < 0 || (g > 30 && g != GSP)) ok = 0;
                if (g == 30) seen = 1;
                t[n++] = (int8_t)g;
                while (*q && *q != ',' && *q != '-' && *q != ':') q++;   /* "," or "-" (env lists split on commas) */
                if (*q) q++;
            }
            if (ok && seen && n >= NHOST) { memcpy(G, t, (size_t)n); ng = n; }
        }
    }
    memset(mp->g2h, -1, sizeof mp->g2h);
    mp->n = 0;
    for (int k = 0; k < NHOST && k < ng; k++) {
        mp->g2h[G[k]] = (int8_t)HOSTREGS[k]; mp->g[mp->n] = G[k]; mp->h[mp->n] = (int8_t)HOSTREGS[k]; mp->n++;
    }
    if (!fixed_set) { FIXED_MAP = *mp; fixed_set = 1; }
}

/* LOOP MAPS (12-03): a function that calls keeps the image's map (its returns land on patched return points), so a hot
      loop in it that calls nothing ran with its own registers in memory: fgsim/bench1's table walk did twelve state
      loads and stores an iteration. Such a loop now gets a map of its own, the image's with the loop's busiest
      unmapped registers given the host registers of the image's least used ones in it: entering converts (remap moves
      only the swapped ones), the back edge stays in it, every exit converts back. lm = base with those swaps; the
      count of swaps is returned (0: the loop has nothing to gain). ARM2X86_SLOTS_LOOPMAP=0: off */
static int loopmap_on(void) { static int v = -1; if (v < 0) { const char *e = getenv("ARM2X86_SLOTS_LOOPMAP"); v = !e || atoi(e) > 0; } return v; }
static int loop_map(struct rmap *lm, const struct rmap *base, const uint32_t *w, size_t n, const uint64_t *wt) {
    uint64_t cnt[32] = {0};
    rcount(cnt, w, n, wt);
    *lm = *base;
    int swaps = 0; uint8_t placed[32] = {0};
    for (;;) {
        int c = -1, v = -1;
        for (int g = 0; g < 32; g++) if (lm->g2h[g] < 0 && cnt[g] && (c < 0 || cnt[g] > cnt[c])) c = g;
        for (int i = 0; i < lm->n; i++) { int g = lm->g[i]; if (!placed[g] && (v < 0 || cnt[g] < cnt[v])) v = g; }
        if (c < 0 || v < 0 || cnt[c] <= cnt[v] * 2) break;            /* worth a register only well above its owner */
        for (int i = 0; i < lm->n; i++) if (lm->g[i] == v) { lm->g[i] = (int8_t)c; lm->g2h[c] = lm->h[i]; }
        lm->g2h[v] = -1;
        placed[c] = 1;                                                 /* never a victim after this */
        swaps++;
    }
    return swaps;
}
/* the loops of a skill that have their own map (up to 8, innermost, not overlapping): bounds (instruction indices),
   where the body starts after the prologue, the exits' thunks (each converts back to the skill's map, then goes where
   the branch went), the loop's own image copy (map and stubs); LPI = the one being emitted, or -1 */
struct lpinfo { size_t h, j; uint64_t hbody; int nx; uint64_t xt[64], xa[64]; img_t lk; };
static struct lpinfo LPS[8]; static int NLP, LPI = -1;
static uint64_t LEARN_ENTRIES;          /* the function being learned: entries its entry counter saw (0 = none / unknown) */
/* the stubs that spill or reload: one set per image, because each image has its own map */
static uint8_t *emit_image_stubs(img_t *m, uint8_t *p) {
    E e;
    CM = &m->map; OPT = m->opt;
    int R = OPT & OPT_RSP;
    /* constants for the RIP-relative operands */
    m->konst = (uint64_t)(uintptr_t)p;
    memcpy(p, &m->tb, 8); memcpy(p + 8, &m->tlen, 8); memcpy(p + 16, &m->sb, 8);
    { uint64_t mk = 0x00ffffffffffffffull; memcpy(p + 24, &mk, 8); }   /* the TBI strip's mask (tbi_reg) */
    KMASK = m->konst + 24;
    p += 32;
    /* enter: rax = slot */
    e.n = 0; e.va = (uint64_t)p; m->enter = e.va;
    if (R) st64(&e, mb(RBX, OFF_HOSTSP), RSP);      /* the host stack, for every stub that calls C */
    reload_all(&e);
    b1(&e, 0xff); b1(&e, 0xe0);                     /* jmp rax */
    p = place(&e, p);
    /* exit before the instruction at rdx */
    e.n = 0; e.va = (uint64_t)p; m->exit = e.va;
    st64(&e, mb(RBX, OFF_PC), RDX);
    spill_all(&e);
    if (R) ld64(&e, RSP, mb(RBX, OFF_HOSTSP));
    mov_ri(&e, RAX, SLOT_EXIT);
    exit_tail(&e);
    p = place(&e, p);
    /* helper: entered by `call` from a slot, rdx = the instruction's address; rsp is 8 off on entry */
    e.n = 0; e.va = (uint64_t)p; m->helper = e.va;
    spill_all(&e);
    if (R) {                                        /* entered by jmp, resume address in rcx; the host stack from here */
        ld64(&e, RSP, mb(RBX, OFF_HOSTSP));
        b1(&e, 0x51);                               /* push rcx */
        alu_ri(&e, 5, 1, RSP, 8);
    }
    mov_rr(&e, 1, RDI, RBX); mov_rr(&e, 1, RSI, RDX);
    if (!R) alu_ri(&e, 5, 1, RSP, 8);
    call_c(&e, (uint64_t)(uintptr_t)slot_helper_c);
    alu_ri(&e, 0, 1, RSP, 8);
    if (R) b1(&e, 0x59);                            /* pop rcx */
    alu_rr(&e, 0x85, 1, RAX, RAX);
    int j = jcc8(&e, 5);                            /* jnz leave */
    reload_all(&e);
    if (R) { b1(&e, 0xff); b1(&e, 0xe1); }          /* jmp rcx */
    else b1(&e, 0xc3);
    fix8(&e, j);
    if (!R) alu_ri(&e, 0, 1, RSP, 8);               /* drop the return address into the slot */
    exit_tail(&e);
    p = place(&e, p);
    /* hot: a back-edge counter reached zero; the same entry as the helper, rdx = the branch's address. check: the
       same, for ARM2X86_SLOTS_CHECK */
    for (int ck = 0; ck < 2; ck++) {
    e.n = 0; e.va = (uint64_t)p; if (ck) m->check = e.va; else m->hot = e.va;
    spill_all(&e);
    if (R) {                                        /* entered by jmp, resume address in rcx; the host stack from here */
        ld64(&e, RSP, mb(RBX, OFF_HOSTSP));
        b1(&e, 0x51);                               /* push rcx */
        alu_ri(&e, 5, 1, RSP, 8);
    }
    mov_rr(&e, 1, RDI, RBX); mov_rr(&e, 1, RSI, RDX);
    if (!R) alu_ri(&e, 5, 1, RSP, 8);
    call_c(&e, (uint64_t)(uintptr_t)(ck ? slot_check_c : slot_hot_c));
    alu_ri(&e, 0, 1, RSP, 8);
    if (R) b1(&e, 0x59);                            /* pop rcx */
    alu_rr(&e, 0x85, 1, RAX, RAX);
    int jh = jcc8(&e, 5);                            /* jnz leave */
    reload_all(&e);
    if (R) { b1(&e, 0xff); b1(&e, 0xe1); }          /* jmp rcx */
    else b1(&e, 0xc3);
    fix8(&e, jh);
    if (!R) alu_ri(&e, 0, 1, RSP, 8);               /* drop the return address into the slot */
    exit_tail(&e);
    p = place(&e, p);
    }
    /* indirect branch out of this image: rax = target, rdx = the branch's address */
    for (int call = 0; call < 2; call++) {
        e.n = 0; e.va = (uint64_t)p;
        if (call) m->lookc = e.va; else m->lookj = e.va;
        /* the thread's table first (slot_lookup_c), before anything is spilled: rax = target, rdx = the branch, rcx is
           free. A target in an image with this image's map: straight into its slot, every register where it is. Another
           map: the spill, then the target image's enter stub. Not in the table: the C lookup below. */
        op_m(&e, 0, 1, 0, 0x83, -1, 7, mb(RBX, OFF_LK)); b1(&e, 0);          /* cmp qword [lk], 0 */
        int nt = jcc32(&e, 4);                                              /* je: no table yet */
        b1(&e, 0x69); b1(&e, 0xc8); b4(&e, LK_MUL);                         /* imul ecx, eax, LK_MUL */
        sh_ri(&e, 5, 0, RCX, 32 - LK_BITS);                                 /* shr ecx, 32 - LK_BITS: lk_index */
        sh_ri(&e, 4, 0, RCX, 5);                                            /* shl ecx, 5: 32 bytes an entry */
        op_m(&e, 0, 1, 0, 0x03, -1, RCX, mb(RBX, OFF_LK));                  /* add rcx, [lk] */
        op_m(&e, 0, 1, 0, 0x3b, -1, RAX, mb(RCX, 0));                       /* cmp rax, [rcx] */
        int ne = jcc32(&e, 5);                                              /* jne: another target */
        op_m(&e, 0, 0, 0, 0x81, -1, 7, mb(RCX, 24)); b4(&e, m->mapid);      /* cmp dword [rcx + 24], mapid */
        int om = jcc8(&e, 5);                                               /* jne: another map */
        if (call) { lea(&e, RDX, mb(RDX, 4)); set_lr(&e, RDX); }            /* x30 where this map (and the target's) has it */
        op_m(&e, 0, 0, 0, 0xff, -1, 4, mb(RCX, 8));                         /* jmp [rcx + 8]: the slot */
        fix8(&e, om);
        spill_all(&e);
        if (call) { lea(&e, RDX, mb(RDX, 4)); st64(&e, mb(RBX, goff(30)), RDX); }
        ld64(&e, RAX, mb(RCX, 8));
        op_m(&e, 0, 0, 0, 0xff, -1, 4, mb(RCX, 16));                        /* jmp [rcx + 16]: its enter stub */
        fix32(&e, nt); fix32(&e, ne);
        spill_all(&e);
        if (R) ld64(&e, RSP, mb(RBX, OFF_HOSTSP));
        b1(&e, 0x52);                               /* push rdx: the branch's address (8 + 8 keeps alignment) */
        alu_ri(&e, 5, 1, RSP, 8);
        mov_rr(&e, 1, RDI, RAX);
        mov_rr(&e, 1, RSI, RBX);                    /* the state: its table */
        call_c(&e, (uint64_t)(uintptr_t)slot_lookup_c);   /* rax = slot, rdx = its image's enter stub */
        alu_ri(&e, 0, 1, RSP, 8);
        b1(&e, 0x59);                               /* pop rcx */
        alu_rr(&e, 0x85, 1, RAX, RAX);
        int miss = jcc8(&e, 4);
        if (call) { lea(&e, RCX, mb(RCX, 4)); st64(&e, mb(RBX, goff(30)), RCX); }   /* x30, in the state: the target image reloads it */
        b1(&e, 0xff); b1(&e, 0xe2);                 /* jmp rdx: the target image's enter stub, rax = slot */
        fix8(&e, miss);
        st64(&e, mb(RBX, OFF_PC), RCX);             /* leave before the branch; the state is already written */
        mov_ri(&e, RAX, SLOT_EXIT);
        exit_tail(&e);
        p = place(&e, p);
    }
    /* indirect branch: in this image and aligned -> straight to the slot; otherwise the lookup */
    for (int call = 0; call < 2; call++) {
        e.n = 0; e.va = (uint64_t)p;
        if (call) m->icall = e.va; else m->ijmp = e.va;
        if (cr_ok()) cr_cap(&e);
        mov_rr(&e, 1, RCX, RAX);
        op_rip(&e, 1, 0x2b, RCX, m->konst);                           /* sub rcx, [tb] */
        op_rip(&e, 1, 0x3b, RCX, m->konst + 8);                       /* cmp rcx, [tlen] */
        jcc_to(&e, 3, call ? m->lookc : m->lookj);                    /* jae: not in this image */
        b1(&e, 0xf6); b1(&e, 0xc1); b1(&e, 3);                        /* test cl, 3 */
        jcc_to(&e, 5, call ? m->lookc : m->lookj);                    /* misaligned: the lookup refuses it */
        if (call) { lea(&e, RAX, mb(RDX, 4)); set_lr(&e, RAX); }
        b1(&e, 0x48); b1(&e, 0x8d); b1(&e, 0x04); b1(&e, 0xcd); b4(&e, 0);   /* lea rax, [rcx*8 + 0] (no base: mod 00, base 101) */
        op_rip(&e, 1, 0x03, RAX, m->konst + 16);                      /* add rax, [sb] */
        if (hops_on()) {                                              /* a slot that begins with a jmp: its target */
            b1(&e, 0x80); b1(&e, 0x38); b1(&e, 0xe9);                 /* cmp byte [rax], 0xe9 */
            int nj = jcc8(&e, 5);
            b1(&e, 0x48); b1(&e, 0x63); b1(&e, 0x48); b1(&e, 1);      /* movsxd rcx, dword [rax + 1] */
            b1(&e, 0x48); b1(&e, 0x8d); b1(&e, 0x44); b1(&e, 0x08); b1(&e, 5);   /* lea rax, [rax + rcx + 5] */
            fix8(&e, nj);
        }
        b1(&e, 0xff); b1(&e, 0xe0);                                   /* jmp rax */
        p = place(&e, p);
    }
    /* ILK's miss path (emit_ilk): rax = target, rcx = its entry in the thread's table, rdx = the branch. A target in
       this image is written into the entry (so the site finds it next time) and jumped to; any other goes to lookj /
       lookc as before. Only in the shared map: a skill or loop with a map of its own keeps the image's */
    if (cr_ok())
    for (int call = 0; call < 2; call++) {
        e.n = 0; e.va = (uint64_t)p;
        if (call) m->icallf = e.va; else m->ijmpf = e.va;
        b1(&e, 0x51);                                                 /* push rcx: the entry */
        mov_rr(&e, 1, RCX, RAX);
        op_rip(&e, 1, 0x2b, RCX, m->konst);                           /* sub rcx, [tb] */
        op_rip(&e, 1, 0x3b, RCX, m->konst + 8);                       /* cmp rcx, [tlen] */
        int out = jcc8(&e, 3);                                        /* jae: not in this image */
        b1(&e, 0xf6); b1(&e, 0xc1); b1(&e, 3);                        /* test cl, 3 */
        int out2 = jcc8(&e, 5);
        b1(&e, 0x48); b1(&e, 0x8d); b1(&e, 0x0c); b1(&e, 0xcd); b4(&e, 0);   /* lea rcx, [rcx*8 + 0] */
        op_rip(&e, 1, 0x03, RCX, m->konst + 16);                      /* add rcx, [sb]: the slot */
        if (hops_on()) {                                              /* a slot that begins with a jmp: its target */
            b1(&e, 0x80); b1(&e, 0x39); b1(&e, 0xe9);                 /* cmp byte [rcx], 0xe9 */
            int nj = jcc8(&e, 5);
            b1(&e, 0x48); b1(&e, 0x63); b1(&e, 0x51); b1(&e, 1);      /* movsxd rdx, dword [rcx + 1] */
            b1(&e, 0x48); b1(&e, 0x8d); b1(&e, 0x4c); b1(&e, 0x11); b1(&e, 5);   /* lea rcx, [rcx + rdx + 5] */
            fix8(&e, nj);
        }
        b1(&e, 0x5a);                                                 /* pop rdx: the entry */
        /* its target last, after a zero (a signal handler on this thread may read the table in between) */
        op_m(&e, 0, 1, 0, 0xc7, -1, 0, mb(RDX, 0)); b4(&e, 0);         /* mov qword [rdx], 0 */
        st64(&e, mb(RDX, 8), RCX);
        op_m(&e, 0, 1, 0, 0xc7, -1, 0, mb(RDX, 24)); b4(&e, m->mapid); /* mov qword [rdx + 24], mapid */
        b1(&e, 0x50);                                                 /* push rax */
        mov_ri(&e, RAX, m->enter); st64(&e, mb(RDX, 16), RAX);
        b1(&e, 0x58);                                                 /* pop rax */
        st64(&e, mb(RDX, 0), RAX);
        b1(&e, 0xff); b1(&e, 0xe1);                                   /* jmp rcx */
        fix8(&e, out); fix8(&e, out2);
        b1(&e, 0x59);                                                 /* pop rcx */
        jmp_to(&e, call ? m->lookc : m->lookj);
        p = place(&e, p);
    }
    if (cr_ok()) {                                  /* a skill with a map of its own keeps the image's retmiss */
        /* the guard pair's host point (once, any image's exit: they share the map): a RET to CR_GUARD itself */
        if (!*cr_guard_cell) {
            e.n = 0; e.va = (uint64_t)p;
            mov_ri(&e, RDX, CR_GUARD); jmp_to(&e, m->exit);
            __atomic_store_n(cr_guard_cell, e.va, __ATOMIC_RELEASE);
            p = place(&e, p);
        }
        /* retmiss: rax = x30, rdx = the RET. The pair under the top one may be x30's (one frame skipped: a longjmp, a
           tail call that left its caller's pair); a stack grown past CR_CAP is dropped back to the base; then ijmp. */
        e.n = 0; e.va = (uint64_t)p; m->retmiss = e.va;
        op_m(&e, 0, 1, 0, 0x3b, -1, RSP, mb(RBX, OFF_HOSTSP));          /* cmp rsp, [hostsp] */
        int none = jcc8(&e, 3);                                         /* jae: no pair above the base */
        op_m(&e, 0, 1, 0, 0x3b, -1, RAX, mb(RSP, 24));                  /* cmp rax, [rsp + 24]: the next pair's */
        int deep = jcc8(&e, 5);
        alu_ri(&e, 0, 1, RSP, 16);
        b1(&e, 0xc2); b1(&e, 8); b1(&e, 0);                             /* ret 8 */
        fix8(&e, deep); fix8(&e, none);
        jmp_to(&e, m->ijmp);                                            /* which drops a stack past CR_CAP */
        p = place(&e, p);
    }
    return p;
}

/* ───────────────────────── templates ───────────────────────── */
enum { K_TEMPLATE, K_HELPER, K_EXIT };
static int in_img(const img_t *m, uint64_t t) { return t - m->tb < m->tlen && !(t & 3); }
static uint64_t slot_of(const img_t *m, uint64_t a) { return m->sb + (a - m->tb) * 8; }
/* SLOT HOPS (ARM2X86_SLOTS_HOPS=0 turns it off, 12-03): a learned function's entry slot is patched to jmp into its
      skill, and every way in still went through it - a direct call through the caller skill's way-out thunk, a call
      through an import stub, the thread's target table: half of the Music app's plain-slot samples (13% of all) sat
      on such a jmp at a function's first instruction, a line of the slot area fetched just to leave it. A slot whose
      code begins with a jmp goes where that jmp goes (it does nothing else first), so wherever a slot is about to be
      branched to, its jmp's target is used instead. From C only once the slot's page is converted: reading a lazy
      page faults, and here that can be inside the fault handler converting another page. */
static int hops_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_HOPS"); on = !v || atoi(v) > 0; }
    return on;
}
static uint64_t slot_resolve(const img_t *m, uint64_t S) {
    if (!hops_on() || S - m->sb >= m->slen || (S & 7)) return S;
    if (m->lazy && (!m->pdone || !__atomic_load_n(&m->pdone[(S - m->sb) >> 12], __ATOMIC_ACQUIRE))) return S;
    uint64_t v = __atomic_load_n((const uint64_t *)(uintptr_t)S, __ATOMIC_ACQUIRE);   /* the patch is one 8-byte store */
    if ((v & 0xff) != 0xe9) return S;
    return S + 5 + (uint64_t)(int64_t)(int32_t)(uint32_t)(v >> 8);
}
static uint64_t branch_to(const void *m, uint64_t t) { return X.tgt ? X.tgt(t) : slot_resolve((const img_t *)m, slot_of((const img_t *)m, t)); }
static void emit_exit(E *e, const img_t *m, uint64_t A) { mov_ri(e, RDX, A); jmp_to(e, m->exit); }
/* run the instruction at A through the interpreter and come back to the next one */
static void emit_hot_call(E *e, const img_t *m, uint64_t A) {
    if (!(m->opt & OPT_RSP)) { mov_ri(e, RDX, A); call_to(e, m->hot); return; }
    b1(e, 0x48); b1(e, 0x8d); b1(e, 0x0d); int at = e->n; b4(e, 0);   /* lea rcx, [rip + resume] */
    mov_ri(e, RDX, A); jmp_to(e, m->hot);
    uint32_t disp = (uint32_t)(e->n - (at + 4)); memcpy(e->buf + at, &disp, 4);
}
static void emit_check_call(E *e, const img_t *m, uint64_t A) {
    if (!(m->opt & OPT_RSP)) { mov_ri(e, RDX, A); call_to(e, m->check); return; }
    b1(e, 0x48); b1(e, 0x8d); b1(e, 0x0d); int at = e->n; b4(e, 0);   /* lea rcx, [rip + resume] */
    mov_ri(e, RDX, A); jmp_to(e, m->check);
    uint32_t disp = (uint32_t)(e->n - (at + 4)); memcpy(e->buf + at, &disp, 4);
}
static void emit_helper_call(E *e, const img_t *m, uint64_t A) {
    if (!(m->opt & OPT_RSP)) { mov_ri(e, RDX, A); call_to(e, m->helper); return; }
    b1(e, 0x48); b1(e, 0x8d); b1(e, 0x0d); int at = e->n; b4(e, 0);   /* lea rcx, [rip + resume] */
    mov_ri(e, RDX, A); jmp_to(e, m->helper);
    uint32_t disp = (uint32_t)(e->n - (at + 4)); memcpy(e->buf + at, &disp, 4);
}

/* TOP BYTE IGNORE (a64_priv.h tbi). arm64 Darwin leaves bits 63:56 out of a data address and Swift keeps tags there:
      Music's HermesClient configuration was read through 0xc000000222621d40 in the iOS 27.2 simulator (11-29), and on
      x86 that is a non-canonical address, a general-protection fault the moment the slots ran it. The base drops its
      top byte in rcx before the access (shl/shr by 8; EFLAGS are free here, nothing fuses across a load or a store).
      sp and the frame pointer never carry a tag. A writeback adds to the base as the guest had it, tag and all. */
/* UNTAG (12-02): in a skill, the guest registers whose value is known to have a zero top byte before the instruction
   being emitted (untag_scan); a load or store based on one needs no strip. 0 in plain slots. */
static uint32_t UNTAG;
static int nostrip_on(void) { static int v = -1; if (v < 0) { const char *e = getenv("ARM2X86_SLOTS_NOSTRIP"); v = e && atoi(e) > 0; } return v; }
/* ARM2X86_SLOTS_NOSTRIP=1 (measurement only, UNSAFE: a tagged pointer then faults): no strip anywhere */
static int tbi_base(int rn) { return rn != 31 && rn != 29 && !((UNTAG >> rn) & 1) && !nostrip_on(); }
/* MEASURED 12-02: `and r, [rbx + mask]` instead (one uop, one cycle of latency) was no faster, a little slower
   (Music 6.0/6.2, 5.7/6.0 ms per frame): memory-heavy code is short of load ports, not of shift ports. And no strip at
   all is not an option: backboardd and the Music app both fault on a tag within a minute */
/* the strip as one AND with the image's mask (konst + 24, RIP-relative): one cycle on the address's path, not the two
   of shl / shr (12-03). KMASK = the mask of the image being emitted, 0 = none known (then the shifts). A mask out of
   rel32 reach falls back too. Off by default (ARM2X86_SLOTS_TBIAND=1 on): measured a wash - the pointer chase 4% faster,
   objc_msgSend 4% slower (the mask's load) */
static int tbiand_on(void) { static int v = -1; if (v < 0) { const char *x = getenv("ARM2X86_SLOTS_TBIAND"); v = x && atoi(x) > 0; } return v; }
static void tbi_reg(E *e, int r) {
    int64_t d = (int64_t)(KMASK - (ecur(e) + 7));
    if (KMASK && tbiand_on() && d == (int32_t)d) op_rip(e, 1, 0x23, r, KMASK);   /* and r, [rip + mask] */
    else { sh_ri(e, 4, 1, r, 8); sh_ri(e, 5, 1, r, 8); }
}
static void tbi_rcx(E *e) { tbi_reg(e, RCX); }
/* load/store address -> M; may load rcx (base) and rdx (index) */
static M ldst_addr(E *e, const struct a64_dec *d, int pair, int64_t *wboff, int *wb) {
    gld(e, RCX, d->rn, 1);
    if (tbi_base(d->rn)) tbi_rcx(e);
    int64_t imm = (int64_t)d->imm;
    *wb = 0; *wboff = 0;
    if (pair) {
        if (d->op == 1) { *wb = 1; *wboff = imm; return mb(RCX, 0); }
        if (d->op == 3) { *wb = 1; *wboff = imm; }
        return mb(RCX, (int32_t)imm);
    }
    switch (d->op) {
    case 0: return mb(RCX, (int32_t)imm);
    case 1: *wb = 1; *wboff = imm; return mb(RCX, 0);
    case 2: *wb = 1; *wboff = imm; return mb(RCX, (int32_t)imm);
    default: {
        gld(e, RDX, d->rm, 0);
        switch (d->ra) { case 2: mov_rr(e, 0, RDX, RDX); break; case 6: op_r(e, 1, 0, 0x63, -1, RDX, RDX); break; default: break; }
        /* a Q register's index scales by 16 and x86 addressing stops at 8: the scale field took 4 & 3 = 0 and
              every scaled q access with a register index went to the wrong address (certifier, 11-16) */
        if (d->S > 3) { sh_ri(e, 4, 1, RDX, d->S); M m = {RCX, RDX, 0, 0}; return m; }
        M m = {RCX, RDX, d->S, 0};
        return m;
    }
    }
}
static void wback(E *e, const struct a64_dec *d, int wb, int64_t off) {
    if (!wb) return;
    if (tbi_base(d->rn)) gld(e, RCX, d->rn, 1);                     /* the base with its tag (rcx lost it) */
    if (off) lea(e, RCX, mb(RCX, (int32_t)off));
    gst(e, d->rn, RCX, 1, 1);
}
/* load n bytes from m into rax; sign/to64 as the interpreter's ldwrite */
static void load_n(E *e, int h, M m, unsigned n, int sign, int to64) {
    switch (n) {
    case 1: op_m(e, 0, sign && to64, 0, 0x0f, sign ? 0xbe : 0xb6, h, m); break;
    case 2: op_m(e, 0, sign && to64, 0, 0x0f, sign ? 0xbf : 0xb7, h, m); break;
    case 4: if (sign) op_m(e, 0, 1, 0, 0x63, -1, h, m); else op_m(e, 0, 0, 0, 0x8b, -1, h, m); break;
    default: ld64(e, h, m); break;
    }
}
static void store_n(E *e, M m, int h, unsigned n) {
    switch (n) {
    case 1: op_m(e, 0, 0, h >= 4, 0x88, -1, h, m); break;
    case 2: op_m(e, 1, 0, 0, 0x89, -1, h, m); break;
    case 4: op_m(e, 0, 0, 0, 0x89, -1, h, m); break;
    default: st64(e, m, h); break;
    }
}

/* FP/SIMD register <-> memory, n = 1..16 bytes (OFF_V is defined with the FP/SIMD templates below) */
static void v_load(E *e, M a, unsigned n, int vr);
static void v_store(E *e, M a, unsigned n, int vr);

/* OPT_INPLACE: when the guest registers an instruction names all live in host registers, operate on those
      registers directly instead of copying through rcx/rdx and back. -1 = not this shape, use the general template.
      The same rules as the general template: x6/x7 writes keep the general path (the argw mark), a 32-bit result is
      zero-extended by the 32-bit op itself, and flags follow fuse_out exactly as there. */
static int hreg(int r, int sp) { if (r == 31) return sp ? CM->g2h[GSP] : -2; return CM->g2h[r]; }
/* the x6/x7 write marks as plain byte stores into state->argwx (no read-modify-write, no flags) */
static void argmark(E *e, int r) { if (r == 6 || r == 7) { op_m(e, 0, 0, 0, 0xc6, -1, 0, mb(RBX, OFF_ARGWX + (r - 6))); b1(e, 1); } }
/* a guest register as an operand: its host register, or loaded into scratch h (zero for ZR / sp=0) */
static int opnd(E *e, int r, int sp, int h) { int x = hreg(r, sp); if (x >= 0) return x; gld(e, h, r, sp); return h; }
static int emit_inplace(E *e, const img_t *m, uint64_t A, int id, const struct a64_dec *dd, uint32_t i) {
    struct a64_dec d = *dd; int sf = d.sf;
    static const int SH[4] = {4, 5, 7, 1};
    switch (id) {
    case A64X_ADDSUB_IMM: {
        if (slot_break) d.imm += 1;
        int hn = hreg(d.rn, 1), hd = hreg(d.rd, d.S ? 0 : 1);
        int32_t im = (int32_t)d.imm;
        if (d.S && d.rd == 31 && d.op && hn >= 0) { alu_ri(e, 7, sf, hn, im); if (!X.fuse_out) flags_save(e); return K_TEMPLATE; }   /* CMP */
        if (hn < 0 || hd < 0) return -1;
        argmark(e, d.rd);
        if (hd != hn) mov_rr(e, 1, hd, hn);
        if (d.imm || d.S) alu_ri(e, d.op ? 5 : 0, sf, hd, im);
        else if (!sf) mov_rr(e, 0, hd, hd);
        if (d.S) { if (!d.op) b1(e, 0xf5); if (!X.fuse_out) flags_save(e); }
        return K_TEMPLATE;
    }
    case A64X_ADDSUB_REG: {
        int ha, hb;
        if (!d.f) {                                                     /* shifted: Rn reads ZR */
            if (d.rn == 31) return -1;
            if (d.imm == 0) hb = opnd(e, d.rm, 0, RCX);
            else { gld(e, RCX, d.rm, 0); sh_ri(e, SH[d.ra], sf, RCX, (unsigned)d.imm); hb = RCX; }
            ha = opnd(e, d.rn, 0, RDX);
        } else {                                                        /* extended: Rn is SP-capable */
            gld(e, RCX, d.rm, 0);
            switch (d.ra) {
            case 0: op_r(e, 0, 0, 0x0f, 0xb6, RCX, RCX); break;
            case 1: op_r(e, 0, 0, 0x0f, 0xb7, RCX, RCX); break;
            case 2: mov_rr(e, 0, RCX, RCX); break;
            case 4: op_r(e, 1, 0, 0x0f, 0xbe, RCX, RCX); break;
            case 5: op_r(e, 1, 0, 0x0f, 0xbf, RCX, RCX); break;
            case 6: op_r(e, 1, 0, 0x63, -1, RCX, RCX); break;
            default: break;
            }
            sh_ri(e, 4, 1, RCX, (unsigned)d.imm);
            hb = RCX; ha = opnd(e, d.rn, 1, RDX);
        }
        if (d.S && d.rd == 31) {                                        /* CMP / CMN */
            if (d.op) alu_rr(e, 0x39, sf, ha, hb);
            else { mov_rr(e, 1, RAX, ha); alu_rr(e, 0x01, sf, RAX, hb); b1(e, 0xf5); }
            if (!X.fuse_out) flags_save(e);
            return K_TEMPLATE;
        }
        int hd = hreg(d.rd, d.S ? 0 : 1);
        if (hd < 0) return -1;
        argmark(e, d.rd);
        unsigned opc = d.op ? 0x29 : 0x01;
        if (hd == ha) alu_rr(e, opc, sf, hd, hb);
        else if (hd == hb) {
            if (d.op) { mov_rr(e, 1, RCX, hb); mov_rr(e, 1, hd, ha); alu_rr(e, opc, sf, hd, RCX); }
            else alu_rr(e, opc, sf, hd, ha);
        } else { mov_rr(e, 1, hd, ha); alu_rr(e, opc, sf, hd, hb); }
        if (d.S) { if (!d.op) b1(e, 0xf5); if (!X.fuse_out) flags_save(e); }
        return K_TEMPLATE;
    }
    case A64X_LOGIC_REG: {
        int hd = hreg(d.rd, 0);
        if (d.op == 1 && d.rn == 31 && !d.f && !d.ra) {                 /* MOV */
            if (hd < 0) { gld(e, RCX, d.rm, 0); gst(e, d.rd, RCX, sf, 0); return K_TEMPLATE; }   /* to the state: one move */
            argmark(e, d.rd);
            int hm = hreg(d.rm, 0);
            if (hm >= 0) mov_rr(e, sf, hd, hm);
            else if (d.rm == 31) mov_ri(e, hd, 0);
            else { ld64(e, hd, mb(RBX, goff(d.rm))); if (!sf) mov_rr(e, 0, hd, hd); }
            return K_TEMPLATE;
        }
        if (d.rn == 31) return -1;
        int hb;
        if (!d.ra && !d.f) hb = opnd(e, d.rm, 0, RCX);
        else { gld(e, RCX, d.rm, 0); sh_ri(e, SH[d.S], sf, RCX, d.ra); if (d.f) unary(e, 2, sf, RCX); hb = RCX; }
        int ha = opnd(e, d.rn, 0, RDX);
        if (d.op == 3 && d.rd == 31) { alu_rr(e, 0x85, sf, ha, hb); b1(e, 0xf9); if (!X.fuse_out) flags_save(e); return K_TEMPLATE; }   /* TST */
        if (hd < 0) return -1;
        argmark(e, d.rd);
        unsigned opc = d.op == 1 ? 0x09 : d.op == 2 ? 0x31 : 0x21;
        if (hd == ha) alu_rr(e, opc, sf, hd, hb);
        else if (hd == hb) alu_rr(e, opc, sf, hd, ha);                  /* and/or/eor commute */
        else { mov_rr(e, 1, hd, ha); alu_rr(e, opc, sf, hd, hb); }
        if (d.op == 3) { b1(e, 0xf9); if (!X.fuse_out) flags_save(e); }
        return K_TEMPLATE;
    }
    case A64X_ADR: {                                                    /* ADR / ADRP: the address straight into Rd's register */
        int hd = hreg(d.rd, 0);
        if (hd < 0) return -1;
        argmark(e, d.rd);
        mov_ri(e, hd, d.op ? ((A & ~0xfffULL) + (d.imm << 12)) : (A + d.imm));
        return K_TEMPLATE;
    }
    case A64X_MOVW: {
        int hd = hreg(d.rd, 0);
        if (hd < 0) return -1;
        argmark(e, d.rd);
        if (d.op == 0) mov_ri(e, hd, trw(~d.imm, sf));
        else if (d.op == 2) mov_ri(e, hd, d.imm);
        else {
            mov_ri(e, RAX, ~(0xffffULL << (16 * d.ra))); alu_rr(e, 0x21, 1, hd, RAX);
            mov_ri(e, RAX, d.imm); alu_rr(e, 0x09, 1, hd, RAX);
            if (!sf) mov_rr(e, 0, hd, hd);
        }
        return K_TEMPLATE;
    }
    case A64X_MADD: {                                                   /* MADD / MSUB / MUL / MNEG */
        int hd = hreg(d.rd, 0);
        if (hd < 0) return -1;
        gld(e, RAX, d.rn, 0);
        int hm = opnd(e, d.rm, 0, RCX);
        imul_rr(e, sf, RAX, hm);
        argmark(e, d.rd);
        if (d.ra == 31) { if (d.op) unary(e, 3, sf, RAX); mov_rr(e, sf, hd, RAX); }
        else { int ha = opnd(e, d.ra, 0, RDX); mov_rr(e, 1, hd, ha); alu_rr(e, d.op ? 0x29 : 0x01, sf, hd, RAX); }
        return K_TEMPLATE;
    }
    case A64X_LDST_REG: {
        int V = d.f & 1, is_load = (d.f >> 1) & 1, sign = (d.f >> 2) & 1, to64 = (d.f >> 3) & 1, prfm = (d.f >> 4) & 1;
        if (V || prfm) return -1;
        int wb = d.op == 1 || d.op == 2;
        int hb = hreg(d.rn, 1);
        if (hb < 0) { if (wb) return -1; gld(e, RCX, d.rn, 1); hb = RCX; }
        if (wb && is_load && d.rd == d.rn) return -1;
        int ha = hb;                                                    /* the address base: hb without its tag */
        if (tbi_base(d.rn)) { mov_rr(e, 1, RCX, hb); tbi_rcx(e); ha = RCX; }
        M a;
        if (d.op == 3) {
            int hi;
            if (d.rm == 31) hi = -1;
            else if (d.ra == 3 || d.ra == 7) hi = opnd(e, d.rm, 0, RDX);
            else if (d.ra == 2) { int x = opnd(e, d.rm, 0, RDX); mov_rr(e, 0, RDX, x); hi = RDX; }
            else if (d.ra == 6) { int x = opnd(e, d.rm, 0, RDX); op_r(e, 1, 0, 0x63, -1, RDX, x); hi = RDX; }
            else return -1;
            if (hi == RSP) return -1;
            a = hi < 0 ? mb(ha, 0) : (M){ha, hi, d.S, 0};
        } else a = mb(ha, d.op == 1 ? 0 : (int32_t)(int64_t)d.imm);
        if (is_load) {
            int ht = hreg(d.rd, 0);
            if (ht >= 0) { argmark(e, d.rd); load_n(e, ht, a, d.sf, sign, to64); }
            else { load_n(e, RAX, a, d.sf, sign, to64); ZXD = 1; gst(e, d.rd, RAX, sign ? to64 : d.sf == 8, 0); }
        } else {
            if (d.rd == 31) {                                           /* store zero: an immediate, no register */
                switch (d.sf) {
                case 1: op_m(e, 0, 0, 0, 0xc6, -1, 0, a); b1(e, 0); break;
                case 2: op_m(e, 1, 0, 0, 0xc7, -1, 0, a); b1(e, 0); b1(e, 0); break;
                case 4: op_m(e, 0, 0, 0, 0xc7, -1, 0, a); b4(e, 0); break;
                default: op_m(e, 0, 1, 0, 0xc7, -1, 0, a); b4(e, 0); break;
                }
            } else store_n(e, a, opnd(e, d.rd, 0, RAX), d.sf);
        }
        if (wb) lea(e, hb, mb(hb, (int32_t)(int64_t)d.imm));
        return K_TEMPLATE;
    }
    case A64X_LDST_PAIR: {
        /* LDP / STP in place (12-03): the general form copied the base and both registers through scratch first -
           `stp x22, x21, [sp, #-0x30]!` was seven instructions for two stores and the sp update, every prologue and
           epilogue of every learned function. Now the mapped registers are stored from and loaded into directly. */
        int V = d.f & 1, L = (d.f >> 1) & 1, sign = (d.f >> 2) & 1;
        if (V) return -1;
        int wb = d.op == 1 || d.op == 3;                                /* post-, pre-index */
        int hb = hreg(d.rn, 1);
        if (hb < 0) { if (wb) return -1; gld(e, RCX, d.rn, 1); hb = RCX; }
        if (L && d.rd == d.ra) return -1;                               /* unpredictable: the general form */
        if (wb && L && (d.rd == d.rn || d.ra == d.rn)) return -1;
        int ha = hb;
        if (tbi_base(d.rn)) { mov_rr(e, 1, RCX, hb); tbi_rcx(e); ha = RCX; }
        unsigned n = d.sf;
        int32_t off = d.op == 1 ? 0 : (int32_t)(int64_t)d.imm;
        M a[2] = {mb(ha, off), mb(ha, off + (int32_t)n)};
        int r[2] = {d.rd, d.ra};
        if (L) {
            int h[2] = {d.rd == 31 ? -2 : hreg(d.rd, 0), d.ra == 31 ? -2 : hreg(d.ra, 0)};
            int first = (h[0] >= 0 && h[0] == ha) ? 1 : 0;              /* a destination that is the base goes last */
            if (h[0] >= 0 && h[0] == ha && h[1] >= 0 && h[1] == ha) return -1;
            for (int q = 0; q < 2; q++) {
                int k = q ? 1 - first : first;
                if (r[k] == 31) continue;
                if (h[k] >= 0) { argmark(e, r[k]); load_n(e, h[k], a[k], n, sign, 1); }
                else { load_n(e, RAX, a[k], n, sign, 1); ZXD = 1; gst(e, r[k], RAX, sign || n == 8, 0); }
            }
        } else {
            for (int k = 0; k < 2; k++) {
                if (r[k] == 31) { op_m(e, 0, n == 8, 0, 0xc7, -1, 0, a[k]); b4(e, 0); continue; }   /* store zero */
                store_n(e, a[k], opnd(e, r[k], 0, k ? RDX : RAX), n);
            }
        }
        if (wb) lea(e, hb, mb(hb, (int32_t)(int64_t)d.imm));
        return K_TEMPLATE;
    }
    case A64X_CB: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return -1;
        int ht = opnd(e, d.rd, 0, RCX);
        alu_rr(e, 0x85, sf, ht, ht);
        jcc_to(e, d.op ? 5 : 4, branch_to(m, t));
        return K_TEMPLATE;
    }
    case A64X_TB: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return -1;
        int ht = opnd(e, d.rd, 0, RCX);
        op_r(e, 1, 0, 0x0f, 0xba, 4, ht); b1(e, d.ra);
        jcc_to(e, d.op ? 2 : 3, branch_to(m, t));
        return K_TEMPLATE;
    }
    default: break;
    }
    if (id != A64X_NONE) return -1;
    /* forms without a pre-decode: the same tests as emit_insn's own */
    int rd = (int)B(i, 4, 0), rn = (int)B(i, 9, 5), rm = (int)B(i, 20, 16);
    sf = (int)BIT(i, 31);
    unsigned D = sf ? 64 : 32;
    int hd = hreg(rd, 0);
    if (hd < 0) return -1;
    if (B(i, 28, 23) == 0x26) {                                         /* SBFM / UBFM */
        unsigned opc = B(i, 30, 29), N = BIT(i, 22), immr = B(i, 21, 16), imms = B(i, 15, 10);
        if (!((opc == 0 || opc == 2) && N == (unsigned)sf && (sf || (immr < 32 && imms < 32)))) return -1;
        int ext = opc == 0 ? 7 : 5;
        int hn = opnd(e, rn, 0, RCX);
        argmark(e, rd);
        mov_rr(e, 1, hd, hn);
        unsigned l, r;
        if (imms >= immr) { unsigned w = imms - immr + 1; l = D - 1 - imms; r = D - w; }
        else { unsigned w = imms + 1; l = D - w; r = immr - imms - 1; }
        sh_ri(e, 4, sf, hd, l); sh_ri(e, ext, sf, hd, r);
        if (!sf && !l && !r) mov_rr(e, 0, hd, hd);
        return K_TEMPLATE;
    }
    if (B(i, 30, 29) == 0 && B(i, 28, 23) == 0x27 && !BIT(i, 21)) {   /* EXTR / ROR */
        unsigned N = BIT(i, 22), lsb = B(i, 15, 10);
        if (!(N == (unsigned)sf && (sf || lsb < 32))) return -1;
        argmark(e, rd);
        if (rn == rm) {
            int hn = opnd(e, rn, 0, RCX);
            mov_rr(e, 1, hd, hn);
            if (lsb) sh_ri(e, 1, sf, hd, lsb); else if (!sf) mov_rr(e, 0, hd, hd);
            return K_TEMPLATE;
        }
        gld(e, RDX, rn, 0);                                             /* the high half, copied before hd changes */
        int hm = opnd(e, rm, 0, RCX);
        mov_rr(e, 1, hd, hm);
        if (lsb) { op_r(e, sf, 0, 0x0f, 0xac, RDX, hd); b1(e, lsb); } else if (!sf) mov_rr(e, 0, hd, hd);
        return K_TEMPLATE;
    }
    if (B(i, 28, 24) == 0x1b && B(i, 30, 29) == 0 && sf) {             /* long multiplies, high halves */
        unsigned op31 = B(i, 23, 21), o0 = BIT(i, 15); int ra = (int)B(i, 14, 10);
        if (op31 == 1 || op31 == 5) {
            int hn = opnd(e, rn, 0, RAX);
            if (op31 == 1) op_r(e, 1, 0, 0x63, -1, RAX, hn); else mov_rr(e, 0, RAX, hn);
            int hm = opnd(e, rm, 0, RCX);
            if (op31 == 1) op_r(e, 1, 0, 0x63, -1, RCX, hm); else mov_rr(e, 0, RCX, hm);
            imul_rr(e, 1, RAX, RCX);
            argmark(e, rd);
            if (ra == 31) { if (o0) unary(e, 3, 1, RAX); mov_rr(e, 1, hd, RAX); }
            else { int ha = opnd(e, ra, 0, RDX); mov_rr(e, 1, hd, ha); alu_rr(e, o0 ? 0x29 : 0x01, 1, hd, RAX); }
            return K_TEMPLATE;
        }
        if ((op31 == 2 || op31 == 6) && !o0) {
            gld(e, RAX, rn, 0);
            int hm = opnd(e, rm, 0, RCX);
            unary(e, op31 == 2 ? 5 : 4, 1, hm);
            argmark(e, rd);
            mov_rr(e, 1, hd, RDX);
            return K_TEMPLATE;
        }
        return -1;
    }
    if (!BIT(i, 30) && !BIT(i, 29) && B(i, 28, 21) == 0xd6) {          /* LSLV LSRV ASRV RORV */
        unsigned opc = B(i, 15, 10);
        if (opc < 8 || opc > 11) return -1;
        gld(e, RCX, rm, 0);
        int hn = opnd(e, rn, 0, RAX);
        argmark(e, rd);
        mov_rr(e, 1, hd, hn);
        sh_rcl(e, SH[opc - 8], sf, hd);
        return K_TEMPLATE;
    }
    return -1;
}

/* ───────────────────────── FP / SIMD ─────────────────────────
    The vector registers stay in the state (s->v, 16-byte aligned); xmm0/xmm1 are scratch, nothing lives in them
   between instructions. Every form here copies the interpreter's own definition (a64_fpsc.c, a64_simd*.c):
 a scalar write zeroes the rest of the register (vzw), a 64-bit vector op zeroes the upper half;
 FP arithmetic is the host's IEEE double/single op, round-to-nearest, exactly what a64_fpsc.c computes;
 ANY NaN RESULT TAKES THE SLOW PATH: the inputs are untouched until the result is stored, so the helper
     re-runs the instruction through a64_step and the NaN that comes out is the interpreter's, bit for bit
     (x86 and arm64 disagree on which NaN propagates and on the sign of a generated one);
 FCVTZS: cvtt*2si's out-of-range/NaN answer is one sentinel value, and that value also goes to the helper
     (which saturates the way the architecture says); a true INT_MIN result just takes the slow road. */
#define OFF_V(r) ((int32_t)(offsetof(a64, v) + 16 * (r)))
static void sse_m(E *e, unsigned pfx, unsigned op, int x, M m) {
    if (pfx) b1(e, pfx);
    rex(e, 0, x, m.index < 0 ? 0 : m.index, m.base, 0); b1(e, 0x0f); b1(e, op); modrm_mem(e, x, m);
}
static void sse_r(E *e, unsigned pfx, int w, unsigned op, int reg, int rm) {
    if (pfx) b1(e, pfx);
    rex(e, w, reg, 0, rm, 0); b1(e, 0x0f); b1(e, op); b1(e, (unsigned)(0xc0 | (reg & 7) << 3 | (rm & 7)));
}
#define XMM0 0
#define XMM1 1
#define XMM2 2
#define XMM3 3
static void v_load(E *e, M a, unsigned n, int vr) {
    if (n == 16) { sse_m(e, 0xf3, 0x6f, XMM0, a); sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(vr))); return; }
    if (n == 8) sse_m(e, 0xf3, 0x7e, XMM0, a);                      /* movq xmm0, m64 (zero-extends) */
    else if (n == 4) sse_m(e, 0x66, 0x6e, XMM0, a);                 /* movd xmm0, m32 */
    else { load_n(e, RAX, a, n, 0, 1); sse_r(e, 0x66, 1, 0x6e, XMM0, RAX); }
    sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(vr)));
}
static void v_store(E *e, M a, unsigned n, int vr) {
    if (n == 16) { sse_m(e, 0xf3, 0x6f, XMM0, mb(RBX, OFF_V(vr))); sse_m(e, 0xf3, 0x7f, XMM0, a); return; }
    ld64(e, RAX, mb(RBX, OFF_V(vr)));
    store_n(e, a, RAX, n);
}
static void v_set_gp(E *e, int vr, int h) {                       /* v[vr] = zero-extended h: movq xmm0, h; one 16-byte store */
    sse_r(e, 0x66, 1, 0x6e, XMM0, h);
    sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(vr)));
}
/* the template's slow path: run this one instruction through the helper, then carry on after the template */
static void slow_tail(E *e, const img_t *m, uint64_t A, int jslow) {
    int jd = jcc8(e, -1);
    fix8(e, jslow);
    emit_helper_call(e, m, A);
    fix8(e, jd);
}
static int slot_nov(void);
static int slot_has_sse41(void), slot_has_f16c(void), slot_has_aes(void), slot_has_pclmul(void);
extern int a2x_fullguest_on(void);                                  /* guest_sys.c */
static void vop(E *e, unsigned op, int d, int sr), vsh(E *e, unsigned op, int ext, int x, unsigned n);
static void emit_rna(E *e, unsigned type);
/* after cvtt*2si rax: the condition code for "the result does not fit" - a W result outside int32 / uint32, an
   unsigned X one negative, the convert's sentinel (out of range or NaN) - which takes the slow road */
/* xmm4 = xmm0 rounded to nearest, ties away (FRINTA; xmm0 single or double, not a NaN, the rest of it zero): t = trunc(x),
   and t + copysign(1, x) where |x - t| >= 0.5 (x - t is exact, so is the sum); a blend, not an add of zero, keeps a -0.
   Clobbers rax, xmm1..xmm5 */
static void emit_rna(E *e, unsigned type) {
    unsigned pfx = type ? 0xf2 : 0xf3, SH = type ? 0x73 : 0x72, top = type ? 63 : 31;
    b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9);                          /* xorps xmm1, xmm1 */
    b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, type ? 0x0b : 0x0a); b1(e, 0xc8); b1(e, 3 | 8);   /* trunc xmm1, xmm0 */
    vop(e, 0x6f, XMM2, XMM0); sse_r(e, pfx, 0, 0x5c, XMM2, XMM1);   /* x - t */
    vsh(e, SH, 6, XMM2, 1); vsh(e, SH, 2, XMM2, 1);                 /* its absolute value */
    mov_ri(e, RAX, type ? 0x3fe0000000000000ull : 0x3f000000u); sse_r(e, 0x66, (int)type, 0x6e, XMM3, RAX);   /* 0.5 */
    sse_r(e, pfx, 0, 0xc2, XMM3, XMM2); b1(e, 2);                   /* 0.5 <= |x - t| */
    vop(e, 0x6f, 4, XMM0); vsh(e, SH, 2, 4, top); vsh(e, SH, 6, 4, top);   /* x's sign */
    mov_ri(e, RAX, type ? 0x3ff0000000000000ull : 0x3f800000u); sse_r(e, 0x66, (int)type, 0x6e, 5, RAX);   /* 1.0 */
    vop(e, 0xeb, 4, 5); sse_r(e, pfx, 0, 0x58, 4, XMM1);           /* t + copysign(1, x) */
    vop(e, 0xdb, 4, XMM3); vop(e, 0xdf, XMM3, XMM1); vop(e, 0xeb, 4, XMM3);   /* the blend */
}
static int cvt_unfit(E *e, int uns, int w64) {
    if (!uns && w64) { mov_ri(e, RCX, 0x8000000000000000ull); alu_rr(e, 0x39, 1, RAX, RCX); return 4; }
    if (uns && w64) { alu_rr(e, 0x85, 1, RAX, RAX); return 8; }
    if (!uns) op_r(e, 1, 0, 0x63, -1, RCX, RAX); else mov_rr(e, 0, RCX, RAX);   /* movsxd rcx, eax / mov ecx, eax */
    alu_rr(e, 0x39, 1, RCX, RAX);
    return 5;
}
static int emit_fpsimd(E *e, const img_t *m, uint64_t A, uint32_t i) {
    unsigned rd = B(i, 4, 0), rn = B(i, 9, 5), rm = B(i, 20, 16);
    if (slot_nov() & 8) return -1;
    /* hints (NOP, YIELD, the PAC-on-LR and BTI hints): the interpreter's a64_brsys.c returns A64_NEXT for crn == 2 */
    if (B(i, 31, 22) == 0x354 && B(i, 20, 19) == 0 && B(i, 4, 0) == 0x1f && B(i, 15, 12) == 2) return K_TEMPLATE;
    /* CLREX drops the reservation (a64_brsys.c: excl_size = 0). 12-02: the helper's second most frequent instruction in
       an app switching tabs, after every failed exclusive loop in libobjc and libsystem */
    if ((i & 0xfffff0ff) == 0xd503305f) {
        op_m(e, 0, 0, 0, 0xc7, -1, 0, mb(RBX, (int32_t)offsetof(a64, excl_size))); b4(e, 0);   /* mov dword [excl_size], 0 */
        return K_TEMPLATE;
    }
    /* DC ZVA Xt: zero the 64-byte line holding tbi(Xt) (a64_brsys.c: the DCZID_EL0 we report); bzero's inner loop */
    if ((i & 0xffffffe0) == 0xd50b7420 && rd != 31) {
        int h = opnd(e, (int)rd, 0, RCX);
        mov_rr(e, 1, RCX, h);
        tbi_rcx(e);
        alu_ri(e, 4, 1, RCX, -64);                                  /* and rcx, ~63 */
        sse_r(e, 0x66, 0, 0xef, XMM0, XMM0);                        /* pxor xmm0, xmm0 */
        for (int k = 0; k < 4; k++) sse_m(e, 0xf3, 0x7f, XMM0, mb(RCX, 16 * k));
        return K_TEMPLATE;
    }
    /* the PAC data family (PACIA..XPACD, opcode <= 0x11): identity on the value, nothing written (a64_dpreg.c) */
    if (B(i, 30, 21) == 0x2d6 && !BIT(i, 29) && B(i, 20, 16) == 1 && B(i, 15, 10) <= 0x11) return K_TEMPLATE;

    /* AESE AESD AESMC AESIMC: 0100 1110 0010 1000 01 op 10 Rn Rd. arm64's AESE is SubBytes(ShiftRows(d ^ n)), x86's
       AESENCLAST with a zero key after the xor; AESD likewise with AESDECLAST; MixColumns alone is AESDECLAST then AESENC,
       both with a zero key (the byte and the inverse steps cancel); AESIMC is AESIMC. The state's byte order is the same
       on both. 12-02 census: 6% of the Music app's helper calls (corecrypto's random numbers) */
    if ((i & 0xffffcc00) == 0x4e284800 && slot_has_aes()) {
        unsigned op = B(i, 13, 12);                                 /* 0 AESE 1 AESD 2 AESMC 3 AESIMC */
        sse_m(e, 0xf3, 0x6f, XMM0, mb(RBX, OFF_V(rn)));
        if (op < 2) { sse_m(e, 0x66, 0xef, XMM0, mb(RBX, OFF_V(rd))); }   /* pxor with d (aligned state) */
        sse_r(e, 0x66, 0, 0xef, XMM1, XMM1);                        /* the zero key */
        #define AESOP(o) (b1(e, 0x66), b1(e, 0x0f), b1(e, 0x38), b1(e, o), b1(e, 0xc1))   /* xmm0 <- op(xmm0, xmm1) */
        if (op == 0) AESOP(0xdd);                                   /* aesenclast */
        else if (op == 1) AESOP(0xdf);                              /* aesdeclast */
        else if (op == 2) { AESOP(0xdf); AESOP(0xdc); }             /* aesdeclast, aesenc */
        else { b1(e, 0x66); b1(e, 0x0f); b1(e, 0x38); b1(e, 0xdb); b1(e, 0xc0); }   /* aesimc xmm0, xmm0 */
        #undef AESOP
        sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
        return K_TEMPLATE;
    }
    /* Advanced SIMD three-same, integer: 0 Q U 01110 size 1 Rm opcode 1 Rn Rd */
    if (!BIT(i, 31) && B(i, 28, 24) == 0x0e && BIT(i, 21) && BIT(i, 10)) {
        unsigned Q = BIT(i, 30), U = BIT(i, 29), size = B(i, 23, 22), opc = B(i, 15, 11);
        int op = -1, swap = 0;
        if (opc == 0x03) {                                          /* logical: size picks the op */
            static const int LU0[4] = {0xdb, 0xdf, 0xeb, -1}, LU1[4] = {0xef, -1, -1, -1};   /* and bic orr (orn) / eor (bsl bit bif) */
            op = U ? LU1[size] : LU0[size];
            swap = !U && size == 1;                                 /* BIC = n & ~m = pandn with m first */
        } else if (opc == 0x10 && (Q || size != 3)) {              /* ADD / SUB (.1d is reserved: the interpreter refuses it) */
            static const int AD[4] = {0xfc, 0xfd, 0xfe, 0xd4}, SB[4] = {0xf8, 0xf9, 0xfa, 0xfb};
            op = U ? SB[size] : AD[size];
        } else if (size <= 1 && (opc == 0x01 || opc == 0x05)) {     /* saturating add / sub, bytes and halfwords */
            static const int T[2][2][2] = {{{0xec, 0xed}, {0xe8, 0xe9}}, {{0xdc, 0xdd}, {0xd8, 0xd9}}};   /* [U][sub][size] */
            op = T[U][opc == 0x05][size];
        } else if (opc == 0x11 && U && size <= 2) {                 /* CMEQ */
            op = 0x74 + size;
        } else if (opc == 0x06 && !U && size <= 2) {                /* CMGT (signed) */
            op = 0x64 + size;
        }
        if (opc == 0x03 && !U && size == 3) {                       /* ORN: n | ~m */
            sse_m(e, 0xf3, 0x6f, XMM0, mb(RBX, OFF_V(rn))); sse_m(e, 0xf3, 0x6f, XMM1, mb(RBX, OFF_V(rm)));
            sse_r(e, 0x66, 0, 0x76, XMM2, XMM2); sse_r(e, 0x66, 0, 0xef, XMM1, XMM2); sse_r(e, 0x66, 0, 0xeb, XMM0, XMM1);
            if (!Q) sse_r(e, 0xf3, 0, 0x7e, XMM0, XMM0);
            sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
            return K_TEMPLATE;
        }
        if (op < 0) return -1;
        if (swap) { sse_m(e, 0xf3, 0x6f, XMM0, mb(RBX, OFF_V(rm))); sse_m(e, 0xf3, 0x6f, XMM1, mb(RBX, OFF_V(rn))); }
        else { sse_m(e, 0xf3, 0x6f, XMM0, mb(RBX, OFF_V(rn))); sse_m(e, 0xf3, 0x6f, XMM1, mb(RBX, OFF_V(rm))); }
        sse_r(e, 0x66, 0, (unsigned)op, XMM0, XMM1);
        if (!Q) sse_r(e, 0xf3, 0, 0x7e, XMM0, XMM0);                /* movq xmm0, xmm0: a 64-bit op zeroes the top */
        sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
        return K_TEMPLATE;
    }
    /* Advanced SIMD modified immediate (MOVI / MVNI / FMOV vector): the result is a constant whenever it does not read
       Rd, and then the interpreter itself computes it once, here, on a scratch state; ORR/BIC immediate read Rd. */
    if (!BIT(i, 31) && B(i, 28, 19) == 0x1e0 && BIT(i, 10)) {
        unsigned cmode = B(i, 15, 12);
        if ((cmode & 1) && cmode < 12) {                            /* ORR / BIC (immediate): MOVI's / MVNI's constant (cmode bit 0 clear), or'd / and'ed into Rd */
            static a64 t0;
            memset(&t0, 0, sizeof t0); t0.pc = A;
            if (a64_step(&t0, i & ~0x1000u) != A64_NEXT) return -1;
            uint64_t lo, hi; memcpy(&lo, t0.v[rd], 8); memcpy(&hi, t0.v[rd] + 8, 8);
            mov_ri(e, RAX, lo); sse_r(e, 0x66, 1, 0x6e, XMM0, RAX);
            if (hi) { if (hi != lo) mov_ri(e, RAX, hi); sse_r(e, 0x66, 1, 0x6e, XMM1, RAX); sse_r(e, 0x66, 0, 0x6c, XMM0, XMM1); }
            sse_m(e, 0x66, BIT(i, 29) ? 0xdb : 0xeb, XMM0, mb(RBX, OFF_V(rd)));   /* pand / por */
            if (!BIT(i, 30)) sse_r(e, 0xf3, 0, 0x7e, XMM0, XMM0);  /* the 64-bit form: the top half zero */
            sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
            return K_TEMPLATE;
        }
        static a64 t1, t2;
        memset(&t1, 0, sizeof t1); memset(&t2, 0xa5, sizeof t2);
        t1.pc = t2.pc = A;
        if (a64_step(&t1, i) != A64_NEXT || a64_step(&t2, i) != A64_NEXT || memcmp(t1.v[rd], t2.v[rd], 16)) return -1;
        uint64_t lo, hi; memcpy(&lo, t1.v[rd], 8); memcpy(&hi, t1.v[rd] + 8, 8);
        mov_ri(e, RAX, lo); sse_r(e, 0x66, 1, 0x6e, XMM0, RAX);
        if (hi) { if (hi != lo) mov_ri(e, RAX, hi); sse_r(e, 0x66, 1, 0x6e, XMM1, RAX); sse_r(e, 0x66, 0, 0x6c, XMM0, XMM1); }   /* punpcklqdq */
        sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
        return K_TEMPLATE;
    }

    /* FCVT to and from half precision (12-02 census: a third of backboardd's helper calls, two instructions of its glass
       code): F16C's vcvtph2ps / vcvtps2ph (the rounding MXCSR's, as the interpreter's); a NaN goes to the helper */
    if ((i & 0xff3f7c00) == 0x1e224000 && B(i, 23, 22) == 3 && slot_has_f16c()) {          /* FCVT Sd / Dd, Hn */
        unsigned to_d = BIT(i, 15);
        op_m(e, 0, 0, 0, 0x0f, 0xb7, RAX, mb(RBX, OFF_V(rn)));                            /* movzx eax, word [vn] */
        sse_r(e, 0x66, 0, 0x6e, XMM0, RAX);                                               /* movd xmm0, eax */
        b1(e, 0xc4); b1(e, 0xe2); b1(e, 0x79); b1(e, 0x13); b1(e, 0xc8);                  /* vcvtph2ps xmm1, xmm0 */
        sse_r(e, 0, 0, 0x2e, XMM1, XMM1);                                                 /* ucomiss: a NaN */
        int js = jcc8(e, 0xa);
        if (to_d) { b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc0); sse_r(e, 0xf3, 0, 0x5a, XMM0, XMM1); sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd))); }
        else sse_m(e, 0xf3, 0x7f, XMM1, mb(RBX, OFF_V(rd)));
        slow_tail(e, m, A, js);
        return K_TEMPLATE;
    }
    if ((i & 0xfffffc00) == 0x1e23c000 && slot_has_f16c()) {                              /* FCVT Hd, Sn */
        sse_m(e, 0xf3, 0x10, XMM0, mb(RBX, OFF_V(rn)));                                   /* movss: the rest zero */
        sse_r(e, 0, 0, 0x2e, XMM0, XMM0);
        int js = jcc8(e, 0xa);
        b1(e, 0xc4); b1(e, 0xe3); b1(e, 0x79); b1(e, 0x1d); b1(e, 0xc1); b1(e, 4);        /* vcvtps2ph xmm1, xmm0, MXCSR */
        sse_m(e, 0xf3, 0x7f, XMM1, mb(RBX, OFF_V(rd)));                                   /* the half, the rest zero */
        slow_tail(e, m, A, js);
        return K_TEMPLATE;
    }
    /* FCMP / FCMPE Hn, Hm and #0.0: both widened by vcvtph2ps (exact), then FCMP's flags from ucomiss. 12-02 census:
       4% of backboardd's helper calls (with FMOV Hd, #imm, in the group-1 forms below) */
    if ((i & 0xffe0fc07) == 0x1ee02000 && slot_has_f16c()) {
        op_m(e, 0, 0, 0, 0x0f, 0xb7, RAX, mb(RBX, OFF_V(rn))); sse_r(e, 0x66, 0, 0x6e, XMM0, RAX);
        b1(e, 0xc4); b1(e, 0xe2); b1(e, 0x79); b1(e, 0x13); b1(e, 0xc0);                  /* vcvtph2ps xmm0, xmm0 */
        if (BIT(i, 3)) { b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9); }                         /* xorps xmm1, xmm1 */
        else {
            op_m(e, 0, 0, 0, 0x0f, 0xb7, RAX, mb(RBX, OFF_V(rm))); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX);
            b1(e, 0xc4); b1(e, 0xe2); b1(e, 0x79); b1(e, 0x13); b1(e, 0xc9);              /* vcvtph2ps xmm1, xmm1 */
        }
        sse_r(e, 0, 0, 0x2e, XMM0, XMM1);                                                 /* ucomiss */
        mov_ri(e, RAX, img_of(0, 0, 1, 0));
        mov_ri(e, RCX, img_of(1, 0, 0, 0)); cmov(e, 2, 0, RAX, RCX);
        mov_ri(e, RCX, img_of(0, 1, 1, 0)); cmov(e, 4, 0, RAX, RCX);
        mov_ri(e, RCX, img_of(0, 0, 1, 1)); cmov(e, 0xa, 0, RAX, RCX);
        op_m(e, 0, 0, 0, 0x89, -1, RAX, mb(RBX, OFF_NZ));
        return K_TEMPLATE;
    }
    /* FABD (scalar): |n - m|, a NaN to the helper */
    if ((i & 0xffa0fc00) == 0x7ea0d400) {
        unsigned dbl = BIT(i, 22), pfx = dbl ? 0xf2 : 0xf3;
        sse_m(e, pfx, 0x10, XMM0, mb(RBX, OFF_V(rn))); sse_m(e, pfx, 0x10, XMM1, mb(RBX, OFF_V(rm)));
        sse_r(e, pfx, 0, 0x5c, XMM0, XMM1);                                               /* subsd / subss */
        sse_r(e, dbl ? 0x66 : 0, 0, 0x2e, XMM0, XMM0);
        int js = jcc8(e, 0xa);
        mov_ri(e, RAX, dbl ? 0x7fffffffffffffffull : 0x7fffffffull);
        sse_r(e, 0x66, 1, 0x6e, XMM1, RAX);                                               /* movq xmm1, rax: the mask */
        sse_r(e, 0x66, 0, 0xdb, XMM0, XMM1);                                              /* pand: the sign off, the rest zero */
        sse_m(e, 0xf3, 0x7f, XMM0, mb(RBX, OFF_V(rd)));
        slow_tail(e, m, A, js);
        return K_TEMPLATE;
    }
    /* SCVTF UCVTF FCVTZS FCVTZU, fixed point: sf 0 0 11110 type 0 rmode opcode scale Rn Rd (fbits = 64 - scale), the
       interpreter's way: the integer through a double divided by 2^fbits (a multiply by 2^-fbits is the same, exactly),
       then the single's rounding; the other way the value as a double times 2^fbits, truncated, a result that does not
       fit to the helper. 12-02 census: 2% of the Music app's helper calls */
    if ((i & 0x7f200000) == 0x1e000000 && B(i, 23, 22) <= 1 && (BIT(i, 31) || BIT(i, 15))) {
        unsigned sf = BIT(i, 31), type = B(i, 23, 22), rmode = B(i, 20, 19), opcode = B(i, 18, 16), fbits = 64 - B(i, 15, 10);
        M vd = mb(RBX, OFF_V(rd));
        if (rmode == 0 && (opcode == 2 || opcode == 3)) {
            gld(e, RAX, (int)rn, 0);
            if (!sf) { if (opcode == 2) op_r(e, 1, 0, 0x63, -1, RAX, RAX); else mov_rr(e, 0, RAX, RAX); }
            int js = -1;
            if (sf && opcode == 3) { alu_rr(e, 0x85, 1, RAX, RAX); js = jcc8(e, 8); }   /* UCVTF from X: below 2^63 only */
            b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc0);                  /* xorps xmm0, xmm0 */
            sse_r(e, 0xf2, 1, 0x2a, XMM0, RAX);                     /* cvtsi2sd xmm0, rax */
            mov_ri(e, RAX, (uint64_t)(1023 - fbits) << 52); sse_r(e, 0x66, 1, 0x6e, XMM1, RAX);
            sse_r(e, 0xf2, 0, 0x59, XMM0, XMM1);                    /* mulsd: / 2^fbits */
            if (!type) { b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9); sse_r(e, 0xf2, 0, 0x5a, XMM1, XMM0); sse_m(e, 0xf3, 0x7f, XMM1, vd); }
            else sse_m(e, 0xf3, 0x7f, XMM0, vd);
            if (js >= 0) slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        if (rmode == 3 && opcode <= 1) {
            sse_m(e, type ? 0xf2 : 0xf3, 0x10, XMM0, mb(RBX, OFF_V(rn)));
            if (!type) sse_r(e, 0xf3, 0, 0x5a, XMM0, XMM0);         /* cvtss2sd: exact */
            mov_ri(e, RAX, (uint64_t)(1023 + fbits) << 52); sse_r(e, 0x66, 1, 0x6e, XMM1, RAX);
            sse_r(e, 0xf2, 0, 0x59, XMM0, XMM1);                    /* mulsd: * 2^fbits (exact, or inf: the sentinel) */
            sse_r(e, 0xf2, 1, 0x2c, RAX, XMM0);                     /* cvttsd2si rax */
            int js = jcc8(e, cvt_unfit(e, (int)opcode, (int)sf));
            gst(e, (int)rd, RAX, (int)sf, 0);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
    }
    /* scalar floating point: M=0 S=0 11110 type 1 ..., single (type 0) and double (type 1) only */
    if (B(i, 30, 24) == 0x1e && BIT(i, 21) && B(i, 23, 22) <= 1) {
        unsigned type = B(i, 23, 22), sf = BIT(i, 31);
        unsigned pfx = type ? 0xf2 : 0xf3;                          /* sd / ss */
        M vn = mb(RBX, OFF_V(rn)), vm = mb(RBX, OFF_V(rm)), vd = mb(RBX, OFF_V(rd));
        if (!sf && B(i, 11, 10) == 2) {                             /* 2-source: FMUL FDIV FADD FSUB */
            unsigned opcode = B(i, 15, 12);
            static const unsigned OP[4] = {0x59, 0x5e, 0x58, 0x5c};
            if (opcode >= 4 && opcode <= 7) {                       /* FMAX FMIN FMAXNM FMINNM: a NaN in either to the helper */
                int mn = opcode & 1, pp = type ? 0x66 : 0;
                sse_m(e, pfx, 0x10, XMM0, vn); sse_m(e, pfx, 0x10, XMM1, vm);
                sse_r(e, pp, 0, 0x2e, XMM0, XMM1);                  /* ucomis: unordered = a NaN */
                int js = jcc8(e, 0xa);
                /* equal inputs (the zeros of both signs among them): their bits ANDed (max: +0) or ORed (min: -0) */
                int jne = jcc8(e, 5);
                sse_r(e, pp, 0, mn ? 0x56 : 0x54, XMM0, XMM1);       /* orps / andps */
                int jd = jcc8(e, -1);
                fix8(e, jne);
                sse_r(e, pfx, 0, mn ? 0x5d : 0x5f, XMM0, XMM1);      /* minsd / maxsd */
                fix8(e, jd);
                sse_m(e, 0xf3, 0x7f, XMM0, vd);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            if (opcode == 8) {                                      /* FNMUL: -(n * m), a NaN to the helper */
                sse_m(e, pfx, 0x10, XMM0, vn); sse_m(e, pfx, 0x10, XMM1, vm);
                sse_r(e, pfx, 0, 0x59, XMM0, XMM1);
                sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM0);
                int js = jcc8(e, 0xa);
                mov_ri(e, RAX, type ? 0x8000000000000000ull : 0x80000000ull);
                sse_r(e, 0x66, 1, 0x6e, XMM1, RAX);
                sse_r(e, 0x66, 0, 0xef, XMM0, XMM1);                /* pxor: the sign turned */
                sse_m(e, 0xf3, 0x7f, XMM0, vd);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            if (opcode > 3) return -1;
            sse_m(e, pfx, 0x10, XMM0, vn); sse_m(e, pfx, 0x10, XMM1, vm);
            sse_r(e, pfx, 0, OP[opcode], XMM0, XMM1);
            sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM0);         /* ucomis: unordered = NaN */
            int js = jcc8(e, 0xa);
            sse_m(e, 0xf3, 0x7f, XMM0, vd);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        if (!sf && B(i, 11, 10) == 1) {                             /* FCCMP / FCCMPE: FCMP's flags, or #nzcv */
            int cc = CC[B(i, 15, 12)], jf = -1;
            unsigned nzcv = B(i, 3, 0);
            if (cc >= 0) { flags_load(e); jf = jcc8(e, cc ^ 1); }   /* the condition fails: the immediate flags */
            sse_m(e, pfx, 0x10, XMM0, vn); sse_m(e, pfx, 0x10, XMM1, vm);
            sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM1);
            mov_ri(e, RAX, img_of(0, 0, 1, 0));                     /* greater */
            mov_ri(e, RCX, img_of(1, 0, 0, 0)); cmov(e, 2, 0, RAX, RCX);   /* below: less */
            mov_ri(e, RCX, img_of(0, 1, 1, 0)); cmov(e, 4, 0, RAX, RCX);   /* equal */
            mov_ri(e, RCX, img_of(0, 0, 1, 1)); cmov(e, 0xa, 0, RAX, RCX); /* parity: unordered */
            if (cc >= 0) {
                int jd = jcc8(e, -1);
                fix8(e, jf);
                mov_ri(e, RAX, img_of(nzcv >> 3, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1));
                fix8(e, jd);
            }
            op_m(e, 0, 0, 0, 0x89, -1, RAX, mb(RBX, OFF_NZ));
            return K_TEMPLATE;
        }
        if (!sf && B(i, 11, 10) == 3) {                             /* FCSEL */
            int cc = CC[B(i, 15, 12)];
            if (type) { ld64(e, RDX, vn); if (cc >= 0) { ld64(e, RCX, vm); flags_load(e); cmov(e, cc ^ 1, 1, RDX, RCX); } }
            else { op_m(e, 0, 0, 0, 0x8b, -1, RDX, vn); if (cc >= 0) { op_m(e, 0, 0, 0, 0x8b, -1, RCX, vm); flags_load(e); cmov(e, cc ^ 1, 0, RDX, RCX); } }
            if (!type) mov_rr(e, 0, RDX, RDX);
            v_set_gp(e, (int)rd, RDX);
            return K_TEMPLATE;
        }
        if (!sf && B(i, 15, 10) == 0x08 && !B(i, 2, 0)) {           /* FCMP / FCMPE, register and #0.0 */
            sse_m(e, pfx, 0x10, XMM0, vn);
            if (BIT(i, 3)) b1(e, 0x0f), b1(e, 0x57), b1(e, 0xc9);   /* xorps xmm1, xmm1 */
            else sse_m(e, pfx, 0x10, XMM1, vm);
            sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM1);
            mov_ri(e, RAX, img_of(0, 0, 1, 0));                     /* greater */
            mov_ri(e, RCX, img_of(1, 0, 0, 0)); cmov(e, 2, 0, RAX, RCX);   /* below: less */
            mov_ri(e, RCX, img_of(0, 1, 1, 0)); cmov(e, 4, 0, RAX, RCX);   /* equal */
            mov_ri(e, RCX, img_of(0, 0, 1, 1)); cmov(e, 0xa, 0, RAX, RCX); /* parity: unordered (sets ZF and CF too) */
            op_m(e, 0, 0, 0, 0x89, -1, RAX, mb(RBX, OFF_NZ));
            return K_TEMPLATE;
        }
        if (!sf && B(i, 14, 10) == 0x10) {                          /* 1-source */
            unsigned opcode = B(i, 20, 15);
            if (opcode <= 2) {                                      /* FMOV FABS FNEG: bit operations, as the interpreter's */
                if (type) { ld64(e, RAX, vn); if (opcode) { op_r(e, 1, 0, 0x0f, 0xba, opcode == 1 ? 6 : 7, RAX); b1(e, 63); } }
                else { op_m(e, 0, 0, 0, 0x8b, -1, RAX, vn); if (opcode) { op_r(e, 0, 0, 0x0f, 0xba, opcode == 1 ? 6 : 7, RAX); b1(e, 31); } }
                v_set_gp(e, (int)rd, RAX);
                return K_TEMPLATE;
            }
            /* FRINTN P M Z (8-11), X I (14, 15): roundss / roundsd (SSE4.1); FRINTA (ties away) has no x86 mode */
            if ((opcode >= 8 && opcode <= 11) || opcode == 14 || opcode == 15) {
                if (!slot_has_sse41()) return -1;
                static const uint8_t RM[16] = {[8] = 0, [9] = 2, [10] = 1, [11] = 3, [14] = 4, [15] = 4};
                sse_m(e, pfx, 0x10, XMM0, vn);
                sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM0);
                int js = jcc8(e, 0xa);
                b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9);              /* xorps xmm1, xmm1: the result's top zero */
                b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, type ? 0x0b : 0x0a); b1(e, 0xc8); b1(e, RM[opcode] | 8);   /* round xmm1, xmm0 */
                sse_m(e, 0xf3, 0x7f, XMM1, vd);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            /* FRINTA (ties away), single and double: t = trunc(x), and t + copysign(1, x) where |x - t| >= 0.5 (x - t is
               exact, so is the sum); a blend, not an add of zero, keeps a -0 result. A NaN goes to the helper */
            if (opcode == 12 && type <= 1 && slot_has_sse41()) {
                sse_m(e, pfx, 0x10, XMM0, vn);                      /* the rest of every register below stays zero */
                sse_r(e, type ? 0x66 : 0, 0, 0x2e, XMM0, XMM0);
                int js = jcc32(e, 0xa);
                emit_rna(e, type);
                sse_m(e, 0xf3, 0x7f, 4, vd);
                int jd = jcc8(e, -1);
                fix32(e, js);
                emit_helper_call(e, m, A);
                fix8(e, jd);
                return K_TEMPLATE;
            }
            if (opcode == 3 || (opcode == 5 && type == 0) || (opcode == 4 && type == 1)) {   /* FSQRT, FCVT s->d, d->s */
                sse_m(e, pfx, 0x10, XMM0, vn);
                b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9);              /* xorps xmm1, xmm1: the result's top must be zero */
                sse_r(e, pfx, 0, opcode == 3 ? 0x51 : 0x5a, XMM1, XMM0);
                sse_r(e, (opcode == 3 ? type : opcode == 5) ? 0x66 : 0, 0, 0x2e, XMM1, XMM1);
                int js = jcc8(e, 0xa);
                sse_m(e, 0xf3, 0x7f, XMM1, vd);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            return -1;
        }
        if (!B(i, 15, 10)) {                                        /* conversions between FP and integer */
            unsigned rmode = B(i, 20, 19), opcode = B(i, 18, 16);
            if (rmode == 0 && opcode >= 6 && type == sf) {          /* FMOV W<->S, X<->D */
                if (opcode == 6) { if (sf) ld64(e, RAX, vn); else op_m(e, 0, 0, 0, 0x8b, -1, RAX, vn); gst(e, (int)rd, RAX, (int)sf, 0); }
                else { gld(e, RAX, (int)rn, 0); if (!sf) mov_rr(e, 0, RAX, RAX); v_set_gp(e, (int)rd, RAX); }
                return K_TEMPLATE;
            }
            /* SCVTF; UCVTF from W (zero-extended, then signed 64); UCVTF from X, which at 2^63 and up is halved with the
               lost bit kept sticky, converted and doubled (one rounding, as the interpreter's (double) of a uint64_t) */
            if (rmode == 0 && (opcode == 2 || opcode == 3)) {
                gld(e, RAX, (int)rn, 0);
                if (!sf) { if (opcode == 2) op_r(e, 1, 0, 0x63, -1, RAX, RAX); else mov_rr(e, 0, RAX, RAX); }
                b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc0);              /* xorps xmm0, xmm0 */
                int jb = -1;
                if (opcode == 3 && sf) { alu_rr(e, 0x85, 1, RAX, RAX); jb = jcc8(e, 8); }   /* js */
                sse_r(e, 0xf2, 1, 0x2a, XMM0, RAX);                 /* cvtsi2sd xmm0, rax: the interpreter converts to double first */
                if (jb >= 0) {
                    int jd = jcc8(e, -1);
                    fix8(e, jb);
                    mov_rr(e, 1, RCX, RAX); sh_ri(e, 5, 1, RCX, 1); alu_ri(e, 4, 0, RAX, 1); alu_rr(e, 0x09, 1, RCX, RAX);
                    sse_r(e, 0xf2, 1, 0x2a, XMM0, RCX); sse_r(e, 0xf2, 0, 0x58, XMM0, XMM0);   /* addsd: doubled */
                    fix8(e, jd);
                }
                if (!type) { b1(e, 0x0f); b1(e, 0x57); b1(e, 0xc9); sse_r(e, 0xf2, 0, 0x5a, XMM1, XMM0); sse_m(e, 0xf3, 0x7f, XMM1, vd); }
                else sse_m(e, 0xf3, 0x7f, XMM0, vd);
                return K_TEMPLATE;
            }
            /* FCVTNS FCVTPS FCVTMS FCVTZS and the U forms (rmode N P M Z; opcode 0 signed, 1 unsigned): roundsd / roundss
               to the mode (Z is the truncating convert's own), then cvtt*2si to 64 bits. A result that does not fit
               goes to the helper, which saturates as the interpreter does (rnd, then sat_s / sat_u). 12-02 census:
               FCVTMS 5% of backboardd's helper calls, FCVTZU 3% of the Music app's */
            if (rmode == 0 && (opcode == 4 || opcode == 5) && type <= 1 && slot_has_sse41()) {   /* FCVTAS FCVTAU: FRINTA's rounding (in double, as the interpreter), then as above */
                sse_m(e, pfx, 0x10, XMM0, vn);
                if (!type) sse_r(e, 0xf3, 0, 0x5a, XMM0, XMM0);     /* cvtss2sd: exact */
                sse_r(e, 0x66, 0, 0x2e, XMM0, XMM0);
                int jn = jcc32(e, 0xa);
                emit_rna(e, 1);
                sse_r(e, 0xf2, 1, 0x2c, RAX, 4);                    /* cvttsd2si rax, xmm4 */
                int js = jcc8(e, cvt_unfit(e, (int)(opcode & 1), (int)sf));
                gst(e, (int)rd, RAX, (int)sf, 0);
                int jd = jcc8(e, -1);
                fix32(e, jn); fix8(e, js);
                emit_helper_call(e, m, A);
                fix8(e, jd);
                return K_TEMPLATE;
            }
            if (opcode <= 1 && (rmode == 3 || slot_has_sse41())) {
                static const uint8_t RM[3] = {0, 2, 1};             /* N nearest-even, P up, M down */
                sse_m(e, pfx, 0x10, XMM0, vn);
                if (rmode != 3) { b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, type ? 0x0b : 0x0a); b1(e, 0xc0); b1(e, RM[rmode] | 8); }
                sse_r(e, pfx, 1, 0x2c, RAX, XMM0);                  /* cvtt{s,d}2si rax */
                int js = jcc8(e, cvt_unfit(e, (int)opcode, (int)sf));
                gst(e, (int)rd, RAX, (int)sf, 0);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            return -1;
        }
    }
    return -1;
}

/* ───────────────────────── vImage's vector forms ─────────────────────────
   11-30 census of SpringBoard on slots during folds and unfolds: after the TSD read, the helper ran vImage's pixel
   loops - lane moves (UMOV, INS, DUP, LD1/ST1 one lane), narrowing and widening (XTN, USHLL), shifts (USHR, SSRA,
   USRA), MLA, MUL and the min/max family. Each is the interpreter's own definition (a64_simd*.c), checked against
   a64_step by slotcert. The vector registers live in the state, 16-byte aligned, so they are SSE memory operands;
   xmm0/xmm1 are scratch, as for the forms above. */
static int slot_has_sse41(void) {
    static int v = -1;
    if (v < 0) { unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = (c >> 19) & 1; }
    return v;
}
/* FMA3 with the OS saving the AVX state (CPUID.1 ECX: FMA 12, OSXSAVE 27, AVX 28; XCR0 bits 1-2) and SSE4.2 */
static int slot_has_fma(void) {
    static int v = -1;
    if (v < 0) {
        unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0));
        v = 0;
        if (((c >> 12) & 1) && ((c >> 27) & 1) && ((c >> 28) & 1)) {
            unsigned lo, hi; __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
            v = (lo & 6) == 6;
        }
    }
    return v;
}
static int slot_has_sse42(void) {
    static int v = -1;
    if (v < 0) { unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = (c >> 20) & 1; }
    return v;
}
static int slot_has_f16c(void) {
    static int v = -1;
    if (v < 0) { unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = ((c >> 29) & 1) && slot_has_fma(); }
    return v;
}
static int slot_has_pclmul(void) {              /* PCLMULQDQ: CPUID.1 ECX bit 1 */
    static int v = -1;
    if (v < 0) { unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = (c >> 1) & 1; }
    return v;
}
static int slot_has_aes(void) {                 /* AES-NI: CPUID.1 ECX bit 25 */
    static int v = -1;
    if (v < 0) { unsigned a = 1, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = (c >> 25) & 1; }
    return v;
}
/* AVX2 (CPUID.7 EBX bit 5), with the OS saving the AVX state */
static int slot_has_avx2(void) {
    static int v = -1;
    if (v < 0) { unsigned a = 7, b, c, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0)); v = ((b >> 5) & 1) && slot_has_fma(); }
    return v;
}
/* VEX.128.66.0F38 op (FMA3 "231": d = s1 * s2 +/- d), xmm0..xmm7 only; W = 1 doubles, 0 singles. The same encoding
   serves AVX2's per-lane shifts (vpsllv 47, vpsrlv 45, vpsrav 46: d = s1 shifted by s2's lanes; W = 1 quadwords) */
static void vfma(E *e, unsigned op, int W, int d, int s1, int s2) {
    b1(e, 0xc4); b1(e, 0xe2); b1(e, (W ? 0x80u : 0) | ((~(unsigned)s1 & 15) << 3) | 1); b1(e, op); b1(e, 0xc0 | (unsigned)d << 3 | (unsigned)s2);
}
static void vld(E *e, int x, int r) { sse_m(e, 0xf3, 0x6f, x, mb(RBX, OFF_V(r))); }           /* movdqu xmm, v[r] */
static void vst(E *e, int r, int x) { sse_m(e, 0xf3, 0x7f, x, mb(RBX, OFF_V(r))); }           /* movdqu v[r], xmm */
static void vop(E *e, unsigned op, int d, int sr) { sse_r(e, 0x66, 0, op, d, sr); }           /* 66 0f op */
static void vopm(E *e, unsigned op, int d, int r) { sse_m(e, 0x66, op, d, mb(RBX, OFF_V(r))); } /* 66 0f op xmm, v[r] (aligned) */
static void vsh(E *e, unsigned op, int ext, int x, unsigned n) { sse_r(e, 0x66, 0, op, ext, x); b1(e, n); }   /* 66 0f 71/72/73 /ext ib */
static void vop38(E *e, unsigned op, int d, int sr) {                                          /* 66 0f 38 op (SSE4.1) */
    b1(e, 0x66); rex(e, 0, d, 0, sr, 0); b1(e, 0x0f); b1(e, 0x38); b1(e, op); b1(e, (unsigned)(0xc0 | (d & 7) << 3 | (sr & 7)));
}
static void vzhi(E *e, int x) { sse_r(e, 0xf3, 0, 0x7e, x, x); }                              /* movq xmm, xmm: top half zero */
/* xmm0 = the n-byte value in rax (zero-extended) repeated over all 16 bytes */
static void vbcast(E *e, unsigned n) {
    if (n == 8) { sse_r(e, 0x66, 1, 0x6e, XMM0, RAX); vop(e, 0x6c, XMM0, XMM0); return; }      /* movq; punpcklqdq */
    if (n == 1) op_r(e, 0, 0, 0x69, -1, RAX, RAX), b4(e, 0x01010101u);                        /* imul eax, eax, 0x01010101 */
    if (n == 2) op_r(e, 0, 0, 0x69, -1, RAX, RAX), b4(e, 0x00010001u);
    sse_r(e, 0x66, 0, 0x6e, XMM0, RAX); vop(e, 0x70, XMM0, XMM0); b1(e, 0);                   /* movd; pshufd 0 */
}
/* debug (ARM2X86_SLOTS_NOV=<mask>): groups of vector templates back to the helper, to find a wrong one by groups. 1 the
   floating-point forms, 2 the compositor's second batch, 4 the rest of emit_simd_vimage, 8 emit_fpsimd; single forms
   of the first two: 0x10 FMLA/FMLS/FMUL by element, 0x20 FMADD family, 0x40 FMOV #imm, 0x80 three-same FP, 0x100
   FCMxx #0, 0x200 FADDP scalar, 0x400 SXTL .2D, 0x800 CMxx #0 / MVN, 0x1000 FABS/FNEG, 0x2000 FCVTL, 0x4000
   xMAXP/xMINP, 0x8000 ZIP, 0x10000 DUP to a scalar, 0x20000 SCVTF/UCVTF in a vector register */
static int nov_force = -1;                  /* verify: the groups' membership test */
static int slot_nov(void) {
    static int v = -1;
    if (nov_force >= 0) return nov_force;
    if (v < 0) { const char *e = getenv("ARM2X86_SLOTS_NOV"); v = e ? (int)strtol(e, 0, 0) : 0; }
    return v;
}
static int emit_fpsimd(E *e, const img_t *m, uint64_t A, uint32_t i);
static int emit_simd_vimage(E *e, const img_t *m, uint64_t A, uint32_t i);
/* verify: is this instruction's template one of groups 1 and 2? (it is when it has one with them on and none without) */
static int emit_stubfold(E *e, const img_t *m, uint64_t A, uint32_t i, int *fall);
static int verify_this(const img_t *m, uint64_t A, uint32_t i) {
    if (!verify_on() || X.tgt) return 0;
    if (slot_verify == 2) {
        /* the data-processing classes (op0 = bits 28:25): 100x immediate, x101 register, x111 SIMD and FP */
        unsigned op0 = (i >> 25) & 15;
        if (!((op0 & 14) == 8 || (op0 & 7) == 5 || (op0 & 7) == 7)) return 0;
        E t; t.n = 0; t.va = m->sb + (A - m->tb) * 8; int f;
        return emit_stubfold(&t, m, A, i, &f) < 0;           /* a folded stub's adrp writes the pointer, not the page */
    }
    E t; t.n = 0; t.va = m->sb + (A - m->tb) * 8;                     /* its slot: rel32 from there reaches the stubs */
    if (emit_fpsimd(&t, m, A, i) >= 0) return 0;
    t.n = 0; int on = emit_simd_vimage(&t, m, A, i);
    nov_force = 3; t.n = 0; int off = emit_simd_vimage(&t, m, A, i); nov_force = -1;
    return on == K_TEMPLATE && off != K_TEMPLATE;
}
static int emit_simd_vimage(E *e, const img_t *m, uint64_t A, uint32_t i) {
    (void)m; (void)A;
    unsigned rd = B(i, 4, 0), rn = B(i, 9, 5), rm = B(i, 20, 16), Q = BIT(i, 30), U = BIT(i, 29);
    int nov = slot_nov();
    /* FLOATING POINT, the forms a compositor's matrices run on (12-02, backboardd's helper census over tab switches:
          FMLA .2D by element 27%, FMADD 14%, FMOV #imm 14%, FCMGT .2D 8%, FMUL by element 7%, BSL / BIF 11%). Each is the
          interpreter's definition: FMLA and FMADD fused (one rounding: FMA3, which this needs), a NaN anywhere in a
          result goes to the helper before anything is written (the architecture's NaN choice is not x86's), the
          compares are ordered (false on a NaN, as FCMxx is) and need no check. */
    if (!(nov & 1)) {
        unsigned sz = BIT(i, 22);
        int fma = slot_has_fma();
        /* the NaN check of xmm2: pd/ps unordered with itself, the mask, jnz to the helper */
        #define NANCHK(dbl, packed) ( \
            (packed) ? (vop(e, 0x6f, 3, 2), sse_r(e, (dbl) ? 0x66 : 0, 0, 0xc2, 3, 2), b1(e, 3), sse_r(e, (dbl) ? 0x66 : 0, 0, 0x50, RAX, 3), \
                        alu_rr(e, 0x85, 0, RAX, RAX), jcc8(e, 5)) \
                     : (sse_r(e, (dbl) ? 0x66 : 0, 0, 0x2e, 2, 2), jcc8(e, 0xa)))
        /* vector x indexed element: 0 Q U 01111 1 sz L M Rm opcode H 0 Rn Rd; FMLA 0001 FMLS 0101 FMUL 1001 (U 0) */
        if (!(nov & 0x10) && (i & 0x9f800400) == 0x0f800000 && !U && (B(i, 15, 12) == 1 || B(i, 15, 12) == 5 || B(i, 15, 12) == 9) &&
            (Q || !sz) && !(sz && BIT(i, 21))) {
            unsigned opc = B(i, 15, 12), L = BIT(i, 21), H = BIT(i, 11), vm = B(i, 20, 16);
            unsigned idx = sz ? H : (H << 1 | L);
            if (opc != 9 && !fma) return -1;
            vld(e, 0, (int)rn);
            if (sz) sse_m(e, 0xf2, 0x12, 1, mb(RBX, OFF_V(vm) + (int32_t)(8 * idx)));   /* movddup: the element twice */
            else { sse_m(e, 0xf3, 0x10, 1, mb(RBX, OFF_V(vm) + (int32_t)(4 * idx)));     /* movss, then shufps 0 */
                   sse_r(e, 0, 0, 0xc6, 1, 1); b1(e, 0); }
            if (opc == 9) { vop(e, 0x6f, 2, 0); sse_r(e, sz ? 0x66 : 0, 0, 0x59, 2, 1); }   /* mulpd / mulps */
            else { vld(e, 2, (int)rd); vfma(e, opc == 1 ? 0xb8 : 0xbc, (int)sz, 2, 0, 1); }   /* vfmadd231 / vfnmadd231 */
            if (!Q) vzhi(e, 2);                                     /* before the check: the top lanes are not the result */
            int js = NANCHK(sz, 1);
            vst(e, (int)rd, 2);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        /* the same, scalar (01 0 11111 1 sz L M Rm opcode H 0 Rn Rd): movss / movsd (the rest zero, so the packed FMA's
           other lanes are 0 x 0 + 0) */
        if (!(nov & 0x10) && (i & 0xff800400) == 0x5f800000 && (B(i, 15, 12) == 1 || B(i, 15, 12) == 5 || B(i, 15, 12) == 9) && !(sz && BIT(i, 21))) {
            unsigned opc = B(i, 15, 12), L = BIT(i, 21), H = BIT(i, 11), vm = B(i, 20, 16), idx = sz ? H : (H << 1 | L);
            unsigned pfx = sz ? 0xf2 : 0xf3;
            if (opc != 9 && !fma) return -1;
            sse_m(e, pfx, 0x10, 0, mb(RBX, OFF_V(rn)));
            sse_m(e, pfx, 0x10, 1, mb(RBX, OFF_V(vm) + (int32_t)((sz ? 8 : 4) * idx)));
            if (opc == 9) { vop(e, 0x6f, 2, 0); sse_r(e, pfx, 0, 0x59, 2, 1); }
            else { sse_m(e, pfx, 0x10, 2, mb(RBX, OFF_V(rd))); vfma(e, opc == 1 ? 0xb8 : 0xbc, (int)sz, 2, 0, 1); }
            int js = NANCHK(sz, 0);
            vst(e, (int)rd, 2);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        /* FMADD FMSUB FNMADD FNMSUB: 0001 1111 type o1 Rm o0 Ra Rn Rd (single, double) */
        if (!(nov & 0x20) && (i & 0xff800000) == 0x1f000000 && fma) {
            unsigned ty = BIT(i, 22), o1 = BIT(i, 21), o0 = BIT(i, 15), ra = B(i, 14, 10);
            static const unsigned OPS[2][2] = {{0xb9, 0xbd}, {0xbf, 0xbb}};   /* [o1][o0]: a+nm, a-nm, -a-nm, -a+nm */
            unsigned pfx = ty ? 0xf2 : 0xf3;
            sse_m(e, pfx, 0x10, 0, mb(RBX, OFF_V(rn))); sse_m(e, pfx, 0x10, 1, mb(RBX, OFF_V(rm)));
            sse_m(e, pfx, 0x10, 2, mb(RBX, OFF_V(ra)));             /* movsd / movss: the rest of the register zero */
            vfma(e, OPS[o1][o0], (int)ty, 2, 0, 1);
            int js = NANCHK(ty, 0);
            vst(e, (int)rd, 2);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        /* FMOV Sd / Dd, #imm: 0001 1110 type 1 imm8 100 00000 Rd, the constant expanded here (VFPExpandImm) */
        if (!(nov & 0x40) && (i & 0xff201fe0) == 0x1e201000 && B(i, 23, 22) != 2) {   /* single, double, half */
            unsigned ty = B(i, 23, 22), imm8 = B(i, 20, 13), a = imm8 >> 7, bb = (imm8 >> 6) & 1, cd = (imm8 >> 4) & 3, f4 = imm8 & 15;
            uint64_t v;
            if (ty == 3) v = a << 15 | (unsigned)(!bb) << 14 | (bb ? 3u : 0) << 12 | cd << 10 | f4 << 6;
            else if (ty) v = (uint64_t)a << 63 | (uint64_t)(!bb) << 62 | (bb ? 0xffull : 0) << 54 | (uint64_t)cd << 52 | (uint64_t)f4 << 48;
            else v = (uint64_t)(a << 31 | (unsigned)(!bb) << 30 | (bb ? 0x1fu : 0) << 25 | cd << 23 | f4 << 19);
            mov_ri(e, RAX, v);
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        /* three same, floating point: 0 Q U 01110 E sz 1 Rm opcode 1 Rn Rd (E = bit 23). FADD FSUB FMUL, FCMEQ FCMGE FCMGT */
        if (!(nov & 0x80) && (i & 0x9f200400) == 0x0e200400 && (Q || !sz)) {
            unsigned E = BIT(i, 23), opc = B(i, 15, 11), pfx = sz ? 0x66 : 0;
            if (opc == 0x18 && !U) {                                 /* FMAXNM (E0) FMINNM (E1), no NaN in either input */
                /* where the inputs are equal (the zeros of both signs among them) the result is their bits ANDed (max:
                   +0 if either is +0) or ORed (min: -0 if either is -0); elsewhere maxpd / minpd */
                vld(e, 0, (int)rn); vld(e, 1, (int)rm);
                vop(e, 0x6f, 3, 0); sse_r(e, pfx, 0, 0xc2, 3, 1); b1(e, 3);   /* unordered(n, m) */
                sse_r(e, pfx, 0, 0x50, RAX, 3); alu_rr(e, 0x85, 0, RAX, RAX);
                int jn = jcc8(e, 5);
                vop(e, 0x6f, 2, 0); sse_r(e, pfx, 0, E ? 0x5d : 0x5f, 2, 1);  /* min / max */
                vop(e, 0x6f, 3, 0); sse_r(e, pfx, 0, 0xc2, 3, 1); b1(e, 0);   /* equal */
                vop(e, 0x6f, 4, 0); sse_r(e, pfx, 0, E ? 0x56 : 0x54, 4, 1);  /* or / and */
                sse_r(e, pfx, 0, 0x54, 4, 3);                                 /* where equal */
                sse_r(e, pfx, 0, 0x55, 3, 2);                                 /* andn: elsewhere */
                sse_r(e, pfx, 0, 0x56, 4, 3);
                if (!Q) vzhi(e, 4);
                vst(e, (int)rd, 4);
                slow_tail(e, m, A, jn);
                return K_TEMPLATE;
            }
            if (opc == 0x1a || (opc == 0x1b && U && !E)) {           /* FADD (U0 E0) FSUB (U0 E1) FMUL (U1 E0) */
                unsigned op = opc == 0x1b ? 0x59 : E ? 0x5c : 0x58;
                if (opc == 0x1a && U) {                               /* FADDP (E0; FABD E1): haddps / haddpd, n's pairs then m's */
                    if (E || !slot_has_sse41()) return -1;
                    vld(e, 2, (int)rn); vld(e, 1, (int)rm);
                    if (!Q) vop(e, 0x6c, 2, 1);                       /* .2S: n's two lanes, m's beside them */
                    sse_r(e, sz ? 0x66 : 0xf2, 0, 0x7c, 2, Q ? 1 : 2);
                    if (!Q) vzhi(e, 2);
                    int js = NANCHK(sz, 1);
                    vst(e, (int)rd, 2);
                    slow_tail(e, m, A, js);
                    return K_TEMPLATE;
                }
                vld(e, 2, (int)rn); vld(e, 1, (int)rm);
                sse_r(e, pfx, 0, op, 2, 1);
                if (!Q) vzhi(e, 2);
                int js = NANCHK(sz, 1);
                vst(e, (int)rd, 2);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            if (opc == 0x19 && !U && fma) {                         /* FMLA (E0) FMLS (E1): fused, as by element */
                vld(e, 2, (int)rd); vld(e, 0, (int)rn); vld(e, 1, (int)rm);
                vfma(e, E ? 0xbc : 0xb8, (int)sz, 2, 0, 1);          /* vfmadd231 / vfnmadd231 */
                if (!Q) vzhi(e, 2);
                int js = NANCHK(sz, 1);
                vst(e, (int)rd, 2);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            if (opc == 0x1f && U && !E) {                            /* FDIV */
                vld(e, 2, (int)rn); vld(e, 1, (int)rm);
                sse_r(e, pfx, 0, 0x5e, 2, 1);                        /* divpd / divps */
                if (!Q) vzhi(e, 2);
                int js = NANCHK(sz, 1);
                vst(e, (int)rd, 2);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            if (opc == 0x1c && !(E && !U)) {                         /* FCMEQ (U0 E0) FCMGE (U1 E0) FCMGT (U1 E1) */
                unsigned pred = !U ? 0 : E ? 1 : 2;                  /* eq; gt as m < n; ge as m <= n */
                if (!U) { vld(e, 0, (int)rn); vld(e, 1, (int)rm); } else { vld(e, 0, (int)rm); vld(e, 1, (int)rn); }
                sse_r(e, pfx, 0, 0xc2, 0, 1); b1(e, pred);           /* cmppd / cmpps */
                if (!Q) vzhi(e, 0);
                vst(e, (int)rd, 0);
                return K_TEMPLATE;
            }
        }
        /* FCMGT FCMGE FCMEQ FCMLE FCMLT against #0.0: 0 Q U 01110 1 sz 10000 011xx 10 Rn Rd (opcodes 01100 01101 01110) */
        if (!(nov & 0x100) && (i & 0x9fbe0c00) == 0x0ea00800 && (Q || !sz) && B(i, 16, 14) == 3 && B(i, 13, 12) != 3 && !(U && B(i, 13, 12) == 2)) {
            unsigned op2 = B(i, 13, 12), pfx = sz ? 0x66 : 0;
            /* gt: 0 < n, ge: 0 <= n, eq: n == 0, le: n <= 0, lt: n < 0 */
            unsigned pred = op2 == 0 ? (U ? 2 : 1) : op2 == 1 ? (U ? 2 : 0) : 1;
            int zero_first = op2 == 0;                               /* gt / ge compare 0 against n */
            sse_r(e, 0x66, 0, 0xef, 1, 1);                           /* pxor xmm1, xmm1: +0.0 */
            vld(e, 0, (int)rn);
            if (zero_first) { sse_r(e, pfx, 0, 0xc2, 1, 0); b1(e, pred); if (!Q) vzhi(e, 1); vst(e, (int)rd, 1); }
            else { sse_r(e, pfx, 0, 0xc2, 0, 1); b1(e, pred); if (!Q) vzhi(e, 0); vst(e, (int)rd, 0); }
            return K_TEMPLATE;
        }
        /* FADDP Dd, Vn.2D / Sd, Vn.2S: 0111 1110 0 sz 11000 01101 10 Rn Rd */
        if (!(nov & 0x200) && (i & 0xffbffc00) == 0x7e30d800) {
            unsigned pfx = sz ? 0xf2 : 0xf3;
            sse_m(e, pfx, 0x10, 2, mb(RBX, OFF_V(rn)));
            sse_m(e, pfx, 0x10, 1, mb(RBX, OFF_V(rn) + (sz ? 8 : 4)));
            sse_r(e, pfx, 0, 0x58, 2, 1);                            /* addsd / addss: the rest stays zero */
            int js = NANCHK(sz, 0);
            vst(e, (int)rd, 2);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        #undef NANCHK
    }
    /* MORE OF THE COMPOSITOR'S FORMS (12-02, backboardd's census after the floating-point templates: SXTL .2D 11%,
       CMLE / CMEQ #0 .2S 14%, UMAXP .2S 7%, UCVTF 6%, FCVTL 5%, ZIP1 / ZIP2 .2D 7%, MVN, FNEG, the element MOV) */
    if (!(nov & 2)) {
        int sse41 = slot_has_sse41();
        /* SXTL UXTL (SSHLL USHLL) .2D from .2S, and the 2 forms: pmovsxdq / pmovzxdq, then the shift */
        if (!(nov & 0x400) && (i & 0x9f80fc00) == 0x0f00a400 && B(i, 22, 21) == 1 && sse41) {
            unsigned sh = B(i, 20, 16);
            vld(e, 0, (int)rn);
            if (Q) vsh(e, 0x73, 3, 0, 8);
            vop38(e, U ? 0x35 : 0x25, 0, 0);
            if (sh) vsh(e, 0x73, 6, 0, sh);                         /* psllq */
            vst(e, (int)rd, 0);
            return K_TEMPLATE;
        }
        /* two-register miscellaneous, integer: CMGT CMGE #0 (01000), CMEQ CMLE #0 (01001), CMLT #0 (01010), MVN (00101 U1 size 0) */
        if ((i & 0x9f3e0c00) == 0x0e200800) {
            unsigned size = B(i, 23, 22), op = B(i, 16, 12);
            if (!(nov & 0x800) && (op == 0x08 || op == 0x09 || (op == 0x0a && !U)) && (Q || size < 3) && (size < 3 || slot_has_sse42())) {
                static const unsigned GT[3] = {0x64, 0x65, 0x66}, EQ[3] = {0x74, 0x75, 0x76};
                vld(e, 0, (int)rn); vop(e, 0xef, 1, 1);             /* xmm1 = 0 */
                #define GTQ(d, s) (size == 3 ? (b1(e, 0x66), b1(e, 0x0f), b1(e, 0x38), b1(e, 0x37), b1(e, 0xc0 | (d) << 3 | (s))) : vop(e, GT[size], d, s))
                #define EQQ(d, s) (size == 3 ? (b1(e, 0x66), b1(e, 0x0f), b1(e, 0x38), b1(e, 0x29), b1(e, 0xc0 | (d) << 3 | (s))) : vop(e, EQ[size], d, s))
                int res = 0;
                if (op == 0x08 && !U) GTQ(0, 1);                                    /* n > 0 */
                else if (op == 0x08) { GTQ(1, 0); vop(e, 0x76, 2, 2); vop(e, 0xef, 1, 2); res = 1; }   /* NOT(0 > n) */
                else if (op == 0x09 && !U) EQQ(0, 1);                               /* n == 0 */
                else if (op == 0x09) { GTQ(0, 1); vop(e, 0x76, 2, 2); vop(e, 0xef, 0, 2); }           /* NOT(n > 0) */
                else { GTQ(1, 0); res = 1; }                                        /* 0 > n */
                #undef GTQ
                #undef EQQ
                if (!Q) vzhi(e, res);
                vst(e, (int)rd, res);
                return K_TEMPLATE;
            }
            if (!(nov & 0x800) && op == 0x05 && U && size == 0) {   /* MVN (NOT) */
                vld(e, 0, (int)rn); vop(e, 0x76, 1, 1); vop(e, 0xef, 0, 1);
                if (!Q) vzhi(e, 0);
                vst(e, (int)rd, 0);
                return K_TEMPLATE;
            }
            /* FABS (U0) FNEG (U1) vector, opcode 01111 with size<1> set: the sign bits, as the interpreter's */
            if (!(nov & 0x1000) && op == 0x0f && BIT(i, 23) && (Q || !BIT(i, 22))) {
                unsigned dbl = BIT(i, 22);
                vld(e, 0, (int)rn); vop(e, 0x76, 1, 1); vsh(e, dbl ? 0x73 : 0x72, 6, 1, dbl ? 63 : 31);
                if (U) { vop(e, 0xef, 0, 1); if (!Q) vzhi(e, 0); vst(e, (int)rd, 0); }
                else { vop(e, 0xdf, 1, 0); if (!Q) vzhi(e, 1); vst(e, (int)rd, 1); }   /* pandn: n without the signs */
                return K_TEMPLATE;
            }
            /* FCVTL / FCVTL2: half to single (vcvtph2ps, F16C), single to double (cvtps2pd) */
            if (!(nov & 0x2000) && op == 0x17 && !U && !BIT(i, 23) && (BIT(i, 22) || slot_has_f16c())) {
                sse_m(e, 0xf3, 0x7e, 0, mb(RBX, OFF_V(rn) + (Q ? 8 : 0)));   /* movq: the half used */
                if (BIT(i, 22)) sse_r(e, 0, 0, 0x5a, 0, 0);                  /* cvtps2pd */
                else { b1(e, 0xc4); b1(e, 0xe2); b1(e, 0x79); b1(e, 0x13); b1(e, 0xc0); }   /* vcvtph2ps xmm0, xmm0 */
                /* a NaN to the helper: the architecture's NaN out of a conversion is not x86's */
                unsigned pd = BIT(i, 22) ? 0x66 : 0;
                vop(e, 0x6f, 3, 0); sse_r(e, pd, 0, 0xc2, 3, 0); b1(e, 3); sse_r(e, pd, 0, 0x50, RAX, 3);
                alu_rr(e, 0x85, 0, RAX, RAX);
                int jn = jcc8(e, 5);
                vst(e, (int)rd, 0);
                slow_tail(e, m, A, jn);
                return K_TEMPLATE;
            }
        }
        /* UMAXP UMINP SMAXP SMINP .2S / .4S (three same, opcodes 10100 10101): the evens against the odds */
        if (!(nov & 0x4000) && !BIT(i, 31) && B(i, 28, 24) == 0x0e && BIT(i, 21) && BIT(i, 10) && B(i, 23, 22) == 2 &&
            (B(i, 15, 11) == 0x14 || B(i, 15, 11) == 0x15) && sse41) {
            int mn = B(i, 15, 11) == 0x15;
            unsigned op = U ? (mn ? 0x3b : 0x3f) : (mn ? 0x39 : 0x3d);
            vld(e, 0, (int)rn); vld(e, 1, (int)rm);
            if (Q) { vop(e, 0x6f, 2, 0); sse_r(e, 0, 0, 0xc6, 0, 1); b1(e, 0x88); sse_r(e, 0, 0, 0xc6, 2, 1); b1(e, 0xdd); }
            else { vop(e, 0x6c, 0, 1); vop(e, 0x6f, 2, 0); sse_r(e, 0, 0, 0xc6, 0, 0); b1(e, 0x88); sse_r(e, 0, 0, 0xc6, 2, 2); b1(e, 0xdd); }
            vop38(e, op, 0, 2);
            if (!Q) vzhi(e, 0);
            vst(e, (int)rd, 0);
            return K_TEMPLATE;
        }
        /* ZIP1 ZIP2: 0 Q 0 01110 size 0 Rm 0 opc 10 Rn Rd, opc 011 / 111: the unpacks */
        if (!(nov & 0x8000) && (i & 0xbf208c00) == 0x0e000800 && (B(i, 14, 12) == 3 || B(i, 14, 12) == 7) && (Q || B(i, 23, 22) < 3)) {
            unsigned size = B(i, 23, 22), z2 = B(i, 14, 12) == 7;
            static const unsigned LO[4] = {0x60, 0x61, 0x62, 0x6c}, HI[4] = {0x68, 0x69, 0x6a, 0x6d};
            vld(e, 0, (int)rn); vld(e, 1, (int)rm);
            if (Q) vop(e, z2 ? HI[size] : LO[size], 0, 1);
            else { vop(e, LO[size], 0, 1); if (z2) vsh(e, 0x73, 3, 0, 8); vzhi(e, 0); }
            vst(e, (int)rd, 0);
            return K_TEMPLATE;
        }
        /* DUP (element) to a scalar, "MOV Dd, Vn.D[i]": 01011110000 imm5 000001 Rn Rd, the rest of Vd zero */
        if (!(nov & 0x10000) && (i & 0xffe0fc00) == 0x5e000400 && B(i, 20, 16) & 15) {
            unsigned imm5 = B(i, 20, 16), lg = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : 3, n = 1u << lg, idx = imm5 >> (lg + 1);
            load_n(e, RAX, mb(RBX, OFF_V(rn) + (int32_t)(idx * n)), n, 0, 1);
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        /* SCVTF UCVTF (scalar, integer in a vector register): 01 U 11110 0 sz 10000 11101 10 Rn Rd. A 32-bit source
           through a 64-bit conversion is exact; a 64-bit unsigned one with the top bit set goes to the helper */
        if (!(nov & 0x20000) && (i & 0xdfbffc00) == 0x5e21d800) {
            unsigned dbl = BIT(i, 22);
            load_n(e, RAX, mb(RBX, OFF_V(rn)), dbl ? 8 : 4, !U && !dbl, 1);   /* sign- or zero-extended to 64 bits */
            int jt = -1;
            if (dbl && U) { alu_rr(e, 0x85, 1, RAX, RAX); jt = jcc8(e, 8); }   /* js: >= 2^63 */
            vop(e, 0xef, 0, 0);
            sse_r(e, dbl ? 0xf2 : 0xf3, 1, 0x2a, 0, RAX);           /* cvtsi2sd / cvtsi2ss xmm0, rax */
            vst(e, (int)rd, 0);
            if (jt >= 0) slow_tail(e, m, A, jt);
            return K_TEMPLATE;
        }
    }
    if (nov & 4) return -1;
    /* THE SECOND 12-02 CENSUS (backboardd and the Music app over tab taps, after the first batch): FRECPE 17%, the
       FP -> integer conversions in vector registers 12%, FCVTN 11%, UZP1 9%, SCVTF vector 6%... of backboardd's;
       FCVTZS 6%, FMLA .4S, UCVTF, ADD Dd, TBL, CMEQ .2D, USHL .2D, CNT, UDOT of the Music app's */
    {
        int sse41 = slot_has_sse41();
        /* FRECPE single (.2S .4S, Sd): the interpreter's table (a64_est.c) for a normal input whose estimate is normal
           (biased exponent 1..252): the sign, 253 - the exponent, the table's byte for the top 8 fraction bits. Any
           other lane (zero, subnormal, too large, inf, NaN) sends the instruction to the helper before anything is
           written */
        if (((i & 0xbffffc00) == 0x0ea1d800 || (i & 0xfffffc00) == 0x5ea1d800) && sse41) {
            unsigned lanes = BIT(i, 28) ? 1 : Q ? 4 : 2;
            int js[4];
            vop(e, 0xef, XMM1, XMM1);                               /* the lanes not written stay zero */
            for (unsigned k = 0; k < lanes; k++) {
                op_m(e, 0, 0, 0, 0x8b, -1, RAX, mb(RBX, OFF_V(rn) + (int32_t)(4 * k)));
                mov_rr(e, 0, RDX, RAX); sh_ri(e, 5, 0, RDX, 23); op_r(e, 0, 0, 0x0f, 0xb6, RDX, RDX);   /* the exponent */
                op_m(e, 0, 0, 0, 0x8d, -1, RCX, mb(RDX, -1)); alu_ri(e, 7, 0, RCX, 251);
                js[k] = jcc32(e, 7);                                /* ja: not 1..252 */
                unary(e, 3, 0, RDX); alu_ri(e, 0, 0, RDX, 253); sh_ri(e, 4, 0, RDX, 23);
                mov_rr(e, 0, RCX, RAX); sh_ri(e, 5, 0, RCX, 15); op_r(e, 0, 0, 0x0f, 0xb6, RCX, RCX);   /* the table index */
                alu_ri(e, 4, 0, RAX, (int32_t)0x80000000); alu_rr(e, 0x09, 0, RAX, RDX);
                mov_ri(e, RDX, (uint64_t)(uintptr_t)A64_RECIP_TAB);
                M t = {RDX, RCX, 0, 0}; op_m(e, 0, 0, 0, 0x0f, 0xb6, RDX, t);   /* movzx edx, byte [rdx + rcx] */
                sh_ri(e, 4, 0, RDX, 15); alu_rr(e, 0x09, 0, RAX, RDX);
                b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, 0x22); b1(e, 0xc8); b1(e, k);   /* pinsrd xmm1, eax, k */
            }
            vst(e, (int)rd, XMM1);
            int jd = jcc8(e, -1);
            for (unsigned k = 0; k < lanes; k++) fix32(e, js[k]);
            emit_helper_call(e, m, A);
            fix8(e, jd);
            return K_TEMPLATE;
        }
        static const uint8_t RMODE[3] = {0, 1, 2};                  /* o2:o1 = N M P (Z: the truncating convert) */
        #define ROUND(op) (b1(e, 0x66), b1(e, 0x0f), b1(e, 0x3a), b1(e, op), b1(e, 0xc0), b1(e, RMODE[mode] | 8))   /* xmm0 */
        /* FCVTNS FCVTMS FCVTPS FCVTZS and the U forms, scalar in a vector register: 01 U 11110 o2 sz 10000 1101 o1 10,
           as the conversions to a general register; the result zero-extended into Vd */
        if ((i & 0xdf3fec00) == 0x5e21a800 && sse41) {
            unsigned dbl = BIT(i, 22), mode = BIT(i, 23) << 1 | BIT(i, 12);
            sse_m(e, dbl ? 0xf2 : 0xf3, 0x10, XMM0, mb(RBX, OFF_V(rn)));
            if (mode != 3) ROUND(dbl ? 0x0b : 0x0a);
            sse_r(e, dbl ? 0xf2 : 0xf3, 1, 0x2c, RAX, XMM0);
            int js = jcc8(e, cvt_unfit(e, (int)U, (int)dbl));
            if (!dbl) mov_rr(e, 0, RAX, RAX);
            v_set_gp(e, (int)rd, RAX);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        /* the same, vector, signed: .4S / .2S by roundps and cvttps2dq (its sentinel in any lane: the helper), .2D a
           lane at a time */
        if ((i & 0xbf3fec00) == 0x0e21a800 && (Q || !BIT(i, 22)) && sse41) {
            unsigned dbl = BIT(i, 22), mode = BIT(i, 23) << 1 | BIT(i, 12);
            if (!dbl) {
                vld(e, XMM0, (int)rn);
                if (!Q) vzhi(e, XMM0);
                if (mode != 3) ROUND(0x08);
                sse_r(e, 0xf3, 0, 0x5b, XMM0, XMM0);                /* cvttps2dq */
                mov_ri(e, RAX, 0x80000000u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0);
                vop(e, 0x76, XMM1, XMM0);                           /* pcmpeqd: the sentinel's lanes */
                sse_r(e, 0x66, 0, 0xd7, RAX, XMM1); alu_rr(e, 0x85, 0, RAX, RAX);   /* pmovmskb */
                int js = jcc8(e, 5);
                vst(e, (int)rd, XMM0);
                slow_tail(e, m, A, js);
                return K_TEMPLATE;
            }
            int js[2];
            for (int k = 0; k < 2; k++) {
                sse_m(e, 0xf2, 0x10, XMM0, mb(RBX, OFF_V(rn) + 8 * k));
                if (mode != 3) ROUND(0x0b);
                sse_r(e, 0xf2, 1, 0x2c, RAX, XMM0);
                js[k] = jcc8(e, cvt_unfit(e, 0, 1));
                sse_r(e, 0x66, 1, 0x6e, k ? XMM2 : XMM1, RAX);      /* movq */
            }
            vop(e, 0x6c, XMM1, XMM2);                               /* punpcklqdq */
            vst(e, (int)rd, XMM1);
            int jd = jcc8(e, -1);
            fix8(e, js[0]); fix8(e, js[1]);
            emit_helper_call(e, m, A);
            fix8(e, jd);
            return K_TEMPLATE;
        }
        #undef ROUND
        /* SCVTF (vector, integer): .4S / .2S by cvtdq2ps, .2D a lane at a time by cvtsi2sd (the interpreter's casts,
           in the MXCSR rounding) */
        if ((i & 0xbfbffc00) == 0x0e21d800 && (Q || !BIT(i, 22))) {
            if (!BIT(i, 22)) { vld(e, XMM0, (int)rn); sse_r(e, 0, 0, 0x5b, XMM0, XMM0); if (!Q) vzhi(e, XMM0); vst(e, (int)rd, XMM0); }
            else {
                for (int k = 0; k < 2; k++) { ld64(e, RAX, mb(RBX, OFF_V(rn) + 8 * k)); sse_r(e, 0xf2, 1, 0x2a, k ? XMM2 : XMM1, RAX); }
                vop(e, 0x14, XMM1, XMM2);                           /* unpcklpd */
                vst(e, (int)rd, XMM1);
            }
            return K_TEMPLATE;
        }
        /* FCVTN / FCVTN2: 0 Q 0 01110 0 sz 10000 10110 10 Rn Rd. Doubles to singles by cvtpd2ps, singles to halves by
           F16C's vcvtps2ph (both in the MXCSR rounding, as the interpreter's casts); a NaN in any lane goes to the
           helper. The 2 form writes the top half and keeps the bottom */
        if ((i & 0xbfbffc00) == 0x0e216800 && (BIT(i, 22) || slot_has_f16c())) {
            unsigned dbl = BIT(i, 22);
            vld(e, XMM0, (int)rn);
            vop(e, 0x6f, 3, 0); sse_r(e, dbl ? 0x66 : 0, 0, 0xc2, 3, 0); b1(e, 3);   /* unordered with itself */
            sse_r(e, dbl ? 0x66 : 0, 0, 0x50, RAX, 3); alu_rr(e, 0x85, 0, RAX, RAX);
            int js = jcc8(e, 5);
            if (dbl) sse_r(e, 0x66, 0, 0x5a, XMM1, XMM0);           /* cvtpd2ps: the top half zero */
            else { b1(e, 0xc4); b1(e, 0xe3); b1(e, 0x79); b1(e, 0x1d); b1(e, 0xc1); b1(e, 4); }   /* vcvtps2ph xmm1, xmm0 */
            if (Q) { vld(e, XMM2, (int)rd); vop(e, 0x6c, XMM2, XMM1); vst(e, (int)rd, XMM2); }
            else vst(e, (int)rd, XMM1);
            slow_tail(e, m, A, js);
            return K_TEMPLATE;
        }
        /* UZP1 / UZP2: 0 Q 001110 size 0 Rm 0 op 0110 Rn Rd, the even (odd) elements of n, then of m. The 64-bit forms
           join n's and m's low halves first and take the low half of the same. Bytes by a mask (a shift) and packuswb,
           halfwords sign-extended (shifted) and packssdw (neither can saturate then), words by shufps, .2D unpacks */
        if ((i & 0xbf20bc00) == 0x0e001800 && (Q || B(i, 23, 22) != 3)) {
            unsigned size = B(i, 23, 22), odd = BIT(i, 14);
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            if (!Q) { vop(e, 0x6c, XMM0, XMM1); vop(e, 0x6f, XMM1, XMM0); }
            if (size == 0) {
                if (odd) { vsh(e, 0x71, 2, XMM0, 8); vsh(e, 0x71, 2, XMM1, 8); }
                else { vop(e, 0x75, XMM2, XMM2); vsh(e, 0x71, 2, XMM2, 8); vop(e, 0xdb, XMM0, XMM2); vop(e, 0xdb, XMM1, XMM2); }
                vop(e, 0x67, XMM0, XMM1);                           /* packuswb */
            } else if (size == 1) {
                if (!odd) { vsh(e, 0x72, 6, XMM0, 16); vsh(e, 0x72, 6, XMM1, 16); }
                vsh(e, 0x72, 4, XMM0, 16); vsh(e, 0x72, 4, XMM1, 16);
                vop(e, 0x6b, XMM0, XMM1);                           /* packssdw */
            } else if (size == 2) { sse_r(e, 0, 0, 0xc6, XMM0, XMM1); b1(e, odd ? 0xdd : 0x88); }   /* shufps */
            else vop(e, odd ? 0x6d : 0x6c, XMM0, XMM1);             /* punpckhqdq / punpcklqdq */
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* TBL TBX, 1 to 4 table registers (wrapping at v31): 0 Q 001110 000 Rm 0 len op 00 Rn Rd. A pshufb per table
           register on the index less 16k, each index outside that register's 16 pushed to bit 7 (a saturating add of
           0x70: one 16 to 0x7f too big, or one below 16k wrapped past 0xcf) so its byte comes out zero; the lookups
           or'd. TBX keeps Rd's byte where the index is past the whole table (the unsigned minimum with 16n - 1 is not
           the index). 12-03 playback census: TBX .16B over four registers 13% (image decoding) */
        if ((i & 0xbfe08c00) == 0x0e000000 && sse41) {
            unsigned len = B(i, 14, 13), tbx = BIT(i, 12);
            vld(e, XMM1, (int)rm);
            mov_ri(e, RAX, 0x70707070u); sse_r(e, 0x66, 0, 0x6e, XMM2, RAX); vop(e, 0x70, XMM2, XMM2); b1(e, 0);
            if (len) { mov_ri(e, RAX, 0x10101010u); sse_r(e, 0x66, 0, 0x6e, XMM3, RAX); vop(e, 0x70, XMM3, XMM3); b1(e, 0); }
            vop(e, 0xef, 4, 4);
            for (unsigned k = 0; k <= len; k++) {
                vld(e, XMM0, (int)((rn + k) & 31));
                vop(e, 0x6f, 5, XMM1); vop(e, 0xdc, 5, XMM2);       /* paddusb */
                vop38(e, 0x00, XMM0, 5);                            /* pshufb */
                vop(e, 0xeb, 4, XMM0);
                if (k < len) vop(e, 0xf8, XMM1, XMM3);              /* psubb: the next register's indices */
            }
            if (tbx) {
                vld(e, XMM1, (int)rm);
                mov_ri(e, RAX, (16u * (len + 1) - 1) * 0x01010101u); sse_r(e, 0x66, 0, 0x6e, XMM2, RAX); vop(e, 0x70, XMM2, XMM2); b1(e, 0);
                vop(e, 0x6f, XMM3, XMM1); vop(e, 0xda, XMM3, XMM2); vop(e, 0x74, XMM3, XMM1);   /* pminub, pcmpeqb: in the table */
                vld(e, XMM0, (int)rd); vop(e, 0xdf, XMM3, XMM0); vop(e, 0xeb, 4, XMM3);         /* Rd's bytes elsewhere */
            }
            if (!Q) vzhi(e, 4);
            vst(e, (int)rd, 4);
            return K_TEMPLATE;
        }
        /* CNT .8B / .16B: each byte's two nibbles through a pshufb table of their bit counts */
        if ((i & 0xbffffc00) == 0x0e205800 && sse41) {
            vld(e, XMM0, (int)rn);
            mov_ri(e, RAX, 0x0302020102010100ull); sse_r(e, 0x66, 1, 0x6e, XMM2, RAX);
            mov_ri(e, RAX, 0x0403030203020201ull); sse_r(e, 0x66, 1, 0x6e, XMM3, RAX); vop(e, 0x6c, XMM2, XMM3);
            mov_ri(e, RAX, 0x0f0f0f0fu); sse_r(e, 0x66, 0, 0x6e, XMM3, RAX); vop(e, 0x70, XMM3, XMM3); b1(e, 0);
            vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x71, 2, XMM1, 4);
            vop(e, 0xdb, XMM0, XMM3); vop(e, 0xdb, XMM1, XMM3);
            vop(e, 0x6f, 4, XMM2); vop38(e, 0x00, 4, XMM0); vop38(e, 0x00, XMM2, XMM1);
            vop(e, 0xfc, XMM2, 4);                                  /* paddb */
            if (!Q) vzhi(e, XMM2);
            vst(e, (int)rd, XMM2);
            return K_TEMPLATE;
        }
        /* ABS (pabsb / w / d) and NEG (0 - n), two-register miscellaneous opcode 01011 */
        if ((i & 0x9f3ffc00) == 0x0e20b800 && (BIT(i, 29) ? (Q || B(i, 23, 22) != 3) : B(i, 23, 22) <= 2 && sse41)) {
            unsigned size = B(i, 23, 22);
            vld(e, XMM1, (int)rn);
            if (!U) vop38(e, 0x1c + size, XMM0, XMM1);
            else { static const unsigned SB[4] = {0xf8, 0xf9, 0xfa, 0xfb}; vop(e, 0xef, XMM0, XMM0); vop(e, SB[size], XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* UDOT / SDOT (vector): 0 Q U 01110 10 0 Rm 1001 01 Rn Rd. The bytes widened to halfwords, pmaddwd's pairs,
           then phaddd's pairs of those: each lane's four products, added to d */
        if ((i & 0x9fe0fc00) == 0x0e809400 && sse41) {
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            vop(e, 0x6f, XMM2, XMM0); vop(e, 0x6f, 3, XMM1);
            if (U) { vop(e, 0xef, 5, 5); vop(e, 0x60, XMM0, 5); vop(e, 0x68, XMM2, 5); vop(e, 0x60, XMM1, 5); vop(e, 0x68, 3, 5); }
            else {
                vop(e, 0x60, XMM0, XMM0); vop(e, 0x68, XMM2, XMM2); vop(e, 0x60, XMM1, XMM1); vop(e, 0x68, 3, 3);
                vsh(e, 0x71, 4, XMM0, 8); vsh(e, 0x71, 4, XMM2, 8); vsh(e, 0x71, 4, XMM1, 8); vsh(e, 0x71, 4, 3, 8);
            }
            vop(e, 0xf5, XMM0, XMM1); vop(e, 0xf5, XMM2, 3);        /* pmaddwd */
            vop38(e, 0x02, XMM0, XMM2);                             /* phaddd */
            vld(e, 4, (int)rd); vop(e, 0xfe, 4, XMM0);
            if (!Q) vzhi(e, 4);
            vst(e, (int)rd, 4);
            return K_TEMPLATE;
        }
        /* ADD / SUB Dd, Dn, Dm */
        if ((i & 0xdfe0fc00) == 0x5ee08400) {
            ld64(e, RAX, mb(RBX, OFF_V(rn)));
            op_m(e, 0, 1, 0, U ? 0x2b : 0x03, -1, RAX, mb(RBX, OFF_V(rm)));
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        /* THE 12-03 PLAYBACK CENSUS (the Music app playing a 24/96 FLAC, after LD1 / ST1): FADDP .4S 25%, FRINTA 13%,
           SQRDMULH .8H by element 13%, TRN1 / TRN2 17%, SMLAL .4S 10%, the rounding and narrowing shifts 10% */

        /* SQRDMULH SQDMULH .4H / .8H, vector (three same, 10110) and by element (1101 / 1100: the index H:L:M, Vm in
           v0..v15). Rounding: pmulhrsw is (ab + 2^14) >> 15, which is SQRDMULH's (2ab + 2^15) >> 16. Without: the
           product's high half doubled and the low half's top bit in. Either comes out 0x8000 only for -1 x -1, which
           saturates to 0x7fff (no FPSR.QC, as the interpreter) */
        if (((i & 0x9fe0fc00) == 0x0e60b400 || (i & 0xbfc0e400) == 0x0f40c000) && sse41) {
            int idx = BIT(i, 28) == 0 && B(i, 27, 24) == 0xf, R = idx ? (int)BIT(i, 12) : (int)U;
            if (idx) {
                unsigned el = BIT(i, 11) << 2 | BIT(i, 21) << 1 | BIT(i, 20);
                load_n(e, RAX, mb(RBX, OFF_V(B(i, 19, 16)) + (int32_t)(2 * el)), 2, 0, 1);
                vbcast(e, 2); vop(e, 0x6f, XMM1, XMM0);
            } else vld(e, XMM1, (int)rm);
            vld(e, XMM0, (int)rn);
            if (R) vop38(e, 0x0b, XMM0, XMM1);                     /* pmulhrsw */
            else { vop(e, 0x6f, XMM2, XMM0); vop(e, 0xd5, XMM2, XMM1); vop(e, 0xe5, XMM0, XMM1);   /* pmullw, pmulhw */
                   vsh(e, 0x71, 6, XMM0, 1); vsh(e, 0x71, 2, XMM2, 15); vop(e, 0xeb, XMM0, XMM2); }
            vop(e, 0x75, XMM2, XMM2); vsh(e, 0x71, 6, XMM2, 15);   /* 0x8000 in each lane */
            vop(e, 0x75, XMM2, XMM0); vop(e, 0xef, XMM0, XMM2);    /* where equal: 0x7fff */
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* SMLAL UMLAL SMLSL UMLSL SMULL UMULL, and the 2 forms (from the top halves): three different, 0 Q U 01110 size 1
           Rm opcode 00 Rn Rd, opcodes 1000 1010 1100; and by element (0 Q U 01111 size L M Rm opcode H 0 Rn Rd, opcodes
           0010 0110 1010, halfwords and words: the element broadcast first). Bytes by pmovsx / pmovzx and pmullw (the
           16-bit product is exact), halfwords by pmullw and pmulhw / pmulhuw interleaved, words by pmuldq / pmuludq of
           the even lanes. 12-03 playback census: SMLAL / SMLAL2 .4S by element 13% */
        unsigned op4 = B(i, 15, 12);
        int wvec = (i & 0x9f200c00) == 0x0e200000 && B(i, 23, 22) <= 2 && (op4 == 8 || op4 == 10 || op4 == 12);
        int wel = (i & 0x9f000400) == 0x0f000000 && (B(i, 23, 22) == 1 || B(i, 23, 22) == 2) && (op4 == 2 || op4 == 6 || op4 == 10);
        if ((wvec || wel) && sse41) {
            unsigned size = B(i, 23, 22), op = wvec ? op4 : op4 == 2 ? 8 : op4 == 6 ? 10 : 12;
            static const unsigned ADD[3] = {0xfd, 0xfe, 0xd4}, SUB[3] = {0xf9, 0xfa, 0xfb};
            if (wel) {
                unsigned n = 2u << (size - 1), el = size == 1 ? BIT(i, 11) << 2 | BIT(i, 21) << 1 | BIT(i, 20) : BIT(i, 11) << 1 | BIT(i, 21);
                unsigned vm = size == 1 ? B(i, 19, 16) : B(i, 20, 16);
                load_n(e, RAX, mb(RBX, OFF_V(vm) + (int32_t)(n * el)), n, 0, 1);
                vbcast(e, n); vop(e, 0x6f, XMM1, XMM0);
                vld(e, XMM0, (int)rn);
            } else { vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm); }
            if (Q) { vsh(e, 0x73, 3, XMM0, 8); vsh(e, 0x73, 3, XMM1, 8); }   /* psrldq 8: the top halves down */
            if (size == 0) { vop38(e, U ? 0x30 : 0x20, XMM0, XMM0); vop38(e, U ? 0x30 : 0x20, XMM1, XMM1); vop(e, 0xd5, XMM0, XMM1); }
            else if (size == 1) { vop(e, 0x6f, XMM2, XMM0); vop(e, 0xd5, XMM2, XMM1); vop(e, U ? 0xe4 : 0xe5, XMM0, XMM1);
                                  vop(e, 0x61, XMM2, XMM0); vop(e, 0x6f, XMM0, XMM2); }   /* punpcklwd: lo, hi */
            else { vop(e, 0x70, XMM0, XMM0); b1(e, 0x50); vop(e, 0x70, XMM1, XMM1); b1(e, 0x50);   /* pshufd: 0 0 1 1 */
                   if (U) vop(e, 0xf4, XMM0, XMM1); else vop38(e, 0x28, XMM0, XMM1); }
            if (op != 12) { vld(e, XMM1, (int)rd); vop(e, op == 8 ? ADD[size] : SUB[size], XMM1, XMM0); vst(e, (int)rd, XMM1); }
            else vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* SADDL UADDL SADDW UADDW SSUBL USUBL SSUBW USUBW, and the 2 forms: three different, opcodes 0000 to 0011 (bit 0
           the wide n, bit 1 subtract). m's half (n's too for the L forms) widened by pmovsx / pmovzx, then added or
           subtracted at the wide size. 12-03 playback census: UADDW .8H 9%, SADDW USUBW2 UADDL 4% */
        if ((i & 0x9f200c00) == 0x0e200000 && B(i, 23, 22) <= 2 && op4 <= 3 && sse41) {
            unsigned size = B(i, 23, 22), ext = (size == 0 ? 0x20 : size == 1 ? 0x23 : 0x25) + (U ? 0x10 : 0);
            static const unsigned ADD[3] = {0xfd, 0xfe, 0xd4}, SUB[3] = {0xf9, 0xfa, 0xfb};
            vld(e, XMM1, (int)rm);
            if (Q) vsh(e, 0x73, 3, XMM1, 8);
            vop38(e, ext, XMM1, XMM1);
            vld(e, XMM0, (int)rn);
            if (!(op4 & 1)) { if (Q) vsh(e, 0x73, 3, XMM0, 8); vop38(e, ext, XMM0, XMM0); }
            vop(e, op4 & 2 ? SUB[size] : ADD[size], XMM0, XMM1);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* ADDHN RADDHN (0100) SUBHN RSUBHN (0110), and the 2 forms: the wide sum's (difference's) top half, the R forms
           rounded first (half the narrow unit added), narrowed by the packs (they cannot saturate a top half) */
        if ((i & 0x9f200c00) == 0x0e200000 && B(i, 23, 22) <= 2 && (op4 == 4 || op4 == 6) && sse41) {
            unsigned size = B(i, 23, 22), es = 8u << size;
            static const unsigned ADD[3] = {0xfd, 0xfe, 0xd4}, SUB[3] = {0xf9, 0xfa, 0xfb}, SR[3] = {0x71, 0x72, 0x73};
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            vop(e, op4 == 6 ? SUB[size] : ADD[size], XMM0, XMM1);
            if (U) { vop(e, 0x76, XMM2, XMM2); vsh(e, SR[size], 2, XMM2, 2 * es - 1); vsh(e, SR[size], 6, XMM2, es - 1); vop(e, ADD[size], XMM0, XMM2); }
            vsh(e, SR[size], 2, XMM0, es);
            if (size == 0) vop(e, 0x67, XMM0, XMM0); else if (size == 1) vop38(e, 0x2b, XMM0, XMM0); else { vop(e, 0x70, XMM0, XMM0); b1(e, 0x08); }
            if (!Q) { vzhi(e, XMM0); vst(e, (int)rd, XMM0); }
            else { vld(e, XMM1, (int)rd); vop(e, 0x6c, XMM1, XMM0); vst(e, (int)rd, XMM1); }
            return K_TEMPLATE;
        }
        /* ADDP Dd, Vn.2D: the two doublewords added in a general register */
        if ((i & 0xfffffc00) == 0x5ef1b800) {
            ld64(e, RAX, mb(RBX, OFF_V(rn)));
            op_m(e, 0, 1, 0, 0x03, -1, RAX, mb(RBX, OFF_V(rn) + 8));
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        /* PMULL PMULL2 .1Q (three different 1110, size 11): pclmulqdq of the low (high) doublewords */
        if ((i & 0xbfe0fc00) == 0x0ee0e000 && slot_has_pclmul()) {
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, 0x44); b1(e, 0xc1); b1(e, Q ? 0x11 : 0x00);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* TRN1 TRN2: 0 Q 001110 size 0 Rm 0 op 1010 Rn Rd. Within each pair of lanes, TRN1 is n's even lane and m's
           even one shifted over it, TRN2 n's odd one shifted down and m's odd one; .2D the unpacks */
        if ((i & 0xbf20bc00) == 0x0e002800 && (Q || B(i, 23, 22) != 3)) {
            unsigned size = B(i, 23, 22), t2 = BIT(i, 14), es = 8u << size;
            static const unsigned SH[3] = {0x71, 0x72, 0x73};
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            if (size == 3) vop(e, t2 ? 0x6d : 0x6c, XMM0, XMM1);
            else {
                vop(e, 0x76, XMM2, XMM2);                           /* all ones, then the low (TRN1) or high (TRN2) halves */
                if (!t2) { vsh(e, SH[size], 6, XMM1, es); vsh(e, SH[size], 2, XMM2, es); vop(e, 0xdb, XMM0, XMM2); }
                else { vsh(e, SH[size], 2, XMM0, es); vsh(e, SH[size], 6, XMM2, es); vop(e, 0xdb, XMM1, XMM2); }
                vop(e, 0xeb, XMM0, XMM1);
            }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
    }
    /* ADDP (vector, integer): 0 Q 0 01110 size 1 Rm 10111 1 Rn Rd: n's pairs, then m's (phaddw / phaddd; .2D by the
       unpacks). 12-02 census: 5% of backboardd's helper calls */
    if ((i & 0xbf20fc00) == 0x0e20bc00 && B(i, 23, 22) && (Q || B(i, 23, 22) < 3) && slot_has_sse41()) {
        unsigned size = B(i, 23, 22);
        vld(e, 0, (int)rn); vld(e, 1, (int)rm);
        if (size == 3) { vop(e, 0x6f, 2, 0); vop(e, 0x6c, 2, 1); vop(e, 0x6d, 0, 1); vop(e, 0xd4, 0, 2); }   /* [n0 m0] + [n1 m1] */
        else {
            if (!Q) vop(e, 0x6c, 0, 1);                               /* punpcklqdq: n's low half, m's beside it */
            vop38(e, size == 1 ? 0x01 : 0x02, 0, Q ? 1 : 0);          /* phaddw / phaddd */
            if (!Q) vzhi(e, 0);
        }
        vst(e, (int)rd, 0);
        return K_TEMPLATE;
    }
    /* EXT: 0 Q 101110 000 Rm 0 imm4 0 Rn Rd, bytes imm.. of m:n (palignr; the 64-bit form by an unpack and a shift) */
    if ((i & 0xbfe08400) == 0x2e000000 && (Q || !BIT(i, 14)) && slot_has_sse41()) {
        unsigned imm = B(i, 14, 11);
        vld(e, 0, (int)rn); vld(e, 1, (int)rm);
        if (Q) { b1(e, 0x66); b1(e, 0x0f); b1(e, 0x3a); b1(e, 0x0f); b1(e, 0xc8); b1(e, imm); vst(e, (int)rd, 1); }   /* palignr xmm1, xmm0 */
        else { vop(e, 0x6c, 0, 1); vsh(e, 0x73, 3, 0, imm); vzhi(e, 0); vst(e, (int)rd, 0); }                       /* psrldq */
        return K_TEMPLATE;
    }
    /* BSL BIT BIF: 0 Q 1 01110 size(01 10 11) 1 Rm 00011 1 Rn Rd, by xor and and: BSL d = m ^ ((n ^ m) & d),
       BIT d = d ^ ((n ^ d) & m), BIF d = d ^ ((n ^ d) & ~m) */
    if ((i & 0xbf20fc00) == 0x2e201c00 && B(i, 23, 22)) {
        unsigned size = B(i, 23, 22);
        if (size == 1) { vld(e, 0, (int)rn); vld(e, 1, (int)rm); vop(e, 0xef, 0, 1); vopm(e, 0xdb, 0, (int)rd); vop(e, 0xef, 0, 1); }
        else {
            vld(e, 0, (int)rn); vld(e, 1, (int)rd); vop(e, 0xef, 0, 1); vld(e, 2, (int)rm);
            if (size == 2) vop(e, 0xdb, 0, 2); else { vop(e, 0xdf, 2, 0); vop(e, 0x6f, 0, 2); }   /* pand / pandn */
            vop(e, 0xef, 0, 1);
        }
        if (!Q) vzhi(e, 0);
        vst(e, (int)rd, 0);
        return K_TEMPLATE;
    }
    /* CMGT .2D (signed 64-bit): pcmpgtq, SSE4.2 */
    if ((i & 0xffe0fc00) == 0x4ee03400 && slot_has_sse42()) {
        vld(e, 0, (int)rn); vld(e, 1, (int)rm);
        b1(e, 0x66); b1(e, 0x0f); b1(e, 0x38); b1(e, 0x37); b1(e, 0xc1);   /* pcmpgtq xmm0, xmm1 */
        vst(e, (int)rd, 0);
        return K_TEMPLATE;
    }
    /* Advanced SIMD copy: 0 Q op 01110000 imm5 0 imm4 1 Rn Rd */
    if ((i & 0x9fe08400) == 0x0e000400) {
        unsigned imm5 = B(i, 20, 16), imm4 = B(i, 14, 11), op = BIT(i, 29), lg = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : 4;
        if (lg > 3) return -1;
        unsigned n = 1u << lg, idx = imm5 >> (lg + 1);
        int32_t lane = OFF_V(rn) + (int32_t)(idx * n);
        if (op) {                                                   /* INS (element): Vd.T[idx] = Vn.T[imm4 >> lg] */
            if (!Q) return -1;
            load_n(e, RAX, mb(RBX, OFF_V(rn) + (int32_t)((imm4 >> lg) * n)), n, 0, 1);
            store_n(e, mb(RBX, OFF_V(rd) + (int32_t)(idx * n)), RAX, n);
            return K_TEMPLATE;
        }
        if (imm4 == 7) {                                            /* UMOV: Q goes with the D lane only */
            if ((n == 8) != (Q == 1)) return -1;
            load_n(e, RAX, mb(RBX, lane), n, 0, 1);
            ZXD = n < 8; gst(e, (int)rd, RAX, n == 8, 0);
            return K_TEMPLATE;
        }
        if (imm4 == 3) {                                            /* INS (general): Vd.T[idx] = Rn */
            if (!Q) return -1;
            gld(e, RAX, (int)rn, 0);
            store_n(e, mb(RBX, OFF_V(rd) + (int32_t)(idx * n)), RAX, n);
            return K_TEMPLATE;
        }
        if (imm4 == 5) {                                            /* SMOV: sign-extended to W (Q 0) or X (Q 1); .S only to X */
            if (n == 8 || (n == 4 && !Q)) return -1;
            load_n(e, RAX, mb(RBX, lane), n, 1, (int)Q);
            gst(e, (int)rd, RAX, (int)Q, 0);
            return K_TEMPLATE;
        }
        if (imm4 == 0 || imm4 == 1) {                               /* DUP (element) / DUP (general) */
            if (n == 8 && !Q) return -1;
            if (imm4 == 0) load_n(e, RAX, mb(RBX, lane), n, 0, 1);
            else gld(e, RAX, (int)rn, 0);
            if (imm4 == 1 && n < 4) op_r(e, 0, 0, 0x0f, n == 1 ? 0xb6 : 0xb7, RAX, RAX);   /* movzx: the low lane bits only */
            vbcast(e, n);
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        return -1;
    }
    /* Advanced SIMD two-register miscellaneous: 0 Q U 01110 size 10000 opcode 10 Rn Rd */
    if ((i & 0x9f3e0c00) == 0x0e200800) {
        unsigned size = B(i, 23, 22), opc = B(i, 16, 12);
        if (opc == 0x00 && (U ? size <= 1 : size <= 2) && (size || slot_has_sse41())) {   /* REV64 (U0) REV32 (U1) */
            vld(e, XMM0, (int)rn);
            if (size == 2) { vop(e, 0x70, XMM0, XMM0); b1(e, 0xb1); }                      /* pshufd: the words of each doubleword */
            else if (size == 1) { sse_r(e, 0xf2, 0, 0x70, XMM0, XMM0); b1(e, U ? 0xb1 : 0x1b); sse_r(e, 0xf3, 0, 0x70, XMM0, XMM0); b1(e, U ? 0xb1 : 0x1b); }   /* pshuflw, pshufhw */
            else {                                                  /* pshufb */
                mov_ri(e, RAX, U ? 0x0405060700010203ull : 0x0001020304050607ull); sse_r(e, 0x66, 1, 0x6e, XMM1, RAX);
                mov_ri(e, RAX, U ? 0x0c0d0e0f08090a0bull : 0x08090a0b0c0d0e0full); sse_r(e, 0x66, 1, 0x6e, XMM2, RAX);
                vop(e, 0x6c, XMM1, XMM2); vop38(e, 0x00, XMM0, XMM1);
            }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* SADDLP UADDLP (00010), SADALP UADALP (00110: added to Rd), bytes and halfwords: pmaddubsw with ones (the
           unsigned operand first), pmaddwd with ones, or the unsigned halfwords' two halves added. 12-03 playback
           census: UADDLP .8H 6% */
        if ((opc == 0x02 || opc == 0x06) && (size <= 1 || (size == 2 && U)) && slot_has_sse41()) {
            vld(e, XMM0, (int)rn);
            if (size == 2) { vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x73, 2, XMM1, 32); vop(e, 0x76, XMM2, XMM2); vsh(e, 0x73, 2, XMM2, 32);
                             vop(e, 0xdb, XMM0, XMM2); vop(e, 0xd4, XMM0, XMM1); }   /* UADDLP .2D: the low and high words added */
            else if (size == 0) {
                mov_ri(e, RAX, 0x01010101u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0);
                if (U) vop38(e, 0x04, XMM0, XMM1); else { vop38(e, 0x04, XMM1, XMM0); vop(e, 0x6f, XMM0, XMM1); }
            } else if (!U) { mov_ri(e, RAX, 0x00010001u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0); vop(e, 0xf5, XMM0, XMM1); }
            else { vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x72, 2, XMM1, 16); vsh(e, 0x72, 6, XMM0, 16); vsh(e, 0x72, 2, XMM0, 16); vop(e, 0xfe, XMM0, XMM1); }
            if (opc == 0x06) { vld(e, XMM1, (int)rd); vop(e, size == 2 ? 0xd4 : size ? 0xfe : 0xfd, XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if (!U && opc == 0x01 && size == 0) {                       /* REV16 .8B/.16B: swap the bytes of each halfword */
            vld(e, XMM0, (int)rn); vop(e, 0x6f, XMM1, XMM0);        /* movdqa xmm1, xmm0 */
            vsh(e, 0x71, 6, XMM0, 8); vsh(e, 0x71, 2, XMM1, 8); vop(e, 0xeb, XMM0, XMM1);
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* XTN / SQXTUN (opcode 10010) and SQXTN / UQXTN (10100), and their 2 forms. The interpreter keeps no FPSR.QC for
              integer saturation, so a template only has to saturate the same way: SSE's packs are exactly SQXTUN (packus,
              signed in) and SQXTN (packss); UQXTN clamps to the narrow maximum first (pminuw / pminud), then packs. */
        int sat = (opc == 0x12 && U) || opc == 0x14, sse41 = slot_has_sse41();
        if ((opc == 0x12 || opc == 0x14) && (sat ? size <= 1 && (size == 0 || sse41) && (opc != 0x14 || !U || sse41) : size <= 2)) {
            vld(e, XMM0, (int)rn);
            if (!sat) {
                if (size == 0) { vop(e, 0x75, XMM1, XMM1); vsh(e, 0x71, 2, XMM1, 8); vop(e, 0xdb, XMM0, XMM1); vop(e, 0x67, XMM0, XMM0); }
                else if (size == 1) { vsh(e, 0x72, 6, XMM0, 16); vsh(e, 0x72, 4, XMM0, 16); vop(e, 0x6b, XMM0, XMM0); }   /* the low 16 sign-extended, so packssdw cannot saturate */
                else { vop(e, 0x70, XMM0, XMM0); b1(e, 0x08); }     /* pshufd: dwords 0 and 2 */
            } else if (opc == 0x12 || !U) {                         /* SQXTUN: packuswb / packusdw; SQXTN: packsswb / packssdw */
                if (opc == 0x12) { if (size == 0) vop(e, 0x67, XMM0, XMM0); else vop38(e, 0x2b, XMM0, XMM0); }
                else vop(e, size == 0 ? 0x63 : 0x6b, XMM0, XMM0);
            } else {                                                /* UQXTN: min with 0x00ff / 0x0000ffff, then the unsigned pack */
                vop(e, size == 0 ? 0x75 : 0x76, XMM1, XMM1); vsh(e, size == 0 ? 0x71 : 0x72, 2, XMM1, size == 0 ? 8 : 16);
                vop38(e, size == 0 ? 0x3a : 0x3b, XMM0, XMM1);
                if (size == 0) vop(e, 0x67, XMM0, XMM0); else vop38(e, 0x2b, XMM0, XMM0);
            }
            if (!Q) { vzhi(e, XMM0); vst(e, (int)rd, XMM0); }
            else { vld(e, XMM1, (int)rd); vop(e, 0x6c, XMM1, XMM0); vst(e, (int)rd, XMM1); }   /* XTN2: the top half, the bottom kept */
            return K_TEMPLATE;
        }
        return -1;
    }
    /* SHL SSHR USHR Dd, Dn, #sh (scalar shift by immediate, immh 1xxx): the shift in a general register */
    if ((i & 0xffc0fc00) == 0x5f405400 || (i & 0xdfc0fc00) == 0x5f400400) {
        unsigned ihb = B(i, 22, 16);
        ld64(e, RAX, mb(RBX, OFF_V(rn)));
        if (B(i, 15, 11) == 0x0a) sh_ri(e, 4, 1, RAX, ihb - 64);
        else if (U) { if (ihb == 64) alu_rr(e, 0x31, 0, RAX, RAX); else sh_ri(e, 5, 1, RAX, 128 - ihb); }
        else sh_ri(e, 7, 1, RAX, ihb == 64 ? 63 : 128 - ihb);
        v_set_gp(e, (int)rd, RAX);
        return K_TEMPLATE;
    }
    /* Advanced SIMD shift by immediate: 0 Q U 011110 immh immb opcode 1 Rn Rd (immh 0 is the modified-immediate group) */
    if ((i & 0x9f800400) == 0x0f000400 && B(i, 22, 19)) {
        unsigned immh = B(i, 22, 19), ihb = B(i, 22, 16), opc = B(i, 15, 11);
        unsigned lg = immh & 8 ? 3 : immh & 4 ? 2 : immh & 2 ? 1 : 0, es = 8u << lg;
        if (opc == 0x00 || opc == 0x02) {                           /* SSHR USHR SSRA USRA */
            unsigned sh = 2 * es - ihb;
            if (lg == 3 && !Q) return -1;
            if (lg == 3 && !U) {                                    /* no 64-bit arithmetic shift in SSE: the sign (0 > x) shifted in */
                if (!slot_has_sse42()) return -1;
                vld(e, XMM0, (int)rn); vop(e, 0xef, XMM1, XMM1); vop38(e, 0x37, XMM1, XMM0);
                if (sh < 64) { vsh(e, 0x73, 2, XMM0, sh); vsh(e, 0x73, 6, XMM1, 64 - sh); vop(e, 0xeb, XMM0, XMM1); }
                else vop(e, 0x6f, XMM0, XMM1);
                if (opc == 0x02) { vld(e, XMM1, (int)rd); vop(e, 0xd4, XMM0, XMM1); }
                vst(e, (int)rd, XMM0);
                return K_TEMPLATE;
            }
            if (lg == 0) {                                          /* bytes: USHR by psrlw and a mask, SSHR through halfwords */
                unsigned s8 = sh >= 8 ? (U ? 8 : 7) : sh;
                vld(e, XMM0, (int)rn);
                if (U && s8 == 8) vop(e, 0xef, XMM0, XMM0);
                else if (U) { vsh(e, 0x71, 2, XMM0, s8); mov_ri(e, RAX, (0xffu >> s8) * 0x01010101u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0); vop(e, 0xdb, XMM0, XMM1); }
                else {                                              /* each byte twice in a halfword, psraw 8 + s, packsswb */
                    vop(e, 0x6f, XMM1, XMM0); vop(e, 0x60, XMM0, XMM0); vop(e, 0x68, XMM1, XMM1);
                    vsh(e, 0x71, 4, XMM0, 8 + s8); vsh(e, 0x71, 4, XMM1, 8 + s8); vop(e, 0x63, XMM0, XMM1);
                }
                if (opc == 0x02) { vld(e, XMM1, (int)rd); vop(e, 0xfc, XMM1, XMM0); vop(e, 0x6f, XMM0, XMM1); }   /* SSRA USRA: paddb */
                if (!Q) vzhi(e, XMM0);
                vst(e, (int)rd, XMM0);
                return K_TEMPLATE;
            }
            static const unsigned SHOP[4] = {0, 0x71, 0x72, 0x73}, ADDOP[4] = {0, 0xfd, 0xfe, 0xd4};
            vld(e, XMM0, (int)rn);
            vsh(e, SHOP[lg], U ? 2 : 4, XMM0, sh >= es ? (U ? es : es - 1) : sh);   /* by esize: zero, or the sign everywhere */
            if (opc == 0x02) { vld(e, XMM1, (int)rd); vop(e, ADDOP[lg], XMM1, XMM0); if (!Q) vzhi(e, XMM1); vst(e, (int)rd, XMM1); return K_TEMPLATE; }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if (opc == 0x0a && !U && (Q || lg != 3)) {                  /* SHL: psllw / pslld / psllq; bytes by psllw and a mask */
            static const unsigned SHL[4] = {0x71, 0x71, 0x72, 0x73};
            unsigned sh = ihb - es;
            vld(e, XMM0, (int)rn);
            vsh(e, SHL[lg], 6, XMM0, sh);
            if (lg == 0 && sh) { mov_ri(e, RAX, ((0xffu << sh) & 0xff) * 0x01010101u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0); vop(e, 0xdb, XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if (opc == 0x14 && lg <= 1) {                               /* SSHLL USHLL (SXTL UXTL), and the 2 forms from the top half */
            unsigned sh = ihb - es;
            vld(e, XMM0, (int)rn);
            if (Q) vsh(e, 0x73, 3, XMM0, 8);                        /* psrldq 8: the top half down */
            if (U) { vop(e, 0xef, XMM1, XMM1); vop(e, lg ? 0x61 : 0x60, XMM0, XMM1); }
            else { vop(e, lg ? 0x61 : 0x60, XMM0, XMM0); vsh(e, lg ? 0x72 : 0x71, 4, XMM0, es); }   /* interleave with itself, then sar */
            if (sh) vsh(e, lg ? 0x72 : 0x71, 6, XMM0, sh);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* SQSHL UQSHL (01110) SQSHLU (U1 01100) by immediate, bytes and halfwords: each half widened (sign- or
           zero-extended), shifted (by less than the element size, so the wide lane cannot overflow), packed back: packss
           for SQSHL, packus (a signed lane in, the unsigned range out) for the others. 12-03 playback census: SQSHL
           .8H 9% (image decoding) */
        if ((opc == 0x0e || (opc == 0x0c && U)) && lg <= 1 && slot_has_sse41()) {
            unsigned sh = ihb - es, ext = (lg ? 0x23 : 0x20) + (opc == 0x0e && U ? 0x10 : 0);
            vld(e, XMM0, (int)rn); vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x73, 3, XMM1, 8);
            vop38(e, ext, XMM0, XMM0); vop38(e, ext, XMM1, XMM1);
            vsh(e, lg ? 0x72 : 0x71, 6, XMM0, sh); vsh(e, lg ? 0x72 : 0x71, 6, XMM1, sh);
            if (opc == 0x0e && !U) vop(e, lg ? 0x6b : 0x63, XMM0, XMM1);                   /* packssdw / packsswb */
            else if (lg) vop38(e, 0x2b, XMM0, XMM1); else vop(e, 0x67, XMM0, XMM1);         /* packusdw / packuswb */
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* SRI: n shifted right, under Rd's top sh bits of each lane (by the element size, Rd unchanged) */
        if (opc == 0x08 && U && (Q || lg != 3)) {
            static const unsigned SR[4] = {0x71, 0x71, 0x72, 0x73};
            unsigned sh = 2 * es - ihb;
            if (sh < es) {
                vld(e, XMM0, (int)rn); vsh(e, SR[lg], 2, XMM0, sh);
                if (lg == 0) { mov_ri(e, RAX, (0xffu >> sh) * 0x01010101u); sse_r(e, 0x66, 0, 0x6e, XMM2, RAX); vop(e, 0x70, XMM2, XMM2); b1(e, 0); vop(e, 0xdb, XMM0, XMM2); }
                else { vop(e, 0x76, XMM2, XMM2); vsh(e, SR[lg], 2, XMM2, sh); }
                vld(e, XMM1, (int)rd); vop(e, 0xdf, XMM2, XMM1); vop(e, 0xeb, XMM0, XMM2);
            } else vld(e, XMM0, (int)rd);
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* the rounding shifts SRSHR URSHR SRSRA URSRA, 16- and 32-bit lanes: (x + 2^(sh-1)) >> sh is x >> sh plus x's bit
           sh - 1, with no wider lane needed. By the element size it is 0 (signed) or the top bit (unsigned), which the
           same shifts give */
        if ((opc == 0x04 || opc == 0x06) && (lg == 1 || lg == 2)) {
            static const unsigned SHOP[3] = {0, 0x71, 0x72}, ADDOP[3] = {0, 0xfd, 0xfe};
            unsigned sh = 2 * es - ihb;
            vld(e, XMM0, (int)rn); vop(e, 0x6f, XMM1, XMM0);
            vsh(e, SHOP[lg], U ? 2 : 4, XMM0, sh >= es ? (U ? es : es - 1) : sh);
            vsh(e, SHOP[lg], 2, XMM1, sh - 1);
            vop(e, 0x76, XMM2, XMM2); vsh(e, SHOP[lg], 2, XMM2, es - 1); vop(e, 0xdb, XMM1, XMM2);   /* its low bit */
            vop(e, ADDOP[lg], XMM0, XMM1);
            if (opc == 0x06) { vld(e, XMM1, (int)rd); vop(e, ADDOP[lg], XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        /* the narrowing shifts, 16 -> 8 and 32 -> 16 (and SHRN RSHRN 64 -> 32): SHRN RSHRN (U0 10000 10001), SQSHRUN
           SQRSHRUN (U1 10000 10001: signed in, unsigned out), SQSHRN SQRSHRN (U0 10010 10011), UQSHRN UQRSHRN (U1 10010
           10011). The wide lane shifted (arithmetically where it is signed), the rounding bit added as above (it cannot
           overflow the wide lane once shifted by 1 or more), then the packs: packss / packus saturate a signed lane as
           these do; the unsigned-in forms take the unsigned minimum with the narrow maximum first. The 2 forms write the
           top half and keep the bottom */
        if (opc >= 0x10 && opc <= 0x13 && (lg <= 1 || (lg == 2 && opc <= 0x11 && !U)) && slot_has_sse41()) {
            static const unsigned SW[3] = {0x71, 0x72, 0x73}, ADDW[3] = {0xfd, 0xfe, 0xd4};
            unsigned sh = 2 * es - ihb, rnd = opc & 1, plain = opc <= 0x11 && !U, uns_in = opc >= 0x12 && U;
            int sgn_in = !plain && !uns_in;
            vld(e, XMM0, (int)rn); vop(e, 0x6f, XMM1, XMM0);
            vsh(e, SW[lg], sgn_in ? 4 : 2, XMM0, sh);
            if (rnd) { vsh(e, SW[lg], 2, XMM1, sh - 1); vop(e, 0x76, XMM2, XMM2); vsh(e, SW[lg], 2, XMM2, 2 * es - 1);
                       vop(e, 0xdb, XMM1, XMM2); vop(e, ADDW[lg], XMM0, XMM1); }
            if (plain) {                                            /* as XTN */
                if (lg == 0) { vop(e, 0x75, XMM1, XMM1); vsh(e, 0x71, 2, XMM1, 8); vop(e, 0xdb, XMM0, XMM1); vop(e, 0x67, XMM0, XMM0); }
                else if (lg == 1) { vsh(e, 0x72, 6, XMM0, 16); vsh(e, 0x72, 4, XMM0, 16); vop(e, 0x6b, XMM0, XMM0); }
                else { vop(e, 0x70, XMM0, XMM0); b1(e, 0x08); }
            } else if (sgn_in && opc >= 0x12) vop(e, lg ? 0x6b : 0x63, XMM0, XMM0);   /* packssdw / packsswb */
            else {
                if (uns_in) { vop(e, lg ? 0x76 : 0x75, XMM1, XMM1); vsh(e, SW[lg], 2, XMM1, es); vop38(e, lg ? 0x3b : 0x3a, XMM0, XMM1); }
                if (lg) vop38(e, 0x2b, XMM0, XMM0); else vop(e, 0x67, XMM0, XMM0);   /* packusdw / packuswb */
            }
            if (!Q) { vzhi(e, XMM0); vst(e, (int)rd, XMM0); }
            else { vld(e, XMM1, (int)rd); vop(e, 0x6c, XMM1, XMM0); vst(e, (int)rd, XMM1); }
            return K_TEMPLATE;
        }
        return -1;
    }
    /* Advanced SIMD three-same, integer (the forms above take ADD SUB, logic, saturating add, CMEQ CMGT) */
    if (!BIT(i, 31) && B(i, 28, 24) == 0x0e && BIT(i, 21) && BIT(i, 10)) {
        unsigned size = B(i, 23, 22), opc = B(i, 15, 11);
        /* SSHL USHL .2S .4S (and USHL .2D): each lane shifted by the signed low byte of m's. AVX2's per-lane shifts both
           ways at once - the byte as the left count, its negation (mod 256) as the right one: a count of the element
           size or more gives zero, so for either sign one of the two is the answer and the other zero. SSHL's right
           shift (vpsrav) fills instead, so the byte's sign picks it. 12-02 census: USHL .4S 3% of backboardd's helper
           calls, .2D 2% of the Music app's */
        /* SQADD UQADD SQSUB UQSUB .2S .4S: the wrapped sum, then the saturated value where it overflowed. Signed: by the
           signs (n and m against the result for an add, n against m and against the result for a sub); the saturated
           value 0x7fffffff, or 0x80000000 under a negative n. Unsigned: max(sum, n) not the sum (a carry) gives all
           ones, max(n, m) not n (a borrow) zero. 12-03 playback census: SQADD .4S 7% */
        if ((opc == 0x01 || opc == 0x05) && size == 2 && slot_has_sse41()) {
            int sub = opc == 0x05;
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            vop(e, 0x6f, XMM2, XMM0); vop(e, sub ? 0xfa : 0xfe, XMM2, XMM1);
            if (!U) {
                vop(e, 0x6f, XMM3, XMM0); vop(e, 0xef, XMM3, XMM2);
                if (sub) { vop(e, 0x6f, 4, XMM0); vop(e, 0xef, 4, XMM1); } else { vop(e, 0x6f, 4, XMM1); vop(e, 0xef, 4, XMM2); }
                vop(e, 0xdb, XMM3, 4); vsh(e, 0x72, 4, XMM3, 31);  /* where it overflowed */
                vop(e, 0x6f, 4, XMM0); vsh(e, 0x72, 4, 4, 31); vop(e, 0x76, 5, 5); vsh(e, 0x72, 2, 5, 1); vop(e, 0xef, 4, 5);
                vop(e, 0xdb, 4, XMM3); vop(e, 0xdf, XMM3, XMM2); vop(e, 0xeb, XMM3, 4);
            } else if (!sub) {
                vop(e, 0x6f, XMM3, XMM2); vop38(e, 0x3f, XMM3, XMM0); vop(e, 0x76, XMM3, XMM2);   /* pmaxud: no carry */
                vop(e, 0x76, 4, 4); vop(e, 0xef, XMM3, 4); vop(e, 0xeb, XMM3, XMM2);
            } else {
                vop(e, 0x6f, XMM3, XMM0); vop38(e, 0x3f, XMM3, XMM1); vop(e, 0x76, XMM3, XMM0);   /* no borrow */
                vop(e, 0xdb, XMM3, XMM2);
            }
            if (!Q) vzhi(e, XMM3);
            vst(e, (int)rd, XMM3);
            return K_TEMPLATE;
        }
        /* CMGE (opcode 00111) .2D, CMHI CMHS (U1 00110 00111) .2D: pcmpgtq, the unsigned ones with both sign bits flipped;
           the >= forms as not m > n */
        if ((opc == 0x06 || opc == 0x07) && size == 3 && Q && (U || opc == 0x07) && slot_has_sse42()) {
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            if (U) { mov_ri(e, RAX, 0x8000000000000000ull); sse_r(e, 0x66, 1, 0x6e, XMM2, RAX); vop(e, 0x6c, XMM2, XMM2); vop(e, 0xef, XMM0, XMM2); vop(e, 0xef, XMM1, XMM2); }
            if (opc == 0x06) { vop38(e, 0x37, XMM0, XMM1); vst(e, (int)rd, XMM0); }
            else { vop38(e, 0x37, XMM1, XMM0); vop(e, 0x76, XMM2, XMM2); vop(e, 0xef, XMM1, XMM2); vst(e, (int)rd, XMM1); }
            return K_TEMPLATE;
        }
        if (opc == 0x08 && (size == 2 || (size == 3 && Q && U)) && slot_has_avx2()) {
            int W = size == 3;
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            vop(e, 0x76, XMM2, XMM2); vsh(e, W ? 0x73 : 0x72, 2, XMM2, W ? 56 : 24);   /* 0xff in each lane */
            vop(e, 0x6f, 3, XMM1); vop(e, 0xdb, 3, XMM2);           /* the left count */
            vop(e, 0xef, 4, 4); vop(e, W ? 0xfb : 0xfa, 4, XMM1); vop(e, 0xdb, 4, XMM2);   /* the right count */
            vfma(e, 0x47, W, 5, XMM0, 3);                           /* vpsllv */
            vfma(e, U ? 0x45 : 0x46, W, XMM0, XMM0, 4);             /* vpsrlv / vpsrav */
            if (U) vop(e, 0xeb, XMM0, 5);
            else { vsh(e, 0x72, 6, XMM1, 24); vsh(e, 0x72, 4, XMM1, 31); vop(e, 0xdb, XMM0, XMM1); vop(e, 0xdf, XMM1, 5); vop(e, 0xeb, XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if (((opc == 0x11 && U) || (opc == 0x06 && !U)) && size == 3 && Q && (U ? slot_has_sse41() : slot_has_sse42())) {
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);           /* CMEQ / CMGT .2D: pcmpeqq / pcmpgtq */
            vop38(e, U ? 0x29 : 0x37, XMM0, XMM1);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if ((opc == 0x12 || (opc == 0x13 && !U)) && (size == 1 || (size == 2 && slot_has_sse41()))) {   /* MLA MLS MUL */
            vld(e, XMM0, (int)rn);
            if (size == 1) vopm(e, 0xd5, XMM0, (int)rm);            /* pmullw */
            else { vld(e, XMM1, (int)rm); vop38(e, 0x40, XMM0, XMM1); }   /* pmulld */
            if (opc == 0x12) { vld(e, XMM1, (int)rd); vop(e, U ? (size == 1 ? 0xf9 : 0xfa) : (size == 1 ? 0xfd : 0xfe), XMM1, XMM0); vop(e, 0x6f, XMM0, XMM1); }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if (U && (opc == 0x06 || opc == 0x07) && (size == 0 || (size <= 2 && slot_has_sse41()))) {   /* CMHI CMHS */
            /* no unsigned compare in SSE: n >= m exactly when max(n, m) == n, and n > m is NOT(max(n, m) == m) */
            static const unsigned EQ[3] = {0x74, 0x75, 0x76};
            vld(e, XMM0, (int)rn); vld(e, XMM1, (int)rm);
            if (opc == 0x07) {                                      /* CMHS: xmm1 = max, then n == max */
                if (size == 0) vop(e, 0xde, XMM1, XMM0); else vop38(e, size == 1 ? 0x3e : 0x3f, XMM1, XMM0);
                vop(e, EQ[size], XMM0, XMM1);
            } else {                                                /* CMHI: xmm0 = max, == m, inverted */
                if (size == 0) vop(e, 0xde, XMM0, XMM1); else vop38(e, size == 1 ? 0x3e : 0x3f, XMM0, XMM1);
                vop(e, EQ[size], XMM0, XMM1);
                vop(e, EQ[size], XMM1, XMM1);                       /* all ones */
                vop(e, 0xef, XMM0, XMM1);                           /* pxor: not */
            }
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        if ((opc == 0x0c || opc == 0x0d) && size <= 2) {            /* SMAX SMIN UMAX UMIN */
            int mn = opc == 0x0d, op = -1, x38 = 0;
            if (size == 0 && U) op = mn ? 0xda : 0xde;              /* pminub pmaxub */
            else if (size == 1 && !U) op = mn ? 0xea : 0xee;        /* pminsw pmaxsw */
            else if (slot_has_sse41()) { x38 = 1; static const int T[2][3][2] = {{{0x3c, 0x38}, {0, 0}, {0x3d, 0x39}}, {{0, 0}, {0x3e, 0x3a}, {0x3f, 0x3b}}};
                op = T[U][size][mn]; if (!op) op = -1; }
            if (op < 0) return -1;
            vld(e, XMM0, (int)rn);
            if (x38) { vld(e, XMM1, (int)rm); vop38(e, (unsigned)op, XMM0, XMM1); } else vopm(e, (unsigned)op, XMM0, (int)rm);
            if (!Q) vzhi(e, XMM0);
            vst(e, (int)rd, XMM0);
            return K_TEMPLATE;
        }
        return -1;
    }
    /* Advanced SIMD across lanes: 0 Q U 01110 size 11000 opcode 10 Rn Rd. UMINV / UMAXV on bytes, by halving (the
          string functions' "is there a zero byte" test: 12-02, the helper's most frequent instruction, in memcmp, strlen
          and strcmp), and UMINV on halfwords (phminposuw). The result is a scalar: the rest of Vd is zero. */
    if ((i & 0x9f3e0c00) == 0x0e300800) {
        unsigned size = B(i, 23, 22), opc = B(i, 16, 12);
        /* ADDV (U0 11011) and UADDLV SADDLV (00011): bytes by psadbw against zero (each half's sum), halfwords by
           pmaddwd with ones (signed) or the two halves of each word added (unsigned), then the words' sums added; ADDV
           .4S the four words. 12-03 playback census: ADDV .8B 3%, UADDLV .16B / .8H 3% */
        if (((opc == 0x1b && !U) || opc == 0x03) && (size < 2 || (size == 2 && Q && opc == 0x1b)) && !(size == 0 && opc == 0x03 && !U) && slot_has_sse41()) {
            vld(e, XMM0, (int)rn);
            if (!Q) vzhi(e, XMM0);
            if (size == 0) {
                vop(e, 0xef, XMM1, XMM1); vop(e, 0xf6, XMM0, XMM1);   /* psadbw */
                vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x73, 3, XMM1, 8); vop(e, 0xd4, XMM0, XMM1);
                sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);
                if (opc == 0x1b) { b1(e, 0x0f); b1(e, 0xb6); b1(e, 0xc0); }   /* movzx eax, al */
            } else {
                if (size == 1 && opc == 0x03 && U) { vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x72, 2, XMM1, 16); vsh(e, 0x72, 6, XMM0, 16); vsh(e, 0x72, 2, XMM0, 16); vop(e, 0xfe, XMM0, XMM1); }
                else if (size == 1) { mov_ri(e, RAX, 0x00010001u); sse_r(e, 0x66, 0, 0x6e, XMM1, RAX); vop(e, 0x70, XMM1, XMM1); b1(e, 0); vop(e, 0xf5, XMM0, XMM1); }
                vop(e, 0x70, XMM1, XMM0); b1(e, 0x4e); vop(e, 0xfe, XMM0, XMM1);   /* the halves, then the pairs */
                vop(e, 0x70, XMM1, XMM0); b1(e, 0xb1); vop(e, 0xfe, XMM0, XMM1);
                sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);
                if (size == 1 && opc == 0x1b) { b1(e, 0x0f); b1(e, 0xb7); b1(e, 0xc0); }   /* movzx eax, ax */
            }
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        /* SMAXV SMINV UMAXV UMINV .4S (01010 11010): halving by pmaxsd pminsd pmaxud pminud; UMAXV .8H: phminposuw of
           the complement, complemented. 12-03 playback census: UMAXV .4S 8%, UMINV .4S 3% */
        if ((opc == 0x0a || opc == 0x1a) && size == 2 && Q && slot_has_sse41()) {
            static const unsigned OP[2][2] = {{0x3d, 0x39}, {0x3f, 0x3b}};   /* [U][min] */
            unsigned op = OP[U][opc == 0x1a];
            vld(e, XMM0, (int)rn);
            vop(e, 0x70, XMM1, XMM0); b1(e, 0x4e); vop38(e, op, XMM0, XMM1);
            vop(e, 0x70, XMM1, XMM0); b1(e, 0xb1); vop38(e, op, XMM0, XMM1);
            sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        if (U && opc == 0x0a && size == 1 && Q && slot_has_sse41()) {
            vld(e, XMM0, (int)rn); vop(e, 0x75, XMM1, XMM1); vop(e, 0xef, XMM0, XMM1);
            vop38(e, 0x41, XMM0, XMM0);                             /* phminposuw */
            sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);
            b1(e, 0x0f); b1(e, 0xb7); b1(e, 0xc0); alu_ri(e, 6, 0, RAX, 0xffff);   /* movzx eax, ax; xor */
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        if (!U) return -1;
        if (size == 0 && (opc == 0x1a || opc == 0x0a)) {
            unsigned op = opc == 0x1a ? 0xda : 0xde;                /* pminub / pmaxub */
            if (Q) { vld(e, XMM0, (int)rn); vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x73, 3, XMM1, 8); vop(e, op, XMM0, XMM1); }
            else sse_m(e, 0xf3, 0x7e, XMM0, mb(RBX, OFF_V(rn)));    /* movq: the low 8 bytes */
            for (unsigned sh = 4; sh; sh >>= 1) { vop(e, 0x6f, XMM1, XMM0); vsh(e, 0x73, 3, XMM1, sh); vop(e, op, XMM0, XMM1); }
            sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);                     /* movd eax, xmm0 */
            b1(e, 0x0f); b1(e, 0xb6); b1(e, 0xc0);                  /* movzx eax, al */
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        if (size == 1 && opc == 0x1a && Q && slot_has_sse41()) {    /* UMINV .8H */
            vld(e, XMM0, (int)rn); vop38(e, 0x41, XMM0, XMM0);      /* phminposuw: the minimum in word 0 */
            sse_r(e, 0x66, 0, 0x7e, XMM0, RAX);
            b1(e, 0x0f); b1(e, 0xb7); b1(e, 0xc0);                  /* movzx eax, ax */
            v_set_gp(e, (int)rd, RAX);
            return K_TEMPLATE;
        }
        return -1;
    }
    /* LDR (literal) to St / Dt / Qt: opc 0 1 2, the address A + imm19 * 4; the rest of the register zero */
    if ((i & 0x3f000000) == 0x1c000000 && B(i, 31, 30) != 3) {
        int64_t imm = (int64_t)((int32_t)(B(i, 23, 5) << 13) >> 13) * 4;
        unsigned opc = B(i, 31, 30);
        mov_ri(e, RAX, A + (uint64_t)imm);
        if (opc == 2) sse_m(e, 0xf3, 0x6f, XMM0, mb(RAX, 0));        /* movdqu */
        else if (opc == 1) sse_m(e, 0xf3, 0x7e, XMM0, mb(RAX, 0));   /* movq */
        else sse_m(e, 0x66, 0x6e, XMM0, mb(RAX, 0));                 /* movd */
        vst(e, (int)rd, XMM0);
        return K_TEMPLATE;
    }
    /* Advanced SIMD load/store single structure, one register: LD1 / ST1 {Vt.T}[idx], LD1R; no offset (bits 29:23 =
       0011010, Rm = 0) or post-index (0011011: by the transfer size when Rm = 31, else by Xm) */
    if (((i & 0xbf800000) == 0x0d000000 && !B(i, 20, 16)) || (i & 0xbf800000) == 0x0d800000) {
        unsigned L = BIT(i, 22), R = BIT(i, 21), opc = B(i, 15, 13), S = BIT(i, 12), size = B(i, 11, 10), post = BIT(i, 23);
        if (R) return -1;
        unsigned n, idx; int rep = 0;
        if (opc == 0) { n = 1; idx = Q << 3 | S << 2 | size; }
        else if (opc == 2 && !(size & 1)) { n = 2; idx = Q << 2 | S << 1 | size >> 1; }
        else if (opc == 4 && size == 0) { n = 4; idx = Q << 1 | S; }
        else if (opc == 4 && size == 1 && !S) { n = 8; idx = Q; }
        else if (opc == 6 && L && !S) { n = 1u << size; idx = 0; rep = 1; }
        else return -1;
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        if (rep) { load_n(e, RAX, mb(RCX, 0), n, 0, 1); vbcast(e, n); if (!Q) vzhi(e, XMM0); vst(e, (int)rd, XMM0); }
        else if (L) { load_n(e, RAX, mb(RCX, 0), n, 0, 1); store_n(e, mb(RBX, OFF_V(rd) + (int32_t)(idx * n)), RAX, n); }
        else { load_n(e, RAX, mb(RBX, OFF_V(rd) + (int32_t)(idx * n)), n, 0, 1); store_n(e, mb(RCX, 0), RAX, n); }
        if (post) {                                                 /* the base as the guest had it, tag and all */
            gld(e, RCX, (int)rn, 1);
            if (rm == 31) lea(e, RCX, mb(RCX, (int32_t)n)); else { gld(e, RDX, (int)rm, 0); alu_rr(e, 0x01, 1, RCX, RDX); }
            gst(e, (int)rn, RCX, 1, 1);
        }
        return K_TEMPLATE;
    }
    /* LD1 / ST1, multiple structures, 1 to 4 consecutive registers (opcodes 0111 1010 0110 0010): no interleaving, so
       a plain block copy, 8 or 16 bytes a register (the 8-byte form zeroes each register's top half), the registers
       wrapping at v31; no offset (bits 29:23 = 0011000, Rm = 0) or post-index (0011001: by the bytes moved when Rm = 31,
       else by Xm). 12-03 census, the Music app playing a 24/96 FLAC: 81% of 97 million helper calls were these LD1s, in
       its audio path (the render thread missed its deadlines) */
    if ((i & 0xbfbf0000) == 0x0c000000 || (i & 0xbfa00000) == 0x0c800000) {
        unsigned opc = B(i, 15, 12), L = BIT(i, 22), post = BIT(i, 23);
        int nr = opc == 7 ? 1 : opc == 10 ? 2 : opc == 6 ? 3 : opc == 2 ? 4 : 0;
        /* LD4 (opcode 0000), bytes halfwords words: each 16 bytes loaded and pshufb'd so its dword j holds what goes to
           register j (four bytes of it), then those dwords gathered: an unpack for the 8-byte forms, a 4 x 4 transpose
           for the 16-byte ones. 12-03 playback census: LD4 .8B 6% (image decoding) */
        if (opc == 0 && L && B(i, 11, 10) <= 2 && slot_has_sse41()) {
            unsigned size = B(i, 11, 10), nl = Q ? 4 : 2;
            gld(e, RCX, (int)rn, 1);
            if (tbi_base((int)rn)) tbi_rcx(e);
            if (size < 2) {
                mov_ri(e, RAX, size ? 0x0b0a030209080100ull : 0x0d0905010c080400ull); sse_r(e, 0x66, 1, 0x6e, 4, RAX);
                mov_ri(e, RAX, size ? 0x0f0e07060d0c0504ull : 0x0f0b07030e0a0602ull); sse_r(e, 0x66, 1, 0x6e, 5, RAX);
                vop(e, 0x6c, 4, 5);
            }
            for (unsigned k = 0; k < nl; k++) { sse_m(e, 0xf3, 0x6f, (int)k, mb(RCX, (int32_t)(16 * k))); if (size < 2) vop38(e, 0x00, (int)k, 4); }
            int v0 = (int)rd, v1 = (int)((rd + 1) & 31), v2 = (int)((rd + 2) & 31), v3 = (int)((rd + 3) & 31);
            if (!Q) {
                vop(e, 0x6f, XMM2, XMM0); vop(e, 0x62, XMM2, XMM1); vop(e, 0x6a, XMM0, XMM1);   /* punpckldq, punpckhdq */
                vop(e, 0x6f, XMM3, XMM2); vzhi(e, XMM3); vst(e, v0, XMM3); vsh(e, 0x73, 3, XMM2, 8); vst(e, v1, XMM2);
                vop(e, 0x6f, XMM3, XMM0); vzhi(e, XMM3); vst(e, v2, XMM3); vsh(e, 0x73, 3, XMM0, 8); vst(e, v3, XMM0);
            } else {
                vop(e, 0x6f, 4, XMM0); vop(e, 0x62, 4, XMM1); vop(e, 0x6f, 5, XMM2); vop(e, 0x62, 5, XMM3);   /* A0 B0 A1 B1, C0 D0 C1 D1 */
                vop(e, 0x6a, XMM0, XMM1); vop(e, 0x6a, XMM2, XMM3);                                       /* A2 B2 A3 B3, C2 D2 C3 D3 */
                vop(e, 0x6f, XMM1, 4); vop(e, 0x6c, XMM1, 5); vst(e, v0, XMM1); vop(e, 0x6d, 4, 5); vst(e, v1, 4);
                vop(e, 0x6f, XMM1, XMM0); vop(e, 0x6c, XMM1, XMM2); vst(e, v2, XMM1); vop(e, 0x6d, XMM0, XMM2); vst(e, v3, XMM0);
            }
            if (post) {
                gld(e, RCX, (int)rn, 1);
                if (rm == 31) lea(e, RCX, mb(RCX, (int32_t)(16 * nl))); else { gld(e, RDX, (int)rm, 0); alu_rr(e, 0x01, 1, RCX, RDX); }
                gst(e, (int)rn, RCX, 1, 1);
            }
            return K_TEMPLATE;
        }
        /* LD2 LD3 ST2 ST3 ST4 (and LD4 without SSE4.1): structure s holds element s of each register, moved an element
           at a time, up to 32 elements (in a template's 512 bytes); the 8-byte loads zero each register's top half.
           12-03 playback census: ST3 / LD3 .8H 15%, ST2 .8B / .16B 9%, ST3 .2D 2% */
        int ns = opc == 0 ? 4 : opc == 4 ? 3 : opc == 8 ? 2 : 0;
        if (ns && (Q || B(i, 11, 10) != 3) && ((Q ? 16u : 8u) >> B(i, 11, 10)) * (unsigned)ns <= 32) {
            unsigned es = 1u << B(i, 11, 10), lanes = (Q ? 16u : 8u) / es;
            gld(e, RCX, (int)rn, 1);
            if (tbi_base((int)rn)) tbi_rcx(e);
            if (L && !Q) { alu_rr(e, 0x31, 0, RAX, RAX); for (int j = 0; j < ns; j++) st64(e, mb(RBX, OFF_V((rd + (unsigned)j) & 31) + 8), RAX); }
            for (unsigned s = 0; s < lanes; s++)
                for (int j = 0; j < ns; j++) {
                    M a = mb(RCX, (int32_t)((s * (unsigned)ns + (unsigned)j) * es)), r = mb(RBX, OFF_V((rd + (unsigned)j) & 31) + (int32_t)(s * es));
                    if (L) { load_n(e, RAX, a, es, 0, 1); store_n(e, r, RAX, es); }
                    else { load_n(e, RAX, r, es, 0, 1); store_n(e, a, RAX, es); }
                }
            if (post) {
                gld(e, RCX, (int)rn, 1);
                if (rm == 31) lea(e, RCX, mb(RCX, (int32_t)((Q ? 16u : 8u) * (unsigned)ns))); else { gld(e, RDX, (int)rm, 0); alu_rr(e, 0x01, 1, RCX, RDX); }
                gst(e, (int)rn, RCX, 1, 1);
            }
            return K_TEMPLATE;
        }
        if (!nr) return -1;
        unsigned w = Q ? 16 : 8;
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        for (int k = 0; k < nr; k++) {
            int vr = (int)((rd + (unsigned)k) & 31);
            M a = mb(RCX, (int32_t)(w * (unsigned)k));
            if (L) { if (Q) sse_m(e, 0xf3, 0x6f, XMM0, a); else sse_m(e, 0xf3, 0x7e, XMM0, a); vst(e, vr, XMM0); }   /* movdqu / movq */
            else if (Q) { vld(e, XMM0, vr); sse_m(e, 0xf3, 0x7f, XMM0, a); }
            else { ld64(e, RAX, mb(RBX, OFF_V(vr))); st64(e, a, RAX); }
        }
        if (post) {                                                 /* the base as the guest had it, tag and all */
            gld(e, RCX, (int)rn, 1);
            if (rm == 31) lea(e, RCX, mb(RCX, (int32_t)(w * (unsigned)nr))); else { gld(e, RDX, (int)rm, 0); alu_rr(e, 0x01, 1, RCX, RDX); }
            gst(e, (int)rn, RCX, 1, 1);
        }
        return K_TEMPLATE;
    }
    return -1;
}

/* ILK (ARM2X86_SLOTS_ILK=0 turns it off, 12-03): AN INDIRECT BRANCH IN A SKILL LOOKS ITS TARGET UP ITSELF. BR and BLR
      went to the image's ijmp (in this image: its slot) and from there to lookj / lookc (the thread's table), ~15
      instructions and two jumps before one indirect jmp that every indirect branch of the image shared, so the CPU
      predicted all of them from one place (the stubs were ~5% of the Music app's main thread switching tabs, 12-03).
      Now the site hashes the target into the same table and jumps through the entry itself: its own indirect jump.
      A miss goes to ijmpf / icallf, which fill the entry for a target in the same image (ijmp never did: switch
      tables and in-image calls stayed on the stub path) and otherwise take lookj / lookc as before. A BR in a skill
      with a map of its own goes back to the shared map first, as its stub did. BLR keeps no stack cap check (BL has
      none); BR keeps it (Swift async functions return through BR). Skills only: plain slots have 32 bytes. */
extern struct slot_learnst LST;
static int ilkdead_on(void) {                                       /* ARM2X86_SLOTS_IMPDEAD=0: off */
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_IMPDEAD"); on = !v || atoi(v) > 0; }
    return on;
}
static int ilk_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_ILK"); on = !v || atoi(v) > 0; }
    return on;
}
static void emit_ilk(E *e, const img_t *m, uint64_t A, int reg, int call) {
    const struct rmap *was = CM;
    /* the Objective-C method cache's jump to the IMP (br x17 after eor x17, x17, x16): a function's entry, where x9 to
       x16 hold nothing it may read (AAPCS64 temporaries and IP0), so a skill with a map of its own does not store them
       on its way back to the shared map (12-03: objc_msgSend's leaf map stored six of them on every send). x17 is
       stored: a target outside every image leaves the slots before this BR, which the interpreter then runs from the
       state (12-03: SpringBoard jumped to its stale x17, 0x1, at its first native IMP) */
    int imp = !call && reg == 17 && A >= 4 && slot_word(A - 4) == 0xca100231 && ilkdead_on();
    if (imp && !cr_ok()) {
        gld(e, RAX, reg, 0);
        for (int i = 0; i < CM->n; i++)
            if (FIXED_MAP.g2h[CM->g[i]] != CM->h[i] && !(CM->g[i] >= 9 && CM->g[i] <= 16)) st64(e, mb(RBX, goff(CM->g[i])), CM->h[i]);
        for (int i = 0; i < FIXED_MAP.n; i++)
            if (CM->g2h[FIXED_MAP.g[i]] != FIXED_MAP.h[i]) ld64(e, FIXED_MAP.h[i], mb(RBX, goff(FIXED_MAP.g[i])));
        CM = &FIXED_MAP;
    } else {
        if (!cr_ok()) { remap(e, CM, &FIXED_MAP); CM = &FIXED_MAP; }   /* BR only: a BLR is here in the shared map */
        gld(e, RAX, reg, 0);
    }
    if (call) { mov_ri(e, RDX, A + 4); set_lr(e, RDX); b1(e, 0x52); }   /* x30, and the pair: push rdx */
    else if (!imp) cr_cap(e);                                           /* a method's dispatch leaves no pair behind */
    b1(e, 0x69); b1(e, 0xc8); b4(e, LK_MUL);                            /* imul ecx, eax, LK_MUL */
    sh_ri(e, 5, 0, RCX, 32 - LK_BITS);                                  /* shr ecx, 32 - LK_BITS: lk_index */
    sh_ri(e, 4, 0, RCX, 5);                                             /* shl ecx, 5: 32 bytes an entry */
    op_m(e, 0, 1, 0, 0x03, -1, RCX, mb(RBX, OFF_LK));                   /* add rcx, [lk] (slot_run set it) */
    op_m(e, 0, 1, 0, 0x3b, -1, RAX, mb(RCX, 0));                        /* cmp rax, [rcx] */
    int ne = jcc8(e, 5);
    op_m(e, 0, 0, 0, 0x81, -1, 7, mb(RCX, 24)); b4(e, m->mapid);       /* cmp dword [rcx + 24], mapid */
    int om = jcc8(e, 5);
    int done = -1;
    if (call) { op_m(e, 0, 0, 0, 0xff, -1, 2, mb(RCX, 8)); done = jcc8(e, -1); }   /* call [rcx + 8]; then on */
    else op_m(e, 0, 0, 0, 0xff, -1, 4, mb(RCX, 8));                     /* jmp [rcx + 8] */
    fix8(e, ne); fix8(e, om);
    mov_ri(e, RDX, A);
    if (call) { call_to(e, m->icallf); fix8(e, done); }
    else jmp_to(e, m->ijmpf);
    CM = was;
    LST.ilk++;
}

/* THE CLOCK IN THE SLOTS (ARM2X86_SLOTS_MTIME=0 turns it off, 12-03): arm64's mach_absolute_time trap (svc #0x80 with
      x16 = -3; the guest's commpage says no user timebase, so its libsystem takes it on every call) left the slots each
      time: half of the Music app's ~105,000 exits in a pass of eight tab taps. guest_sys.c answers it with this host's
      mach_absolute_time, which is the x86 commpage's nanotime: here the same arithmetic inline (generation, rdtsc
      between lfences, minus the TSC base, shifted, times the scale, plus the ns base, again if the generation moved),
      in rax, rcx, rdx and two pushes. Any other call leaves as before. Flags are not touched, as by the trap. */
static int mtime_on(void) {
#if defined(__APPLE__) && defined(__x86_64__)
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_MTIME"); on = !v || atoi(v) > 0; }
    return on;
#else
    return 0;
#endif
}
static void emit_svc_time(E *e, const img_t *m, uint64_t A) {
    gld(e, RAX, 16, 0);
    b1(e, 0x83); b1(e, 0xf8); b1(e, 0xfd);                              /* cmp eax, -3: the trap number is w16 */
    int other = jcc32(e, 5);
    int top = e->n;
    mov_ri(e, RCX, 0x7fffffe00050ull);                                  /* the x86 commpage's nanotime block */
    op_m(e, 0, 0, 0, 0x8b, -1, RAX, mb(RCX, 0x18));                     /* mov eax, [generation] */
    alu_rr(e, 0x85, 0, RAX, RAX);
    b1(e, 0x74); b1(e, (uint8_t)(top - (e->n + 1)));                    /* je: being updated */
    b1(e, 0x50);                                                        /* push rax */
    b1(e, 0x0f); b1(e, 0xae); b1(e, 0xe8);                              /* lfence */
    b1(e, 0x0f); b1(e, 0x31);                                           /* rdtsc */
    b1(e, 0x0f); b1(e, 0xae); b1(e, 0xe8);                              /* lfence */
    sh_ri(e, 4, 1, RDX, 32);
    alu_rr(e, 0x09, 1, RAX, RDX);                                       /* rax = the TSC */
    op_m(e, 0, 1, 0, 0x2b, -1, RAX, mb(RCX, 0));                        /* sub rax, [tsc base] */
    b1(e, 0x51);                                                        /* push rcx */
    op_m(e, 0, 0, 0, 0x8b, -1, RCX, mb(RCX, 0xc));                      /* mov ecx, [shift] */
    alu_ri(e, 4, 0, RCX, 31);
    b1(e, 0x48); b1(e, 0xd3); b1(e, 0xe0);                              /* shl rax, cl */
    b1(e, 0x59);                                                        /* pop rcx */
    op_m(e, 0, 0, 0, 0x8b, -1, RDX, mb(RCX, 8));                        /* mov edx, [scale] */
    b1(e, 0x48); b1(e, 0xf7); b1(e, 0xe2);                              /* mul rdx */
    b1(e, 0x48); b1(e, 0x0f); b1(e, 0xac); b1(e, 0xd0); b1(e, 32);      /* shrd rax, rdx, 32 */
    op_m(e, 0, 1, 0, 0x03, -1, RAX, mb(RCX, 0x10));                     /* add rax, [ns base] */
    b1(e, 0x5a);                                                        /* pop rdx: the generation */
    op_m(e, 0, 0, 0, 0x3b, -1, RDX, mb(RCX, 0x18));                     /* cmp edx, [generation] */
    b1(e, 0x0f); b1(e, 0x85); b4(e, (uint32_t)(top - (e->n + 4)));      /* jne: it moved, again */
    gst(e, 0, RAX, 1, 0);
    int done = jcc8(e, -1);
    fix32(e, other);
    mov_ri(e, RDX, A); jmp_to(e, m->exit);                              /* another call: leave before it, as before */
    fix8(e, done);
}

/* JUMP TABLES IN SKILLS (ARM2X86_SLOTS_JT=0 turns it off, 12-03): a switch's BR left the skill (an unknown target), so
      the rest of the function ran in plain slots until it returned. The compiler's dispatch is read at learn time -
      cmp wI, #N / b.hi (or b.hs) / then straight-line adrp, add, adr, ldr{b,h,sw} [table, index], add, br - by running
      that sequence for every index from 0 to N, and the table's targets become labels of the skill. The BR then
      jumps through a table of the skill's own addresses (one per instruction between the lowest and highest target);
      a target not in it goes the usual way. Flags stay as at an unknown branch (saved if set before). */
#define JT_MAX 8
#define JT_N 256
struct jtinfo { uint64_t a, lo, span, fb_host; uint64_t *tab; int nt; uint64_t t[JT_N]; };
static struct jtinfo JTS[JT_MAX]; static int NJT;
static int jt_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_JT"); on = !v || atoi(v) > 0; }
    return on;
}
static int jt_read(uint64_t a, unsigned size, uint64_t *v) {          /* without faulting: 0 = read */
#if A2X_SLOTS
    if (a2x_pg_sealed && a - 0x100000000ull < 0x80000000ull && a2x_pg_sealed[(a - 0x100000000ull) >> 12] == 1) a += a2x_alias_delta;
#endif
    uint64_t x = 0;
#ifdef __APPLE__
    mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(mach_task_self(), a, size, (mach_vm_address_t)(uintptr_t)&x, &got) || got != size) return -1;
#else
    memcpy(&x, (const void *)(uintptr_t)a, size);
#endif
    *v = x;
    return 0;
}
/* the targets of the BR at w[kb] (of fb's n instructions) into J, or 0: no dispatch this reads */
static int jt_find(const uint32_t *w, size_t n, uint64_t fb, size_t kb, const int *label, struct jtinfo *J) {
    uint32_t br = w[kb];
    if ((br & 0xfffffc1f) != 0xd61f0000) return 0;                       /* BR Xn */
    unsigned rb = (br >> 5) & 31;
    size_t kc = 0; int found = 0;
    for (size_t j = kb; j-- > 0 && kb - j <= 16;) {
        if (label[j + 1]) return 0;                                      /* a way into the sequence */
        uint32_t x = w[j];
        if ((x & 0xff000010) == 0x54000000) {                            /* B.cond */
            if ((x & 15) != 8 && (x & 15) != 2) return 0;                /* hi / hs: the bound */
            kc = j; found = 1; break;
        }
    }
    if (!found || !kc) return 0;
    uint32_t cmp = w[kc - 1];
    if ((cmp & 0x7f80001f) != 0x7100001f) return 0;                     /* cmp wI / xI, #N */
    unsigned ri = (cmp >> 5) & 31;
    if (ri == 31) return 0;
    uint64_t N = (uint64_t)((cmp >> 10) & 0xfff) << (((cmp >> 22) & 1) ? 12 : 0);
    uint64_t cnt = (w[kc] & 15) == 8 ? N + 1 : N;
    if (!cnt || cnt > JT_N) return 0;
    uint64_t lo = ~0ull, hi = 0;
    for (uint64_t i = 0; i < cnt; i++) {
        uint64_t v[32]; uint32_t kn = 1u << ri; v[ri] = i;
        for (size_t j = kc + 1; j < kb; j++) {
            uint32_t x = w[j]; uint64_t pc = fb + 4 * j, r;
            unsigned rd = x & 31, rn = (x >> 5) & 31, rm = (x >> 16) & 31, sf = x >> 31;
            if (rd == 31) return 0;
            #define KN(q) ((q) == 31 ? 1 : (kn >> (q)) & 1)
            #define VV(q) ((q) == 31 ? 0 : v[q])
            if ((x & 0x1f000000) == 0x10000000) {                        /* ADR / ADRP */
                int64_t im = (int64_t)((int32_t)((((x >> 29) & 3) | (((x >> 5) & 0x7ffff) << 2)) << 11) >> 11);
                r = (x >> 31) ? (pc & ~0xfffull) + ((uint64_t)im << 12) : pc + (uint64_t)im;
            } else if ((x & 0x7f800000) == 0x11000000) {                 /* ADD imm */
                if (rn == 31 || !KN(rn)) return 0;
                r = v[rn] + ((uint64_t)((x >> 10) & 0xfff) << (((x >> 22) & 1) ? 12 : 0));
                if (!sf) r = (uint32_t)r;
            } else if ((x & 0x7f200000) == 0x0b000000) {                 /* ADD shifted register (LSL) */
                if (((x >> 22) & 3) || !KN(rn) || !KN(rm)) return 0;
                r = VV(rn) + (VV(rm) << ((x >> 10) & 63));
                if (!sf) r = (uint32_t)r;
            } else if ((x & 0x7fe00000) == 0x0b200000) {                 /* ADD extended register */
                unsigned op = (x >> 13) & 7, sh = (x >> 10) & 7;
                if (rn == 31 || !KN(rn) || !KN(rm) || sh > 4) return 0;
                uint64_t e2 = VV(rm);
                if (op == 2) e2 = (uint32_t)e2; else if (op == 6) e2 = (uint64_t)(int64_t)(int32_t)e2; else if (op != 3 && op != 7) return 0;
                r = v[rn] + (e2 << sh);
                if (!sf) r = (uint32_t)r;
            } else if ((x & 0x3f200c00) == 0x38200800) {                 /* LDR (register offset), not FP */
                unsigned size = x >> 30, opc = (x >> 22) & 3, op = (x >> 13) & 7, S = (x >> 12) & 1;
                if (!opc || rn == 31 || !KN(rn) || !KN(rm) || (size == 3 && opc != 1) || (size == 2 && opc == 3)) return 0;
                uint64_t e2 = VV(rm);
                if (op == 2) e2 = (uint32_t)e2; else if (op == 6) e2 = (uint64_t)(int64_t)(int32_t)e2; else if (op != 3 && op != 7) return 0;
                uint64_t at = v[rn] + (e2 << (S ? size : 0)), val;
                if (jt_read(at, 1u << size, &val)) return 0;
                unsigned bits = 8u << size;
                if (opc != 1 && bits < 64) {                             /* sign-extended, to 64 (opc 2) or 32 bits (3) */
                    val = (uint64_t)(((int64_t)(val << (64 - bits))) >> (64 - bits));
                    if (opc == 3) val = (uint32_t)val;
                }
                r = val;
            } else if ((x & 0x7f2003e0) == 0x2a0003e0 && !((x >> 10) & 63) && !((x >> 22) & 3)) {   /* MOV (ORR, zr) */
                if (!KN(rm)) return 0;
                r = sf ? VV(rm) : (uint32_t)VV(rm);
            } else return 0;
            #undef KN
            #undef VV
            v[rd] = r; kn |= 1u << rd;
        }
        if (rb == 31 || !((kn >> rb) & 1)) return 0;
        uint64_t t = v[rb];
        if ((t & 3) || t - fb >= 4 * (uint64_t)n) return 0;
        J->t[i] = t;
        if (t < lo) lo = t;
        if (t > hi) hi = t;
    }
    J->a = fb + 4 * kb; J->nt = (int)cnt; J->lo = lo; J->span = hi - lo;
    return 1;
}
static void emit_ilk(E *e, const img_t *m, uint64_t A, int reg, int call);
static void emit_jt(E *e, const img_t *m, uint64_t A, int reg, struct jtinfo *J) {
    gld(e, RAX, reg, 0);
    mov_rr(e, 1, RCX, RAX);
    mov_ri(e, RDX, J->lo);
    alu_rr(e, 0x29, 1, RCX, RDX);                                       /* sub rcx, rdx */
    alu_ri(e, 7, 1, RCX, (int32_t)J->span);                             /* cmp rcx, span */
    int out = jcc8(e, 7);                                               /* ja: another target */
    b1(e, 0xf6); b1(e, 0xc1); b1(e, 3);                                 /* test cl, 3 */
    int out2 = jcc8(e, 5);
    op_rip(e, 1, 0x8d, RDX, (uint64_t)(uintptr_t)J->tab);               /* lea rdx, [table] */
    b1(e, 0xff); b1(e, 0x24); b1(e, 0x4a);                              /* jmp [rdx + rcx*2]: 8 bytes an instruction */
    fix8(e, out); fix8(e, out2);
    J->fb_host = ecur(e);                                               /* the table's other entries come here */
    if (ilk_on() && cr_on() && m->ijmpf) emit_ilk(e, m, A, reg, 0);
    else { mov_ri(e, RDX, A); jmp_to(e, m->ijmp); }
}

/* Emit the code for one instruction. Returns the kind; for K_TEMPLATE the code is in e. fall = does control reach
   the end of the code (then it must continue at the next slot). */
/* STUBFOLD (ARM2X86_SLOTS_STUBFOLD=0 turns it off): AN IMPORT STUB IN ITS OWN THREE SLOTS. adrp x16 / ldr x16, [x16, #o]
      / br x16 cost ~40 x86 instructions (x16 through the state, the address tag stripped, then ijmp and lookj's table and
      one shared indirect jmp): 4.7% of the Music app's main thread in the stubs themselves, most of lookj's 6% behind
      them (12-02). The adrp's slot loads the pointer from its address (fixed at conversion) into x16; the ldr's slot
      compares it with the callee seen at conversion and jumps straight to that callee's slot, anything else to ijmp
      as before. The br's slot is never reached. Only where nothing branches to the ldr or the br (no label there), in
      plain slots (not a skill), and the add form (adrp + add + br: a constant) likewise. Nothing here leaves the stub's
      96 bytes but the jump: an earlier link through the overflow area, 100+ MB from its slot, was slower. */
static int stubfold_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_STUBFOLD"); on = !v || atoi(v) > 0; }
    return on;
}
static int is_stub3(uint32_t w0, uint32_t w1, uint32_t w2) {
    return (w0 & 0x9f00001f) == 0x90000010 && ((w1 & 0xffc003ff) == 0xf9400210 || (w1 & 0xffc003ff) == 0x91000210) &&
           w2 == 0xd61f0200;
}
static int emit_stubfold(E *e, const img_t *m, uint64_t A, uint32_t i, int *fall) {
    if (!stubfold_on() || X.tgt || !m->lab || (OPT & OPT_RSP)) return -1;
    uint64_t k = (A - m->tb) / 4;
    int first;
    if (A + 8 < m->tb + m->tlen && is_stub3(i, slot_word(A + 4), slot_word(A + 8))) first = 1;
    else if (A - m->tb >= 4 && A + 4 < m->tb + m->tlen && is_stub3(slot_word(A - 4), i, slot_word(A + 4))) first = 0, k--;
    else return -1;
    if ((m->lab[k + 1] & 1) || (m->lab[k + 2] & 1)) return -1;         /* something branches into its middle */
    uint64_t a0 = m->tb + 4 * k;
    uint32_t w0 = slot_word(a0), w1 = slot_word(a0 + 4);
    int64_t pg = (int64_t)((int32_t)((((w0 >> 29) & 3) | (((w0 >> 5) & 0x7ffff) << 2)) << 11) >> 11);
    uint64_t page = (a0 & ~0xfffull) + ((uint64_t)pg << 12);
    int got = (w1 & 0xffc00000) == 0xf9400000;
    uint64_t at = got ? page + ((w1 >> 10) & 0xfff) * 8 : page + ((w1 >> 10) & 0xfff);
    if (first) {                                                        /* x16 = the pointer (or the constant) */
        if (got) { b1(e, 0x48); b1(e, 0xa1); b8(e, at); }               /* mov rax, [at] */
        else mov_ri(e, RAX, at);
        gst(e, 16, RAX, 1, 0);
        return K_TEMPLATE;                                              /* on into the ldr's slot, rax = x16 */
    }
    if (e->n) return -1;                                                /* the slot holds it whole (30 bytes), never the overflow */
    uint64_t t = got ? stub_target(a0) : at;                            /* the callee now */
    const img_t *tm = t ? img_find(t) : 0;
    uint64_t br = a0 + 8;
    if (tm && in_img(tm, t) && !memcmp(tm->map.g2h, CM->g2h, sizeof CM->g2h) && ((img_t *)m)->ovf_end - m->ovf > 1024) {
        img_t *mw = (img_t *)m;
        uint8_t *cell = (uint8_t *)(((uintptr_t)mw->ovf + 7) & ~(uintptr_t)7);     /* {callee, its slot} */
        uint64_t S = slot_of(tm, t), R = slot_resolve(tm, S);
        { int64_t dr = (int64_t)(R - (ecur(e) + 13)); if (dr == (int32_t)dr) S = R; }   /* its skill, if a rel32 reaches */
        memcpy(cell, &t, 8); memcpy(cell + 8, &S, 8);
        mw->ovf = cell + 16;
        op_rip(e, 1, 0x3b, RAX, (uint64_t)(uintptr_t)cell);              /* cmp rax, [callee] */
        int miss = jcc8(e, 5);
        int64_t d = (int64_t)(S - (ecur(e) + 5));
        if (d == (int32_t)d) jmp_to(e, S);
        else op_rip(e, 0, 0xff, 4, (uint64_t)(uintptr_t)cell + 8);       /* jmp [its slot] */
        fix8(e, miss);
    }
    mov_ri(e, RDX, br); jmp_to(e, m->ijmp);                             /* rax = x16: the br, as it was */
    *fall = 0;
    return K_TEMPLATE;
}
/* STUBCALL (12-02): a skill's BL to an import stub went call -> the skill's way-out thunk -> the stub's adrp slot and
      its padding -> its ldr slot -> the callee's slot -> (patched) the callee's skill: 6.5% of the Music app's samples
      sat in the stubs. Now the BL loads the stub's pointer itself (x16 is left as the stub leaves it), checks it is
      still the callee seen when the skill was made, and calls that callee's slot; a pointer that changed takes the old
      way. Only a plain pointer, into an image with the same map, whose slot a rel32 reaches. ARM2X86_SLOTS_STUBCALL=0:
      off */
extern struct slot_learnst LST;
/* a call's x30 (A + 4) and the guest half of its CALLRET pair, pushed: when x30 has a host register (the shared map)
   the address goes straight into it and is pushed from there, one move fewer on every call */
static void lr_set(E *e, uint64_t ret) { if (CM->g2h[30] >= 0) mov_ri(e, CM->g2h[30], ret); else { mov_ri(e, RCX, ret); set_lr(e, RCX); } }
static void lr_push(E *e) {
    int h = CM->g2h[30];
    if (h >= 0) { rex(e, 0, 0, 0, h, 0); b1(e, 0x50 + ((unsigned)h & 7)); } else b1(e, 0x51);   /* push x30's register / rcx */
}
/* a skill's pointer cells, one per BL (consolidate_in lays them out before the body): a callee no rel32 reaches is
   called through one (12-03: 18,086 of the Music app's 55,000 stub calls in skills were too far and went through
   the stub; the slots of the cache's 1,785 images span more than 2 GB) */
static uint64_t *SKC; static unsigned SKC_N, SKC_MAX;
/* EFS (ARM2X86_SLOTS_EFS=0 turns it off, 12-03): a setter fused with its B.cond saved the flags for everything after
   whenever either way out read them; when only one does, the save goes on that way alone (objc_msgSend's nil test:
   only its rare tagged-pointer branch reads them). The taken way's saves are 16-byte thunks laid out before the body. */
static uint8_t *ESK; static unsigned ESK_N, ESK_MAX;
static int efs_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_EFS"); on = !v || atoi(v) > 0; }
    return on;
}
static int emit_stubcall(E *e, const img_t *m, uint64_t A, uint64_t t) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_STUBCALL"); on = !v || atoi(v) > 0; }
    if (!on || !in_img(m, t) || !in_img(m, t + 8)) return -1;
    uint32_t w0 = slot_word(t), w1 = slot_word(t + 4), w2 = slot_word(t + 8);
    /* an Objective-C selector stub (__objc_stubs: adrp x1 / add x1, x1, #lo, then an import stub to objc_msgSend): the
       selector is a constant, set here, and the send goes straight to objc_msgSend as below. 12-03: the stubs' slots
       were the top plain-slot cost of the Music app's tab switches (UIKit's sends) */
    int sel = 0; uint64_t selv = 0, t0 = t;                             /* sel 1: x1 = selv; 2: x1 = [selv] (an app's selref) */
    if ((w0 & 0x9f00001f) == 0x90000001 && ((w1 & 0xffc003ff) == 0x91000021 || (w1 & 0xffc003ff) == 0xf9400021) && in_img(m, t + 16)) {
        int64_t sp = (int64_t)((int32_t)((((w0 >> 29) & 3) | (((w0 >> 5) & 0x7ffff) << 2)) << 11) >> 11);
        int ld = (w1 & 0xffc003ff) == 0xf9400021;
        selv = (t & ~0xfffull) + ((uint64_t)sp << 12) + ((w1 >> 10) & 0xfff) * (ld ? 8 : 1);
        t += 8; w0 = w2; w1 = slot_word(t + 4); w2 = slot_word(t + 8); sel = 1 + ld;
    }
    if (!is_stub3(w0, w1, w2)) return -1;
    int64_t pg = (int64_t)((int32_t)((((w0 >> 29) & 3) | (((w0 >> 5) & 0x7ffff) << 2)) << 11) >> 11);
    uint64_t page = (t & ~0xfffull) + ((uint64_t)pg << 12);
    int got = (w1 & 0xffc00000) == 0xf9400000;
    uint64_t at = got ? page + ((w1 >> 10) & 0xfff) * 8 : page + ((w1 >> 10) & 0xfff), c = at;
    if (got) {
#ifdef __APPLE__
        mach_vm_size_t n = 0;
        if (mach_vm_read_overwrite(mach_task_self(), at, 8, (mach_vm_address_t)(uintptr_t)&c, &n) || n != 8) return -1;
#else
        memcpy(&c, (const void *)(uintptr_t)at, 8);
#endif
    }
    if (c & 0xff00000000000003ull) { LST.sc[2]++; return -1; }         /* a tag or a misaligned pointer: the old way */
    const img_t *tm = img_find(c);
    if (!tm || !in_img(tm, c) || memcmp(tm->map.g2h, CM->g2h, sizeof CM->g2h)) { LST.sc[2]++; return -1; }
    uint64_t S = slot_of(tm, c);
    int64_t d0 = (int64_t)(S - ecur(e)), d1 = (int64_t)(S - (ecur(e) + 96));
    uint64_t *cell = 0;
    if (d0 != (int32_t)d0 || d1 != (int32_t)d1) {
        if (!SKC || SKC_N >= SKC_MAX) { LST.sc[3]++; return -1; }
        cell = &SKC[SKC_N++];                                           /* too far: through a cell */
        *cell = slot_resolve(tm, S);
    }
    { uint64_t R = slot_resolve(tm, S); int64_t r0 = (int64_t)(R - ecur(e)), r1 = (int64_t)(R - (ecur(e) + 96));
      if (r0 == (int32_t)r0 && r1 == (int32_t)r1) S = R; }              /* the callee's skill, past its slot's jmp */
    LST.sc[0]++;
    if (sel) {                                                          /* x1 = the selector */
        LST.sc[1]++;
        if (sel == 2) { b1(e, 0x48); b1(e, 0xa1); b8(e, selv); } else mov_ri(e, RAX, selv);   /* mov rax, [moffs64] */
        gst(e, 1, RAX, 1, 0);
    }
    lr_set(e, A + 4);
    if (got) { b1(e, 0x48); b1(e, 0xa1); b8(e, at); } else mov_ri(e, RAX, c);   /* mov rax, [the pointer] */
    gst(e, 16, RAX, 1, 0);                                              /* x16, as the stub leaves it */
    int miss = -1;
    if (got) { mov_ri(e, RDX, c); alu_rr(e, 0x39, 1, RAX, RDX); miss = jcc8(e, 5); }
    lr_push(e);                                                         /* the pair */
    if (cell) op_rip(e, 0, 0xff, 2, (uint64_t)(uintptr_t)cell);         /* call [cell] */
    else call_to(e, S);                                                 /* the callee's slot */
    if (got) {
        int jd = jcc8(e, -1);
        fix8(e, miss);
        lr_push(e); call_to(e, branch_to(m, t0));                       /* the pointer changed: through the stub */
        fix8(e, jd);
    }
    return K_TEMPLATE;
}
static int emit_insn(E *e, const img_t *m, uint64_t A, uint32_t i, int *fall) {
    struct a64_dec d;
    int id = a64_spec(i, &d), sf = d.sf;
    *fall = 1;
    ZXD = 0;
    if (!FW_CARRY) fw_drop();
    FW_CARRY = 0;
    { int r = emit_stubfold(e, m, A, i, fall); if (r >= 0) return r; }
    if (OPT & OPT_INPLACE) { int n0 = e->n; unsigned s0 = e->seq; int r = emit_inplace(e, m, A, id, &d, i); if (r >= 0) return r; e->n = n0; if (e->seq != s0) fw_drop(); }   /* only a rewind of something emitted can fool FW */
    switch (id) {
    case A64X_ADR: {
        uint64_t v = d.op ? ((A & ~0xfffULL) + (d.imm << 12)) : (A + d.imm);
        mov_ri(e, RCX, v); gst(e, d.rd, RCX, 1, 0);
        return K_TEMPLATE;
    }
    case A64X_ADDSUB_IMM:
        if (slot_break) d.imm += 1;                 /* the certifier's negative control (slotcert --break) */
        gld(e, RCX, d.rn, 1);
        if (d.imm || d.S) alu_ri(e, d.op ? 5 : 0, sf, RCX, (int32_t)d.imm);
        ZXD = d.imm || d.S;
        if (d.S) { if (!d.op) b1(e, 0xf5); if (!X.fuse_out) flags_save(e); gst(e, d.rd, RCX, sf, 0); }
        else gst(e, d.rd, RCX, sf, 1);
        return K_TEMPLATE;
    case A64X_LOGIC_IMM: {
        static const int EXT[4] = {4, 1, 6, 4};
        gld(e, RCX, d.rn, 0);
        uint64_t mk = d.imm;
        if (!sf || (int64_t)mk == (int32_t)mk) alu_ri(e, EXT[d.op], sf, RCX, (int32_t)(uint32_t)mk);
        else { mov_ri(e, RAX, mk); alu_rr(e, d.op == 1 ? 0x09 : d.op == 2 ? 0x31 : 0x21, 1, RCX, RAX); }
        ZXD = 1;
        if (d.op == 3) { b1(e, 0xf9); if (!X.fuse_out) flags_save(e); gst(e, d.rd, RCX, sf, 0); }
        else gst(e, d.rd, RCX, sf, 1);
        return K_TEMPLATE;
    }
    case A64X_MOVW:
        if (d.op == 0) mov_ri(e, RCX, trw(~d.imm, sf));
        else if (d.op == 2) mov_ri(e, RCX, d.imm);
        else {
            uint64_t keep = ~(0xffffULL << (16 * d.ra));
            gld(e, RCX, d.rd, 0);
            mov_ri(e, RAX, keep); alu_rr(e, 0x21, 1, RCX, RAX);
            mov_ri(e, RAX, d.imm); alu_rr(e, 0x09, 1, RCX, RAX);
        }
        ZXD = d.op != 3;
        gst(e, d.rd, RCX, sf, 0);
        return K_TEMPLATE;
    case A64X_LOGIC_REG: {
        static const int SH[4] = {4, 5, 7, 1};
        gld(e, RCX, d.rm, 0);
        sh_ri(e, SH[d.S], sf, RCX, d.ra);
        if (d.f) unary(e, 2, sf, RCX);
        gld(e, RDX, d.rn, 0);
        alu_rr(e, d.op == 1 ? 0x09 : d.op == 2 ? 0x31 : 0x21, sf, RDX, RCX);
        if (d.op == 3) { b1(e, 0xf9); if (!X.fuse_out) flags_save(e); }
        ZXD = 1;
        gst(e, d.rd, RDX, sf, 0);
        return K_TEMPLATE;
    }
    case A64X_ADDSUB_REG: {
        gld(e, RCX, d.rm, 0);
        if (!d.f) {
            static const int SH[3] = {4, 5, 7};
            sh_ri(e, SH[d.ra], sf, RCX, (unsigned)d.imm);
            gld(e, RDX, d.rn, 0);
        } else {
            switch (d.ra) {
            case 0: op_r(e, 0, 0, 0x0f, 0xb6, RCX, RCX); break;
            case 1: op_r(e, 0, 0, 0x0f, 0xb7, RCX, RCX); break;
            case 2: mov_rr(e, 0, RCX, RCX); break;
            case 4: op_r(e, 1, 0, 0x0f, 0xbe, RCX, RCX); break;
            case 5: op_r(e, 1, 0, 0x0f, 0xbf, RCX, RCX); break;
            case 6: op_r(e, 1, 0, 0x63, -1, RCX, RCX); break;
            default: break;
            }
            sh_ri(e, 4, 1, RCX, (unsigned)d.imm);
            gld(e, RDX, d.rn, 1);
        }
        alu_rr(e, d.op ? 0x29 : 0x01, sf, RDX, RCX);
        ZXD = 1;
        if (d.S) { if (!d.op) b1(e, 0xf5); if (!X.fuse_out) flags_save(e); gst(e, d.rd, RDX, sf, 0); }
        else gst(e, d.rd, RDX, sf, 1);
        return K_TEMPLATE;
    }
    case A64X_CSEL: {
        gld(e, RCX, d.rm, 0);
        if (d.op) unary(e, d.S ? 3 : 2, sf, RCX);
        else if (d.S) { if (X.noflag) lea(e, RCX, mb(RCX, 1)); else alu_ri(e, 0, sf, RCX, 1); }   /* lea: flags stay live */
        gld(e, RDX, d.rn, 0);
        int cc = CC[d.ra];
        if (cc < 0) mov_rr(e, 1, RCX, RDX);
        else { if (!X.fuse_in) flags_load(e); cmov(e, cc, sf, RCX, RDX); }
        ZXD = cc >= 0;
        gst(e, d.rd, RCX, sf, 0);
        return K_TEMPLATE;
    }
    case A64X_MADD:
        gld(e, RAX, d.rn, 0); gld(e, RCX, d.rm, 0);
        imul_rr(e, sf, RAX, RCX);
        gld(e, RDX, d.ra, 0);
        alu_rr(e, d.op ? 0x29 : 0x01, sf, RDX, RAX);
        ZXD = 1;
        gst(e, d.rd, RDX, sf, 0);
        return K_TEMPLATE;
    case A64X_B: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return K_EXIT;
        if (d.op && cr_ok() && X.tgt && stubfold_on()) { int r = emit_stubcall(e, m, A, t); if (r >= 0) { *fall = 1; return r; } }
        if (d.op && cr_ok()) {                                          /* CALLRET: the pair, and the callee by call */
            lr_set(e, A + 4); lr_push(e);
            call_to(e, branch_to(m, t));
            *fall = 1;                                                  /* its return comes back here, to go on at A + 4 */
            return K_TEMPLATE;
        }
        if (d.op) { mov_ri(e, RCX, A + 4); set_lr(e, RCX); }
        jmp_to(e, branch_to(m, t));
        *fall = 0;
        return K_TEMPLATE;
    }
    case A64X_CB: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return K_EXIT;
        gld(e, RCX, d.rd, 0);
        alu_rr(e, 0x85, sf, RCX, RCX);
        jcc_to(e, d.op ? 5 : 4, branch_to(m, t));
        return K_TEMPLATE;
    }
    case A64X_TB: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return K_EXIT;
        gld(e, RCX, d.rd, 0);
        op_r(e, 1, 0, 0x0f, 0xba, 4, RCX); b1(e, d.ra);                    /* bt rcx, bit */
        jcc_to(e, d.op ? 2 : 3, branch_to(m, t));
        return K_TEMPLATE;
    }
    case A64X_BCOND: {
        uint64_t t = A + d.imm;
        if (!in_img(m, t)) return K_EXIT;
        int cc = CC[d.ra];
        if (cc < 0) { jmp_to(e, branch_to(m, t)); *fall = 0; return K_TEMPLATE; }
        if (!X.fuse_in) flags_load(e);
        uint64_t to = branch_to(m, t);
        if (X.edge == 1 && ESK && ESK_N < ESK_MAX) {                    /* the save on the way there, in a thunk */
            E th; th.n = 0; th.va = (uint64_t)(uintptr_t)(ESK + 16 * ESK_N++);
            flags_save(&th); jmp_to(&th, to);
            memcpy((void *)(uintptr_t)th.va, th.buf, (size_t)th.n);
            to = th.va;
        }
        jcc_to(e, cc, to);
        if (X.edge == 2) flags_save(e);                                 /* not taken: EFLAGS still the setter's */
        return K_TEMPLATE;
    }
    case A64X_LDST_REG: {
        int V = d.f & 1, is_load = (d.f >> 1) & 1, sign = (d.f >> 2) & 1, to64 = (d.f >> 3) & 1, prfm = (d.f >> 4) & 1;
        int64_t off; int wb;
        if (V) {                                                    /* B H S D Q: a load zero-extends to 128 bits */
            M a = ldst_addr(e, &d, 0, &off, &wb);
            if (is_load) v_load(e, a, d.sf, d.rd); else v_store(e, a, d.sf, d.rd);
            wback(e, &d, wb, off);
            return K_TEMPLATE;
        }
        M a = ldst_addr(e, &d, 0, &off, &wb);
        if (!prfm) {
            if (is_load) { load_n(e, RAX, a, d.sf, sign, to64); ZXD = 1; gst(e, d.rd, RAX, sign ? to64 : d.sf == 8, 0); }
            else { gld(e, RAX, d.rd, 0); store_n(e, a, RAX, d.sf); }
        }
        wback(e, &d, wb, off);
        return K_TEMPLATE;
    }
    case A64X_LDST_PAIR: {
        int V = d.f & 1, L = (d.f >> 1) & 1, sign = (d.f >> 2) & 1;
        int64_t off; int wb;
        M a = ldst_addr(e, &d, 1, &off, &wb);
        M a2 = a; a2.disp += d.sf;
        if (V) {
            if (L) { v_load(e, a, d.sf, d.rd); v_load(e, a2, d.sf, d.ra); }
            else { v_store(e, a, d.sf, d.rd); v_store(e, a2, d.sf, d.ra); }
            wback(e, &d, wb, off);
            return K_TEMPLATE;
        }
        if (L) {
            load_n(e, RAX, a, d.sf, sign, 1); load_n(e, RDX, a2, d.sf, sign, 1);
            int w = sign ? 1 : d.sf == 8;
            ZXD = 1; gst(e, d.rd, RAX, w, 0); ZXD = 1; gst(e, d.ra, RDX, w, 0);
        } else {
            gld(e, RAX, d.rd, 0); gld(e, RDX, d.ra, 0);
            store_n(e, a, RAX, d.sf); store_n(e, a2, RDX, d.sf);
        }
        wback(e, &d, wb, off);
        return K_TEMPLATE;
    }
    default: break;
    }

    /* forms the interpreter does not pre-decode but compilers emit everywhere */
    { int k = emit_fpsimd(e, m, A, i); if (k >= 0) return k; }
    { int n0 = e->n; unsigned s0 = e->seq; int k = emit_simd_vimage(e, m, A, i); if (k >= 0) return k; e->n = n0; if (e->seq != s0) fw_drop(); }
    unsigned rd = B(i, 4, 0), rn = B(i, 9, 5), rm = B(i, 20, 16);
    sf = (int)BIT(i, 31);
    unsigned D = sf ? 64 : 32;
    if (B(i, 28, 23) == 0x26) {                                     /* bitfield: SBFM / UBFM / BFM */
        unsigned opc = B(i, 30, 29), N = BIT(i, 22), immr = B(i, 21, 16), imms = B(i, 15, 10);
        if ((opc == 0 || opc == 2) && N == (unsigned)sf && (sf || (immr < 32 && imms < 32))) {
            int ext = opc == 0 ? 7 : 5;
            gld(e, RCX, (int)rn, 0);
            if (imms >= immr) { unsigned w = imms - immr + 1; sh_ri(e, 4, sf, RCX, D - 1 - imms); sh_ri(e, ext, sf, RCX, D - w); }
            else { unsigned w = imms + 1; sh_ri(e, 4, sf, RCX, D - w); sh_ri(e, ext, sf, RCX, immr - imms - 1); }
            gst(e, (int)rd, RCX, sf, 0);
            return K_TEMPLATE;
        }
        if (opc == 1 && N == (unsigned)sf && (sf || (immr < 32 && imms < 32))) {   /* BFM: BFXIL / BFI (11-30 census: 6% of Music's helper) */
            if (imms >= immr) {                                     /* BFXIL: Rn's bits imms..immr into Rd's bottom */
                unsigned w = imms - immr + 1; uint64_t mk = w >= 64 ? ~0ull : (1ull << w) - 1;
                gld(e, RCX, (int)rn, 0); sh_ri(e, 5, 1, RCX, immr);
                mov_ri(e, RAX, mk); alu_rr(e, 0x21, 1, RCX, RAX);
                mov_ri(e, RAX, ~mk);
            } else {                                                /* BFI: Rn's bottom imms+1 bits into Rd at D - immr */
                unsigned w = imms + 1, lsb = D - immr; uint64_t mk = (1ull << w) - 1;
                gld(e, RCX, (int)rn, 0);
                mov_ri(e, RAX, mk); alu_rr(e, 0x21, 1, RCX, RAX); sh_ri(e, 4, 1, RCX, lsb);
                mov_ri(e, RAX, ~(mk << lsb));
            }
            gld(e, RDX, (int)rd, 0);
            alu_rr(e, 0x21, 1, RDX, RAX); alu_rr(e, 0x09, 1, RDX, RCX);   /* Rd & ~field | the field */
            gst(e, (int)rd, RDX, sf, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;
    }
    if (B(i, 30, 29) == 0 && B(i, 28, 23) == 0x27 && !BIT(i, 21)) {  /* EXTR (ROR immediate) */
        unsigned N = BIT(i, 22), lsb = B(i, 15, 10);
        if (N == (unsigned)sf && (sf || lsb < 32)) {
            gld(e, RCX, (int)rm, 0); gld(e, RDX, (int)rn, 0);
            if (lsb) { op_r(e, sf, 0, 0x0f, 0xac, RDX, RCX); b1(e, lsb); }   /* shrd rcx, rdx, lsb */
            gst(e, (int)rd, RCX, sf, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;
    }
    if (B(i, 28, 24) == 0x1b && B(i, 30, 29) == 0 && sf) {         /* 3-source: long multiplies and high halves */
        unsigned op31 = B(i, 23, 21), o0 = BIT(i, 15), ra = B(i, 14, 10);
        if (op31 == 1 || op31 == 5) {                               /* SMADDL SMSUBL UMADDL UMSUBL */
            gld(e, RAX, (int)rn, 0); gld(e, RCX, (int)rm, 0);
            if (op31 == 1) { op_r(e, 1, 0, 0x63, -1, RAX, RAX); op_r(e, 1, 0, 0x63, -1, RCX, RCX); }
            else { mov_rr(e, 0, RAX, RAX); mov_rr(e, 0, RCX, RCX); }
            imul_rr(e, 1, RAX, RCX);
            gld(e, RDX, (int)ra, 0);
            alu_rr(e, o0 ? 0x29 : 0x01, 1, RDX, RAX);
            gst(e, (int)rd, RDX, 1, 0);
            return K_TEMPLATE;
        }
        if ((op31 == 2 || op31 == 6) && !o0) {                       /* SMULH / UMULH */
            gld(e, RAX, (int)rn, 0); gld(e, RCX, (int)rm, 0);
            unary(e, op31 == 2 ? 5 : 4, 1, RCX);
            gst(e, (int)rd, RDX, 1, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;
    }
    if (!BIT(i, 30) && !BIT(i, 29) && B(i, 28, 21) == 0xd6) {     /* 2-source */
        unsigned opc = B(i, 15, 10);
        if (opc >= 8 && opc <= 11) {                                /* LSLV LSRV ASRV RORV: x86 masks the count the same way */
            static const int SH[4] = {4, 5, 7, 1};
            gld(e, RCX, (int)rm, 0); gld(e, RAX, (int)rn, 0);
            sh_rcl(e, SH[opc - 8], sf, RAX);
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        if (opc == 2 || opc == 3) {                                 /* UDIV / SDIV: x/0 = 0, MIN/-1 = MIN, no traps */
            gld(e, RCX, (int)rm, 0); gld(e, RAX, (int)rn, 0);
            alu_rr(e, 0x85, sf, RCX, RCX);
            int jz = jcc8(e, 4), jm1 = 0, jd1;
            if (opc == 3) {
                alu_ri(e, 7, sf, RCX, -1);
                int jn = jcc8(e, 5);
                unary(e, 3, sf, RAX);
                jm1 = jcc8(e, -1);
                fix8(e, jn);
                if (sf) b1(e, 0x48);
                b1(e, 0x99);                                         /* cqo / cdq */
                unary(e, 7, sf, RCX);
            } else {
                alu_rr(e, 0x31, 0, RDX, RDX);
                unary(e, 6, sf, RCX);
            }
            jd1 = jcc8(e, -1);
            fix8(e, jz);
            alu_rr(e, 0x31, 0, RAX, RAX);
            fix8(e, jd1); if (opc == 3) fix8(e, jm1);
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;
    }
    if (BIT(i, 30) && !BIT(i, 29) && B(i, 28, 21) == 0xd6 && B(i, 20, 16) == 0) {   /* 1-source */
        unsigned opc = B(i, 15, 10);
        if (opc == 4 && slot_has_lzcnt()) {                         /* CLZ */
            gld(e, RCX, (int)rn, 0);
            b1(e, 0xf3); op_r(e, sf, 0, 0x0f, 0xbd, RAX, RCX);      /* lzcnt */
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        if ((sf && opc == 3) || (!sf && opc == 2)) {                /* REV */
            gld(e, RAX, (int)rn, 0);
            rex(e, sf, 0, 0, RAX, 0); b1(e, 0x0f); b1(e, 0xc8);
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        if (sf && opc == 2) {                                       /* REV32: bswap, then the two words back in place */
            gld(e, RAX, (int)rn, 0);
            rex(e, 1, 0, 0, RAX, 0); b1(e, 0x0f); b1(e, 0xc8);
            sh_ri(e, 0, 1, RAX, 32);
            gst(e, (int)rd, RAX, 1, 0);
            return K_TEMPLATE;
        }
        if (opc == 1) {                                             /* REV16: the bytes of each halfword swapped (12-03 playback census: 3%) */
            gld(e, RAX, (int)rn, 0);
            mov_ri(e, RDX, sf ? 0x00ff00ff00ff00ffull : 0x00ff00ffu);
            mov_rr(e, sf, RCX, RAX);
            sh_ri(e, 5, sf, RAX, 8); alu_rr(e, 0x21, sf, RAX, RDX);
            alu_rr(e, 0x21, sf, RCX, RDX); sh_ri(e, 4, sf, RCX, 8);
            alu_rr(e, 0x09, sf, RAX, RCX);
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        if (opc == 0) {                                             /* RBIT: the bytes reversed, then the bits of each */
            /* 12-02 census: 14% of the Music app's helper calls, 5% of backboardd's (rbit + clz is the arm64 ctz) */
            static const uint64_t MK[3] = {0x0f0f0f0f0f0f0f0full, 0x3333333333333333ull, 0x5555555555555555ull};
            gld(e, RAX, (int)rn, 0);
            rex(e, sf, 0, 0, RAX, 0); b1(e, 0x0f); b1(e, 0xc8);     /* bswap */
            for (int k = 0; k < 3; k++) {
                int sh = 4 >> k;
                mov_ri(e, RDX, sf ? MK[k] : (uint32_t)MK[k]);
                mov_rr(e, sf, RCX, RAX);
                sh_ri(e, 5, sf, RAX, sh); alu_rr(e, 0x21, sf, RAX, RDX);   /* (x >> sh) & m */
                alu_rr(e, 0x21, sf, RCX, RDX); sh_ri(e, 4, sf, RCX, sh);   /* (x & m) << sh */
                alu_rr(e, 0x09, sf, RAX, RCX);
            }
            gst(e, (int)rd, RAX, sf, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;
    }
    if ((i & 0x1fe0fc00) == 0x1a000000) {                          /* ADC ADCS SBC SBCS (12-02 census: 7% of the Music app's helper calls) */
        /* the image keeps the carry in borrow form (CF = NOT C): sbb takes it as it is, adc after a cmc; ADCS's carry
           out goes back to that form by another cmc, SBCS's borrow is already in it */
        int sub = (int)BIT(i, 30), S = (int)BIT(i, 29);
        gld(e, RCX, (int)rn, 0); gld(e, RDX, (int)rm, 0);
        flags_load(e);
        if (!sub) b1(e, 0xf5);
        alu_rr(e, sub ? 0x19 : 0x11, sf, RCX, RDX);
        if (S) { if (!sub) b1(e, 0xf5); flags_save(e); }
        gst(e, (int)rd, RCX, sf, 0);
        return K_TEMPLATE;
    }
    if (BIT(i, 29) && B(i, 28, 21) == 0xd2 && !BIT(i, 10) && !BIT(i, 4)) {   /* CCMP / CCMN, register and immediate */
        int isimm = (int)BIT(i, 11), sub = (int)BIT(i, 30);
        unsigned cond = B(i, 15, 12), nzcv = B(i, 3, 0);
        gld(e, RCX, (int)rn, 0);
        if (!isimm) gld(e, RDX, (int)rm, 0);
        int cc = CC[cond], jn = 0;
        if (cc >= 0) { flags_load(e); jn = jcc8(e, cc ^ 1); }
        if (sub) { if (isimm) alu_ri(e, 7, sf, RCX, (int32_t)rm); else alu_rr(e, 0x39, sf, RCX, RDX); }
        else { if (isimm) alu_ri(e, 0, sf, RCX, (int32_t)rm); else alu_rr(e, 0x01, sf, RCX, RDX); b1(e, 0xf5); }
        flags_save(e);
        if (cc >= 0) {
            int jd = jcc8(e, -1);
            fix8(e, jn);
            op_m(e, 0, 0, 0, 0xc7, -1, 0, mb(RBX, OFF_NZ));     /* 32-bit, so the next flag load forwards from it */
            b4(e, img_of(nzcv >> 3, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1));
            fix8(e, jd);
        }
        return K_TEMPLATE;
    }
    if (B(i, 31, 25) == 0x6b) {                                     /* BR / BLR / RET and their authenticated forms */
        unsigned opc = B(i, 24, 21), op2 = B(i, 20, 16), op3 = B(i, 15, 10), op4 = B(i, 4, 0);
        int auth = op3 == 2 || op3 == 3;
        if (op2 != 0x1f || (!auth && op3 != 0)) return K_EXIT;
        int reg;
        if (opc == 0 || opc == 1) { if (op4 != (auth ? 0x1fu : 0u)) return K_EXIT; reg = (int)rn; }
        else if (opc == 2) { if (auth) { if (rn != 0x1f || op4 != 0x1f) return K_EXIT; reg = 30; } else { if (op4) return K_EXIT; reg = (int)rn; } }
        else return K_EXIT;
        if (opc == 2 && cr_on()) {                                      /* CALLRET: the top pair's, by ret */
            /* a learned leaf with a map of its own goes back to the shared one first: its return lands in code that
               has that map (12-02: a closure learned as a leaf left every call's pair, and Swift's split loop filled
               the host stack) */
            const struct rmap *was = CM;
            if (!cr_ok()) { remap(e, CM, &FIXED_MAP); CM = &FIXED_MAP; }
            gld(e, RAX, reg, 0);
            op_m(e, 0, 1, 0, 0x3b, -1, RAX, mb(RSP, 8));                /* cmp rax, [rsp + 8] */
            int miss = jcc8(e, 5);
            b1(e, 0xc2); b1(e, 8); b1(e, 0);                            /* ret 8 */
            fix8(e, miss);
            mov_ri(e, RDX, A); jmp_to(e, m->retmiss);
            CM = was;
            *fall = 0;
            return K_TEMPLATE;
        }
        if (X.tgt && opc == 0 && NJT)
            for (int q = 0; q < NJT; q++)
                if (JTS[q].a == A) { emit_jt(e, m, A, reg, &JTS[q]); *fall = 0; return K_TEMPLATE; }
        if (X.tgt && ilk_on() && (opc == 1 ? cr_ok() && m->icallf : cr_on() && m->ijmpf)) {
            emit_ilk(e, m, A, reg, opc == 1);
            *fall = opc == 1;
            return K_TEMPLATE;
        }
        gld(e, RAX, reg, 0);
        mov_ri(e, RDX, A);
        if (opc == 1 && cr_ok()) {                                      /* CALLRET: the pair, then icall by call */
            lea(e, RCX, mb(RDX, 4)); b1(e, 0x51);                       /* push rcx */
            call_to(e, m->icall);
            *fall = 1;
            return K_TEMPLATE;
        }
        jmp_to(e, opc == 1 ? m->icall : m->ijmp);
        *fall = 0;
        return K_TEMPLATE;
    }

    /* THE SWIFT RUNTIME'S LOADS AND ATOMICS (11-30 census of Music on slots: LDAPR 30%, CAS 10-15%, LDR literal 5-10%,
          LDADD 3% of what the helper ran). Each is the interpreter's own definition (a64_ldst.c): the old value comes
          back zero-extended, the address drops its top byte, and a locked x86 op is stronger than any of the orderings. */
    if ((i & 0x3ffffc00) == 0x38bfc000) {                           /* LDAPR / LDAPRB / LDAPRH: x86 loads are acquire already */
        unsigned n = 1u << B(i, 31, 30);
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        load_n(e, RAX, mb(RCX, 0), n, 0, 0);
        ZXD = n < 8; gst(e, (int)rd, RAX, n == 8, 0);
        return K_TEMPLATE;
    }
    if (B(i, 29, 27) == 0x03 && !BIT(i, 26) && B(i, 25, 24) == 0 && B(i, 31, 30) < 3) {    /* LDR Wt / Xt / LDRSW (literal) */
        unsigned opc = B(i, 31, 30);
        mov_ri(e, RCX, A + (sx(B(i, 23, 5), 19) << 2));
        load_n(e, RAX, mb(RCX, 0), opc == 1 ? 8 : 4, opc == 2, opc != 0);
        ZXD = opc == 0; gst(e, (int)rd, RAX, opc != 0, 0);
        return K_TEMPLATE;
    }
    /* LDAR LDLAR / STLR STLLR: the acquire load is a plain one; the release store is xchg, a seq_cst store, because it must
       stay ordered before a later LDAR from another address and a plain x86 store can be passed by that load (a64_st_sc) */
    if (B(i, 29, 24) == 0x08 && BIT(i, 23) && !BIT(i, 21) && B(i, 20, 16) == 0x1f && B(i, 14, 10) == 0x1f) {
        unsigned n = 1u << B(i, 31, 30);
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        if (BIT(i, 22)) { load_n(e, RAX, mb(RCX, 0), n, 0, 0); ZXD = n < 8; gst(e, (int)rd, RAX, n == 8, 0); }
        else { gld(e, RAX, (int)rd, 0); op_m(e, n == 2, n == 8, 0, n == 1 ? 0x86 : 0x87, -1, RAX, mb(RCX, 0)); }
        return K_TEMPLATE;
    }
    /* LDXR LDAXR / STXR STLXR (one register): the interpreter's reservation, kept in the same state fields (a64_ldst.c):
       LDXR records the tagged address, the value, the size and pair = 0; STXR succeeds only if all of them match and
       memory still holds the value, decided by one lock cmpxchg (which also orders it like STLXR); either way the
       reservation is gone after, and Ws = 0 on success, 1 on failure */
    if (B(i, 29, 24) == 0x08 && !BIT(i, 23) && !BIT(i, 21)) {
        unsigned n = 1u << B(i, 31, 30);
        int32_t xa = (int32_t)offsetof(a64, excl_addr), xv = (int32_t)offsetof(a64, excl_val), xs = (int32_t)offsetof(a64, excl_size);
        _Static_assert(offsetof(a64, excl_pair) == offsetof(a64, excl_size) + 4 && offsetof(a64, excl_size) % 8 == 0, "excl_size, excl_pair: one qword");
        if (BIT(i, 22)) {
            if (rm != 0x1f) return K_HELPER;                        /* LDXR with Rs != 31 is unallocated: the interpreter says so */
            gld(e, RCX, (int)rn, 1);
            st64(e, mb(RBX, xa), RCX);
            if (tbi_base((int)rn)) tbi_rcx(e);
            load_n(e, RAX, mb(RCX, 0), n, 0, 0);
            st64(e, mb(RBX, xv), RAX);
            op_m(e, 0, 1, 0, 0xc7, -1, 0, mb(RBX, xs)); b4(e, n);  /* mov qword [excl_size], n: size n, pair 0 (adjacent ints) */
            ZXD = n < 8; gst(e, (int)rd, RAX, n == 8, 0);
            return K_TEMPLATE;
        }
        gld(e, RCX, (int)rn, 1);
        op_m(e, 0, 1, 0, 0x39, -1, RCX, mb(RBX, xa)); int j1 = jcc8(e, 5);              /* the address */
        op_m(e, 0, 1, 0, 0x81, -1, 7, mb(RBX, xs)); b4(e, n); int j2 = jcc8(e, 5);       /* the size, and not a pair (one qword) */
        if (tbi_base((int)rn)) tbi_rcx(e);
        ld64(e, RAX, mb(RBX, xv));
        gld(e, RDX, (int)rd, 0);
        b1(e, 0xf0); op_m(e, n == 2, n == 8, 0, 0x0f, n == 1 ? 0xb0 : 0xb1, RDX, mb(RCX, 0));   /* lock cmpxchg */
        op_m(e, 0, 0, 0, 0xc7, -1, 0, mb(RBX, xs)); b4(e, 0);  /* the reservation is gone (mov keeps ZF) */
        b1(e, 0x0f); b1(e, 0x95); b1(e, 0xc0);                  /* setne al */
        op_r(e, 0, 0, 0x0f, 0xb6, RAX, RAX);                    /* movzx eax, al: 0 stored, 1 not */
        int jd = jcc8(e, -1);
        fix8(e, j1); fix8(e, j2);
        op_m(e, 0, 0, 0, 0xc7, -1, 0, mb(RBX, xs)); b4(e, 0);
        mov_ri(e, RAX, 1);
        fix8(e, jd);
        ZXD = 1; gst(e, (int)rm, RAX, 0, 0);
        return K_TEMPLATE;
    }
    if (B(i, 29, 24) == 0x08 && BIT(i, 23) && BIT(i, 21) && B(i, 14, 10) == 0x1f) {   /* CAS / CASA / CASL / CASAL, every size */
        unsigned sz = B(i, 31, 30);
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        gld(e, RAX, (int)rm, 0);                                    /* Rs: expected, and where the old value goes */
        gld(e, RDX, (int)rd, 0);                                    /* Rt: the new value */
        b1(e, 0xf0);                                                /* lock cmpxchg [rcx], dl/dx/edx/rdx */
        op_m(e, sz == 1, sz == 3, 0, 0x0f, sz == 0 ? 0xb0 : 0xb1, RDX, mb(RCX, 0));
        if (sz < 2) op_r(e, 0, 0, 0x0f, sz ? 0xb7 : 0xb6, RAX, RAX);   /* movzx eax, al / ax */
        /* a 32-bit success leaves rax as Rs was loaded, top half and all: only movzx counts as zero-extended */
        ZXD = sz < 2; gst(e, (int)rm, RAX, sz == 3, 0);
        return K_TEMPLATE;
    }
    /* CASP CASPA CASPL CASPAL: 0 sz 001000 0 L 1 Rs o0 11111 Rn Rt, Rs and Rt even (12-02: the helper's most frequent
       instruction left in an app switching tabs, the Swift runtime's). The old pair goes to Rs, Rs+1 either way, as the
       interpreter's a64_casp does. 64-bit: lock cmpxchg16b compares rdx:rax and writes rcx:rbx, and rbx is the state:
       the new low word rides the stack while rbx is lent out, the address is in rsi (saved); a misaligned pair (which the
       architecture faults and cmpxchg16b would too) goes to the helper. 32-bit: one 8-byte lock cmpxchg. */
    if (!BIT(i, 31) && B(i, 29, 23) == 0x10 && BIT(i, 21) && B(i, 14, 10) == 0x1f && !(rm & 1) && !(rd & 1) && rm < 30 && rd < 30) {
        unsigned rs = rm, rt = rd;
        if (BIT(i, 30)) {
            b1(e, 0x56);                                            /* push rsi */
            gld(e, RAX, (int)rs, 0); gld(e, RDX, (int)rs + 1, 0); gld(e, RCX, (int)rt + 1, 0);
            int ht = CM->g2h[rt];
            if (ht >= 0) { rex(e, 0, 0, 0, ht, 0); b1(e, 0x50 + ((unsigned)ht & 7)); }   /* push Xt */
            else op_m(e, 0, 0, 0, 0xff, -1, 6, mb(RBX, goff((int)rt)));                  /* push qword [Xt] */
            gld(e, RSI, (int)rn, 1);
            if (tbi_base((int)rn)) tbi_reg(e, RSI);
            b1(e, 0xf7); b1(e, 0xc6); b4(e, 15);                    /* test esi, 15 */
            int jmis = jcc8(e, 5);
            b1(e, 0x53);                                            /* push rbx */
            ld64(e, RBX, mb(RSP, 8));                               /* rbx = Xt */
            b1(e, 0xf0); b1(e, 0x48); b1(e, 0x0f); b1(e, 0xc7); b1(e, 0x0e);   /* lock cmpxchg16b [rsi] */
            b1(e, 0x5b);                                            /* pop rbx: the state again */
            alu_ri(e, 0, 1, RSP, 8);                                /* Xt off the stack */
            b1(e, 0x5e);                                            /* pop rsi */
            gst(e, (int)rs, RAX, 1, 0); gst(e, (int)rs + 1, RDX, 1, 0);
            int jd = jcc8(e, -1);
            fix8(e, jmis);
            alu_ri(e, 0, 1, RSP, 8); b1(e, 0x5e);                   /* the same stack, then the interpreter's way */
            emit_helper_call(e, m, A);
            fix8(e, jd);
            return K_TEMPLATE;
        }
        gld(e, RAX, (int)rs, 0); mov_rr(e, 0, RAX, RAX);           /* expected: Ws | Ws+1 << 32 */
        gld(e, RCX, (int)rs + 1, 0); sh_ri(e, 4, 1, RCX, 32); alu_rr(e, 0x09, 1, RAX, RCX);
        gld(e, RDX, (int)rt, 0); mov_rr(e, 0, RDX, RDX);           /* new: Wt | Wt+1 << 32 */
        gld(e, RCX, (int)rt + 1, 0); sh_ri(e, 4, 1, RCX, 32); alu_rr(e, 0x09, 1, RDX, RCX);
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        b1(e, 0xf0); op_m(e, 0, 1, 0, 0x0f, 0xb1, RDX, mb(RCX, 0));   /* lock cmpxchg [rcx], rdx */
        mov_rr(e, 1, RDX, RAX); sh_ri(e, 5, 1, RDX, 32);
        gst(e, (int)rs, RAX, 0, 0); gst(e, (int)rs + 1, RDX, 0, 0);
        return K_TEMPLATE;
    }
    if (B(i, 29, 27) == 0x07 && !BIT(i, 26) && B(i, 25, 24) == 0 && BIT(i, 21) && B(i, 11, 10) == 0 && B(i, 14, 12) == 0) {
        unsigned sz = B(i, 31, 30); int swp = (int)BIT(i, 15);    /* LDADD (and STADD: Rt = zr) / SWP, every size */
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        gld(e, RAX, (int)rm, 0);
        if (swp) op_m(e, sz == 1, sz == 3, 0, sz == 0 ? 0x86 : 0x87, -1, RAX, mb(RCX, 0));          /* xchg: locked by itself */
        else { b1(e, 0xf0); op_m(e, sz == 1, sz == 3, 0, 0x0f, sz == 0 ? 0xc0 : 0xc1, RAX, mb(RCX, 0)); }   /* lock xadd */
        if (sz < 2) op_r(e, 0, 0, 0x0f, sz ? 0xb7 : 0xb6, RAX, RAX);
        ZXD = sz < 3; gst(e, (int)rd, RAX, sz == 3, 0);
        return K_TEMPLATE;
    }
    /* LDCLR LDEOR LDSET (and their ST forms, Rt = zr), every size and ordering: the old value, by a lock cmpxchg loop
       (x86 has no fetch-or); a locked op is stronger than any of the orderings. 12-02 census: 7% of the Music app's
       helper calls (LDSETAL / LDCLRAL in the Swift runtime's flag words) */
    if (B(i, 29, 27) == 0x07 && !BIT(i, 26) && B(i, 25, 24) == 0 && BIT(i, 21) && B(i, 11, 10) == 0 && !BIT(i, 15) &&
        B(i, 14, 12) >= 1 && B(i, 14, 12) <= 3) {
        unsigned sz = B(i, 31, 30), op = B(i, 14, 12);             /* 1 CLR (and not) 2 EOR 3 SET (or) */
        int w = sz == 3, p16 = sz == 1;
        gld(e, RCX, (int)rn, 1);
        if (tbi_base((int)rn)) tbi_rcx(e);
        if (sz < 2) op_m(e, 0, 0, 0, 0x0f, sz ? 0xb7 : 0xb6, RAX, mb(RCX, 0));   /* movzx */
        else op_m(e, 0, w, 0, 0x8b, -1, RAX, mb(RCX, 0));
        int top = e->n;
        gld(e, RDX, (int)rm, 0);
        if (op == 1) unary(e, 2, 1, RDX);                           /* not rdx */
        alu_rr(e, op == 1 ? 0x21 : op == 2 ? 0x31 : 0x09, 1, RDX, RAX);
        b1(e, 0xf0); op_m(e, p16, w, 0, 0x0f, sz == 0 ? 0xb0 : 0xb1, RDX, mb(RCX, 0));   /* lock cmpxchg */
        b1(e, 0x75); b1(e, (uint8_t)(top - (e->n + 1)));            /* jne: rax holds what memory has now */
        if (sz < 2) op_r(e, 0, 0, 0x0f, sz ? 0xb7 : 0xb6, RAX, RAX);
        ZXD = sz < 3; gst(e, (int)rd, RAX, sz == 3, 0);
        return K_TEMPLATE;
    }

    /* everything else: the interpreter, from inside the slot, or a clean exit */
    unsigned op0 = B(i, 28, 25);
    if ((op0 & 0xe) == 0xa) {                                       /* branches, exceptions, system */
        if (i == 0xd4001001 && mtime_on()) { emit_svc_time(e, m, A); return K_TEMPLATE; }   /* SVC #0x80: the clock inline */
        if (B(i, 31, 24) == 0xd4) return K_EXIT;                    /* SVC BRK HLT */
        if (B(i, 30, 26) == 0x05 || B(i, 30, 25) == 0x1a || B(i, 30, 25) == 0x1b || B(i, 31, 25) == 0x2a) return K_EXIT;
        if ((i & 0xfffff09f) == 0xd503309f && (B(i, 7, 5) == 4 || B(i, 7, 5) == 5)) {   /* DSB / DMB */
            unsigned dom = B(i, 9, 8);                              /* the CRm option's low bits: 01 LD, 10 ST, 11 or 00 full */
            if (dom == 3 || dom == 0) { b1(e, 0x0f); b1(e, 0xae); b1(e, 0xf0); }   /* mfence: x86 lets a load pass an older store */
            return K_TEMPLATE;                                      /* LD-only / ST-only: TSO orders those already */
        }
        if ((i & 0xfffff0ff) == 0xd50330df) { b1(e, 0xf3); b1(e, 0x90); return K_TEMPLATE; }
        /* MRS / MSR FPCR FPSR: the state's words, as the interpreter's (it keeps them, the host's MXCSR is not touched) */
        if ((i & 0xffdfffc0) == 0xd51b4400) {
            int32_t off = BIT(i, 5) ? (int32_t)offsetof(a64, fpsr) : (int32_t)offsetof(a64, fpcr);
            if (BIT(i, 21)) { ld64(e, RAX, mb(RBX, off)); gst(e, (int)rd, RAX, 1, 0); }
            else { gld(e, RAX, (int)rd, 0); st64(e, mb(RBX, off), RAX); }
            return K_TEMPLATE;
        }   /* ISB: nothing on x86 (a64_brsys); a pause, as it sits in spin loops */
        /* MRS Xt, TPIDR_EL0: in full-guest mode the CPU number, as the interpreter's pthread_cpu_number_np, which on x86
           is the IDT limit's low 12 bits (sidt below the host stack pointer). 12-03 playback census: 3% */
        if ((i & 0xffffffe0) == 0xd53bd040 && a2x_fullguest_on() && !(OPT & OPT_RSP)) {
            op_m(e, 0, 0, 0, 0x0f, 0x01, 1, mb(RSP, -16));          /* sidt [rsp - 16] */
            op_m(e, 0, 0, 0, 0x0f, 0xb7, RAX, mb(RSP, -16));        /* movzx eax, word [rsp - 16] */
            alu_ri(e, 4, 0, RAX, 0xfff);
            gst(e, (int)rd, RAX, 1, 0);
            return K_TEMPLATE;
        }
        if ((i & 0xffffffe0) == 0xd53bd060) {                       /* MRS Xt, TPIDRRO_EL0: the TSD base (a64_brsys), 9-16% of the helper */
            ld64(e, RAX, mb(RBX, (int32_t)offsetof(a64, tsd)));
            gst(e, (int)rd, RAX, 1, 0);
            return K_TEMPLATE;
        }
        return K_HELPER;                                            /* hints, barriers, MRS/MSR, SYS */
    }
    if (op0 == 0 || op0 == 1 || op0 == 2 || op0 == 3) return K_EXIT;   /* UDF, unallocated, SVE */
    return K_HELPER;
}

/* PADDING IS EXECUTED: control falls through it into the next slot on every instruction. One-byte NOPs made
      that ~20 instructions of padding per guest instruction (measured on the PC: 7.1x native). Intel's recommended
      multi-byte NOPs keep it to at most three. */
static void nopfill(uint8_t *p, int n) {
    static const uint8_t NOP[12][11] = {
        {0}, {0x90}, {0x66, 0x90}, {0x0f, 0x1f, 0x00}, {0x0f, 0x1f, 0x40, 0x00}, {0x0f, 0x1f, 0x44, 0x00, 0x00},
        {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00}, {0x0f, 0x1f, 0x80, 0, 0, 0, 0}, {0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0},
        {0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}, {0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0},
        {0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0},
    };
    while (n > 0) { int k = n > 11 ? 11 : n; memcpy(p, NOP[k], (size_t)k); p += k; n -= k; }
}

/* Place one instruction's code: in its slot if it fits, else in the overflow area with a jump from the slot. */
/* THE PATCHABLE LABEL: a 5-byte NOP at offset 0 of a 32-byte-aligned slot. Consolidation replaces exactly these
      five bytes with `jmp skill` in one aligned 8-byte store (the other three bytes are rewritten with themselves). */
static const uint8_t LABNOP[5] = {0x0f, 0x1f, 0x44, 0x00, 0x00};
/* SLOT_MAPFILE=<path>: where generated code came from, for a sampling profiler (images and skills) */
static FILE *mapf(void) {
    static FILE *f; static int tried;
    /* SLOT_MAPFILE=<path>, a "%d" in it the pid: set for a daemon through launchctl, every process started meanwhile
       opens it too, and one shared file came out overwritten (12-03) */
    if (!tried) {
        tried = 1;
        const char *p = getenv("SLOT_MAPFILE");
        if (p) {
            char path[1024]; const char *pc = strstr(p, "%d");
            if (pc) snprintf(path, sizeof path, "%.*s%d%s", (int)(pc - p), p, (int)getpid(), pc + 2);
            else snprintf(path, sizeof path, "%s", p);
            f = fopen(path, "w");
        }
    }
    return f;
}
#define CNT_NEVER 0x7fffffffu
/* the count a back-edge or entry counter starts from (ARM2X86_SLOTS_HOT=N). 12-03: 500, was 2000: the Music app's
   tab switches run much UIKit and SwiftUI code a few hundred times a tap, which 2000 left in plain slots past the
   second pass; Music's CPU over a measured pass 3.65 / 4.43 / 3.52 s at 2000, 3.25 / 3.80 / 3.47 s at 500 (twice the
   skills, the learner's own time included), 150 no better than 500 */
int slot_hot_threshold = 500;
static void emit_label_nop(E *e, const img_t *m, uint64_t A) {
    if (m->lab && (m->lab[(A - m->tb) / 4] & 1)) for (int i = 0; i < 5; i++) b1(e, LABNOP[i]);
}
/* the back-edge countdown: sub dword [rip + cnt], 1 ; jz <stub: hot call, jmp back> */
/* ENTRY COUNTERS (12-02): hotness was counted only at back-edges and direct call sites, so a function reached by an
      indirect call or jump and without a loop - every Objective-C method (objc_msgSend's br x17), every Swift vtable
      and witness call - was never learned and ran in plain slots (~1.5x slower than a skill: fgsim/bench1, learning
      off/on). A function start (LC_FUNCTION_STARTS) is now a label (lab 1: its slot can be patched into the skill) with
      a counter of its own (lab 8); its hot stub comes from the top of the overflow area, whose budget is 24 bytes an
      instruction and which uses ~1.3. ARM2X86_SLOTS_ENTRYHOT=0: off */
static int entryhot_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_ENTRYHOT"); on = !v || atoi(v) > 0; }
    return on;
}
static void mark_entry(img_t *m, size_t k) {
    uint64_t A = m->tb + 4 * k, lo, hi;
    if (entryhot_on() && m->lab && slot_func_bounds && !slot_func_bounds(A, &lo, &hi) && lo == A) m->lab[k] |= 1 | 8;
}
static void emit_backedge_count(E *e, img_t *m, uint64_t A) {
    size_t k = (A - m->tb) / 4;
    if (!m->lab || !(m->lab[k] & 14)) return;
    int top = !(m->lab[k] & 6);                                         /* an entry counter only: its stub below ovf_end */
    if (top ? m->ovf_end - m->ovf < 4096 : m->hend - m->hcur < 64) return;
    b1(e, 0x83); b1(e, 0x2d); b4(e, rel32(ecur(e) + 5, (uint64_t)(uintptr_t)&m->cnt[k])); b1(e, 1);
    b1(e, 0x0f); b1(e, 0x84); int at = e->n; b4(e, 0);
    uint64_t resume = ecur(e);
    uint8_t *where = top ? m->ovf_end - 64 : m->hcur;
    E hs; hs.n = 0; hs.va = (uint64_t)(uintptr_t)where;
    emit_hot_call(&hs, m, A);
    jmp_to(&hs, resume);
    memcpy(where, hs.buf, (size_t)hs.n);
    if (top) m->ovf_end -= 64; else m->hcur += hs.n;
    uint32_t r = rel32(resume, hs.va); memcpy(e->buf + at, &r, 4);
}
uint64_t slot_force_lo, slot_force_hi;     /* [lo, hi): templates replaced by the helper (debug bisection) */
static int place_insn(img_t *m, uint64_t A, uint32_t insn) {
    CM = &m->map; OPT = m->opt; KMASK = m->konst ? m->konst + 24 : 0;
    uint8_t *slot = (uint8_t *)(uintptr_t)slot_of(m, A);
    E e; e.n = 0; e.va = (uint64_t)(uintptr_t)slot;
    emit_label_nop(&e, m, A);
    emit_backedge_count(&e, m, A);
    if (is_check(A)) emit_check_call(&e, m, A);
    int pre = e.n;
    int fall, k = emit_insn(&e, m, A, insn, &fall);
    if (A >= slot_force_lo && A < slot_force_hi && k == K_TEMPLATE) { k = K_HELPER; e.n = pre; st.k_template--; }
    if (k == K_HELPER) { e.n = pre; emit_helper_call(&e, m, A); fall = 1; st.k_helper++; }
    else if (k == K_EXIT) { e.n = pre; emit_exit(&e, m, A); fall = 0; st.k_exit++; }
    else st.k_template++;
    int vf = k == K_TEMPLATE && verify_this(m, A, insn);
    if (vf) { static unsigned long nv; if (!(++nv & 255)) { extern FILE *a2x_errf(void); fprintf(a2x_errf(), "[verify] %lu templates wrapped\n", nv); } }
    if (e.n <= SLOT && !vf) {
        memcpy(slot, e.buf, (size_t)e.n);
        nopfill(slot + e.n, SLOT - e.n);                            /* fall through the padding into the next slot */
        return 0;
    }
    /* too big: emit again at the overflow cursor, then jump back to the next slot */
    if (m->ovf_end - m->ovf < 600) { fprintf(stderr, "a64slot: overflow area full at %llx\n", (unsigned long long)A); return -1; }
    uint8_t *ovf = m->ovf;
    E o; o.n = 0; o.va = (uint64_t)(uintptr_t)ovf;
    emit_backedge_count(&o, m, A);
    if (is_check(A)) emit_check_call(&o, m, A);
    if (vf) emit_check_call(&o, m, A);                                  /* verify: the interpreter's result first */
    int opre = o.n;
    int fall2; int k2 = emit_insn(&o, m, A, insn, &fall2);
    if (k2 == K_HELPER) { o.n = opre; emit_helper_call(&o, m, A); fall2 = 1; }
    else if (k2 == K_EXIT) { o.n = opre; emit_exit(&o, m, A); fall2 = 0; }
    if (vf && fall2) emit_check_call(&o, m, A | 1);                     /* ...and compared with the template's */
    if (fall2) jmp_to(&o, (uint64_t)(uintptr_t)slot + SLOT);
    memcpy(ovf, o.buf, (size_t)o.n);
    if (mapf()) fprintf(mapf(), "O %llx %llx %x %08x\n", (unsigned long long)(uintptr_t)ovf, (unsigned long long)A, o.n, insn);
    E j; j.n = 0; j.va = (uint64_t)(uintptr_t)slot;
    emit_label_nop(&j, m, A);
    jmp_to(&j, (uint64_t)(uintptr_t)ovf);
    memcpy(slot, j.buf, (size_t)j.n);
    memset(slot + j.n, 0xcc, (size_t)(SLOT - j.n));
    m->ovf += o.n;
    st.overflow++;
    return 0;
}

int (*slot_func_bounds)(uint64_t a, uint64_t *lo, uint64_t *hi);
int slot_learn;                          /* 1 = images added from now on carry labels and back-edge counters */
static pthread_mutex_t slot_mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;   /* recursive: a lazy page can fault in under it */
/* direct branch target of word w at A (B, BL, B.cond, CBZ/CBNZ, TBZ/TBNZ), or 0; *call = it is BL */
static uint64_t direct_target(uint64_t A, uint32_t w, int *call) {
    struct a64_dec d; int id = a64_spec(w, &d);
    *call = 0;
    if (id == A64X_B) { *call = d.op; return A + d.imm; }
    if (id == A64X_BCOND || id == A64X_CB || id == A64X_TB) return A + d.imm;
    return 0;
}
static int is_blr(uint32_t w) { return B(w, 31, 25) == 0x6b && B(w, 24, 21) == 1; }
/* FLAG-RETURNING CALLEES (12-03): LLVM's machine outliner can leave NZCV live out of an outlined function, so a RET
      was taken to hand its flags back and every compare before a branch to one kept its save to the state. Across the
      simulator's cache 182,457 of 59 million BLs (16,986 callees) are followed by a flag read before any flag write.
      Each image's are found when it is added; a skill whose function holds none of them ends the flags' life at its
      RETs. ARM2X86_SLOTS_RETFLAGS=0: every RET keeps them, as before */
static int fr_reader(uint32_t x) {
    return ((x & 0xff000010) == 0x54000000 && (x & 0xf) < 14) || (x & 0x1fe00000) == 0x1a800000 ||   /* B.cond, CSEL family */
           (x & 0x1fe00800) == 0x1a400000 || (x & 0x1fe0fc00) == 0x1a000000;                       /* CCMP CCMN, ADC SBC */
}
static int fr_setter(uint32_t x) {
    return ((x & 0x1f000000) == 0x11000000 && BIT(x, 29)) || ((x & 0x1f000000) == 0x0b000000 && BIT(x, 29)) ||   /* ADDS SUBS */
           ((x & 0x1f800000) == 0x12000000 && B(x, 30, 29) == 3) || ((x & 0x1f000000) == 0x0a000000 && B(x, 30, 29) == 3) ||  /* ANDS BICS */
           (x & 0xff20fc07) == 0x1e202000;                                                                              /* FCMP */
}
static int fr_branchy(uint32_t x) { return (x & 0x7c000000) == 0x14000000 || (x & 0xfe000000) == 0xd6000000 || (x & 0xff000010) == 0x54000000; }
static int retflags_on(void) { static int v = -1; if (v < 0) { const char *e = getenv("ARM2X86_SLOTS_RETFLAGS"); v = !e || atoi(e) > 0; } return v; }
static int u64cmp(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
/* does [lo, hi) hold a flag-returning callee of this image */
static int fret_in(const img_t *m, uint64_t lo, uint64_t hi) {
    size_t a = 0, b = m->nfret;
    while (a < b) { size_t c = (a + b) / 2; if (m->fret[c] < lo) a = c + 1; else b = c; }
    return a < m->nfret && m->fret[a] < hi;
}
static int image_add_locked(uint64_t tb, uint64_t tlen) {
    /* -1 only when the code area itself cannot be had (a64_rt.c then turns the slots off for the process); a full image
       table refuses this image alone: SpringBoard's 257th image switched off every slot it had (11-30) */
    if (stubs_init()) return -1;
    if (nimg >= MAXIMG || (tb & 3) || (tlen & 3)) return -3;
    size_t n = (size_t)(tlen / 4);
    const uint32_t *w = slot_words(tb, n);
    if (!w) return -1;
    size_t nbe = 0;
    uint8_t *lab = 0;
    uint64_t *fr = 0; size_t nfr = 0, cfr = 0;
    if (slot_learn) {
        lab = calloc(n + 1, 1);
        if (!lab) return -1;
        for (size_t k = 0; k < n; k++) {
            int call; uint64_t t = direct_target(tb + 4 * k, w[k], &call);
            if (call || is_blr(w[k])) lab[k + 1] |= 1;                  /* the return point */
            if (call && t) for (size_t j = k + 1; j < n && j <= k + 3; j++) {   /* a flag read after the call: its callee returns them */
                if (fr_reader(w[j])) {
                    if (nfr == cfr) { cfr = cfr ? 2 * cfr : 256; uint64_t *q = realloc(fr, cfr * sizeof *fr); if (!q) break; fr = q; }
                    fr[nfr++] = t; break;
                }
                if (fr_setter(w[j]) || fr_branchy(w[j])) break;
            }
            if (t && t - tb < tlen && !(t & 3)) {
                lab[(t - tb) / 4] |= 1;
                if (!call && t <= tb + 4 * k) { lab[k] |= 2; nbe++; }
                if (call) { lab[k] |= 4; nbe++; }
            }
        }
    }
    /* lazy: the slots end on a page boundary (they start PROT_NONE, the stubs after them must not), and the image
       carries its own skill room at the end */
    size_t slen = slot_lazy ? (n * SLOT + 4095) & ~(size_t)4095 : n * SLOT;
    size_t room = slot_lazy ? ((n * 8 < (1u << 20) ? (1u << 20) : n * 8 > (256u << 20) ? (256u << 20) : n * 8) + 4095) & ~(size_t)4095 : 0;
    size_t sz = slen + n * 24 + 4096 + (1 << 16) + (lab ? n * 4 + 8 : 0) + nbe * 2 * 48 + 64 + room;
    uint8_t *p = code_alloc(sz);
    if (!p) { free(lab); return arena ? -3 : -1; }                   /* a full arena refuses this image alone */
    img_t *m = &imgs[nimg];
    memset(m, 0, sizeof *m);
    if (nfr) {                                                          /* sorted, each once */
        qsort(fr, nfr, sizeof *fr, u64cmp);
        size_t u = 0; for (size_t i = 0; i < nfr; i++) if (!u || fr[u - 1] != fr[i]) fr[u++] = fr[i];
        m->fret = fr; m->nfret = u;
    } else free(fr);
    m->tb = tb; m->tlen = tlen; m->sb = (uint64_t)(uintptr_t)p;
    m->opt = slot_opt; OPT = slot_opt;
    m->lazy = (uint8_t)(slot_lazy && !slot_eager); m->slen = slen;
    rmap_choose(&m->map, w, n);
    m->mapid = (uint32_t)nimg + 1;
    for (int j = 0; j < nimg; j++) if (!memcmp(&imgs[j].map, &m->map, sizeof m->map)) { m->mapid = imgs[j].mapid; break; }
    uint8_t *after = emit_image_stubs(m, p + slen);
    if (lab) {
        m->lab = lab;
        m->cnt = (uint32_t *)(uintptr_t)(((uintptr_t)after + 7) & ~(uintptr_t)7);
        after = (uint8_t *)(m->cnt + n);
        if (!m->lazy)                                   /* lazy: each page sets its own counters when it is converted */
            for (size_t k = 0; k < n; k++) { mark_entry(m, k); m->cnt[k] = (lab[k] & 14) ? (uint32_t)slot_hot_threshold : CNT_NEVER; }
        m->hcur = after; m->hend = after + nbe * 2 * 48 + 64;
        after = m->hend;
    }
    m->ovf = after; m->ovf_end = p + sz - room;
    if (m->lazy) {
        m->scur = p + sz - room; m->send = p + sz;
        m->pdone = calloc(slen / 4096 + 1, 1);
        if (!m->pdone || mprotect(p, slen, PROT_NONE)) { free(lab); return -1; }
        st.lazy_images++;
        free(words_buf); words_buf = 0; words_cap = 0;  /* a whole framework's words, needed only for this pass */
    } else
        for (size_t k = 0; k < n; k++)
            if (place_insn(m, tb + 4 * k, w[k])) return -2;
    if (mapf()) {
        fprintf(mapf(), "I %llx %llx %llx\n", (unsigned long long)m->sb, (unsigned long long)tb, (unsigned long long)tlen);
        /* its stubs and overflow area, so a profiler can tell the engine's own traffic from the image's code */
        fprintf(mapf(), "T %llx enter %llx exit %llx helper %llx ijmp %llx icall %llx lookj %llx lookc %llx hot %llx ijmpf %llx icallf %llx ovf %llx %llx\n",
                (unsigned long long)tb, (unsigned long long)m->enter, (unsigned long long)m->exit, (unsigned long long)m->helper,
                (unsigned long long)m->ijmp, (unsigned long long)m->icall, (unsigned long long)m->lookj, (unsigned long long)m->lookc,
                (unsigned long long)m->hot, (unsigned long long)m->ijmpf, (unsigned long long)m->icallf,
                (unsigned long long)(uintptr_t)m->ovf, (unsigned long long)(uintptr_t)m->ovf_end);
        fflush(mapf());
    }
    /* counted only now: another thread may look images up while this one is being converted */
    __atomic_store_n(&nimg, nimg + 1, __ATOMIC_RELEASE);
    img_order_rebuild();
    return 0;
}
/* A fault into a lazy image's slots: convert that page of them (128 instructions) and let the faulting instruction
   run again. host.c's fault handler asks first; 0 = not a slot page, the fault is someone else's. A data access to
   an unconverted page (a patch, the learner reading a slot) lands here the same way. Another thread may be converting
   the page right now: the lock, then the page's flag, decide. */
int slot_lazy_fault(unsigned long a) {
    if (!slot_lazy) return 0;
    for (int i = 0, ni = __atomic_load_n(&nimg, __ATOMIC_ACQUIRE); i < ni; i++) {
        img_t *m = &imgs[i];
        if (!m->lazy || a - m->sb >= m->slen) continue;
        uint64_t pg = a & ~4095ull, pi = (pg - m->sb) / 4096;
        pthread_mutex_lock(&slot_mu);
        if (!m->pdone[pi]) {
            /* WRITABLE BEFORE IT IS EXECUTABLE. Made RWX first, another thread that reached the page while it was
                  being filled ran half-written slots instead of faulting: two of Music's threads in Collection.split
                  at once, a jump onto a slot that was not finished and a store through a register that never got its
                  value (11-29). Not executable until full, that thread faults like the first, waits on slot_mu here,
                  finds the page done and runs it. */
            if (mprotect((void *)(uintptr_t)pg, 4096, PROT_READ | PROT_WRITE)) {
                pthread_mutex_unlock(&slot_mu);
                return 0;
            }
            size_t n = (size_t)(m->tlen / 4), k0 = (size_t)((pg - m->sb) / SLOT), k1 = k0 + 4096 / SLOT;
            if (k1 > n) k1 = n;
            for (size_t k = k0; k < k1; k++) {
                if (m->lab) { mark_entry(m, k); m->cnt[k] = (m->lab[k] & 14) ? (uint32_t)slot_hot_threshold : CNT_NEVER; }
                place_insn(m, m->tb + 4 * k, slot_word(m->tb + 4 * k));
            }
            if (k1 * SLOT < (pg - m->sb) + 4096)                          /* past the last instruction: never run */
                memset((void *)(uintptr_t)(m->sb + k1 * SLOT), 0xcc, (size_t)((pg - m->sb) + 4096 - k1 * SLOT));
            if (mprotect((void *)(uintptr_t)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC)) {
                pthread_mutex_unlock(&slot_mu);
                return 0;
            }
            __atomic_store_n(&m->pdone[pi], 1, __ATOMIC_RELEASE);
            st.lazy_pages++;
            if (mapf()) { fprintf(mapf(), "P %llx\n", (unsigned long long)(m->tb + 4 * k0)); fflush(mapf()); }
        }
        pthread_mutex_unlock(&slot_mu);
        return 1;
    }
    return 0;
}
int slot_image_add(uint64_t tb, uint64_t tlen) {
    pthread_mutex_lock(&slot_mu);
    int r = image_add_locked(tb, tlen);
    pthread_mutex_unlock(&slot_mu);
    return r;
}

/* re-convert one instruction in place (the certifier; also a code change at one address) */
static img_t *img_find_w(uint64_t a) {
    for (int i = 0; i < nimg; i++) if (a - imgs[i].tb < imgs[i].tlen) return &imgs[i];
    return 0;
}
static img_t *PATCHED;                  /* the image slot_patch last touched: its overflow is what mark/reset mean */
int slot_patch(uint64_t A) {
    img_t *m = img_find_w(A);
    if (!m) return -1;
    PATCHED = m;
    return place_insn(m, A, slot_word(A));
}
void slot_overflow_mark(void **mk) { *mk = PATCHED ? PATCHED->ovf : 0; }
void slot_overflow_reset(void *mk) { if (PATCHED && mk) PATCHED->ovf = (uint8_t *)mk; }

int slot_covers(uint64_t pc) { return img_find(pc) != 0 && !(pc & 3); }

uint64_t slot_run(a64 *s) {
    const img_t *m = img_find(s->pc);
    if (!m || (s->pc & 3)) return SLOT_NONE;
    if (!s->lk) s->lk = lk_mine();                                      /* ILK sites read it without a check */
    uint64_t lg = __atomic_load_n(&lr_gen, __ATOMIC_ACQUIRE);
    if (lg != lk_seen) {
        if (lg - lk_seen > LR_N) memset(lk_tab, 0, LK_N * sizeof(struct lk_ent));
        else for (uint64_t i = lk_seen; i < lg; i++) {
            uint64_t t = __atomic_load_n(&lr_ring[i % LR_N], __ATOMIC_RELAXED);
            struct lk_ent *en = &lk_tab[lk_index(t)];
            const img_t *mt;
            if (en->t == t && t && (mt = img_find(t))) en->slot = slot_resolve(mt, en->slot);
        }
        lk_seen = lg;
    }
    arm2img(s);
    uint64_t r = slot_enter(s, slot_resolve(m, slot_of(m, s->pc)), m->enter);   /* a learned label: straight into it */
    img2arm(s);
    st.runs++;
    /* ARM2X86_SLOTS_EXITSTATS=1: why the slots are left - every 2^16 exits, the commonest guest pcs (the next one to
       run, or the event's) with their kind and word */
    { static int on = -1; if (on < 0) on = getenv("ARM2X86_SLOTS_EXITSTATS") != 0;
      if (on) {
          static uint64_t pcs[1024], cnt[1024], kind[1024], total;
          uint64_t pc = r >= SLOT_EVENT ? slot_ev_pc : s->pc;
          unsigned hh = (unsigned)((pc >> 2) * 2654435761u) >> 22;
          if (pcs[hh] == pc || !pcs[hh]) { pcs[hh] = pc; kind[hh] = r; __atomic_add_fetch(&cnt[hh], 1, __ATOMIC_RELAXED); }
          if (!(__atomic_add_fetch(&total, 1, __ATOMIC_RELAXED) & 0xffff)) {
              extern FILE *a2x_errf(void);
              fprintf(a2x_errf(), "[exits] %llu; top:", (unsigned long long)total);
              for (int r2 = 0; r2 < 10; r2++) { int b = -1; for (int j = 0; j < 1024; j++) if (cnt[j] && (b < 0 || cnt[j] > cnt[b])) b = j;
                  if (b < 0) break;
                  const img_t *mb = img_find(pcs[b]);
                  fprintf(a2x_errf(), " %#llx(%s %08x) %llu", (unsigned long long)pcs[b], kind[b] >= SLOT_EVENT ? "ev" : "exit",
                          mb ? slot_word(pcs[b]) : 0u, (unsigned long long)cnt[b]);
                  cnt[b] = 0; }
              fprintf(a2x_errf(), "\n");
              memset(pcs, 0, sizeof pcs); memset(cnt, 0, sizeof cnt);
          }
      } }
    return r;
}

void slot_stats_get(struct slot_stats *o) { *o = st; }

/* ───────────────────────── consolidation: a learned skill for one function ─────────────────────────
   The worker has run the function (an episode: how often each instruction ran). Consolidation grows a native skill:
 registers: the eleven host registers go to the guest registers that actually carried the work (weighted by
       how often each instruction ran, not by how often it is written down);
 flags: a flag-liveness pass over the function's own control flow; a compare whose flags are read only by the
       very next instruction (a branch or a select) leaves them in EFLAGS - no image write, no image read - and a
       setter whose flags nobody reads writes nothing; anything the pass cannot see (a helper, an unknown branch)
       counts as a reader, so the image stays correct there;
 layout: the instructions packed back to back (no slot padding), direct branches straight to the skill's copy.
   The function's entry slot is patched to jump into the skill; every other slot keeps its strict code, so a jump
   into the middle of the function from anywhere still runs correct code. */
/* from one map to another: a guest register that keeps its host register stays put; the rest are stored, then loaded
   (stores first: a host register can change owners) */
static void remap(E *e, const struct rmap *from, const struct rmap *to) {
    if (!memcmp(from, to, sizeof *from)) return;
    for (int i = 0; i < from->n; i++) if (to->g2h[from->g[i]] != from->h[i]) st64(e, mb(RBX, goff(from->g[i])), from->h[i]);
    for (int i = 0; i < to->n; i++) if (from->g2h[to->g[i]] != to->h[i]) ld64(e, to->h[i], mb(RBX, goff(to->g[i])));
}
struct frw { int rd, wr, kind, fall, succ_in, ret, unknown; uint64_t t; };
static void flag_info(const img_t *m, uint64_t A, uint32_t i, uint64_t fb, uint64_t fl, struct frw *f) {
    struct a64_dec d; int id = a64_spec(i, &d);
    memset(f, 0, sizeof *f); f->fall = 1;
    switch (id) {
    case A64X_ADDSUB_IMM: case A64X_ADDSUB_REG: f->wr = d.S; return;
    case A64X_LOGIC_IMM: case A64X_LOGIC_REG: f->wr = d.op == 3; return;
    case A64X_CSEL: f->rd = CC[d.ra] >= 0; return;
    case A64X_ADR: case A64X_MOVW: case A64X_MADD: case A64X_LDST_PAIR: case A64X_LDST_REG: return;
    case A64X_B: f->t = A + d.imm; f->succ_in = f->t - fb < fl;
        if (d.op) { f->rd = 1; f->wr = 1; f->succ_in = 0; return; }     /* BL: an outlined callee may read and set them */
        f->fall = 0; if (!f->succ_in) f->unknown = 1; return;
    case A64X_CB: case A64X_TB: f->t = A + d.imm; f->succ_in = f->t - fb < fl; if (!f->succ_in) f->unknown = 1; return;
    case A64X_BCOND: f->t = A + d.imm; f->succ_in = f->t - fb < fl; if (!f->succ_in) f->unknown = 1;
        if (CC[d.ra] < 0) f->fall = 0; else f->rd = 1; return;
    default: break;
    }
    if (B(i, 29, 29) && B(i, 28, 21) == 0xd2 && !BIT(i, 10) && !BIT(i, 4)) { f->rd = CC[B(i, 15, 12)] >= 0; f->wr = 1; return; }  /* CCMP */
    if ((i & 0x1fe0fc00) == 0x1a000000) { f->rd = 1; f->wr = (int)BIT(i, 29); return; }                            /* ADC SBC: the carry */
    if (B(i, 30, 24) == 0x1e && BIT(i, 21) && !BIT(i, 31)) {           /* scalar FP */
        if (B(i, 15, 10) == 0x08 && !B(i, 2, 0)) { f->wr = 1; return; }  /* FCMP */
        if (B(i, 11, 10) == 3) { f->rd = 1; return; }                    /* FCSEL */
        if (B(i, 11, 10) == 1) { f->rd = 1; f->wr = 1; return; }         /* FCCMP */
    }
    if ((i & 0xffe0001f) == 0xd4000001) { f->rd = 1; f->wr = 1; return; }   /* SVC: as when it left; a BSD call sets C */
    if (B(i, 31, 25) == 0x6b) {
        unsigned opc = B(i, 24, 21);
        /* RET: an outlined callee returns flags - only one whose function holds a flag-returning callee (above) */
        if (opc == 2) { f->fall = 0; if (!retflags_on() || fret_in(m, fb, fb + fl)) f->unknown = 1; return; }
        /* BLR: the callee may set them; reading the caller's needs an outlined callee, and those are reached by BL only */
        if (opc == 1) { f->rd = !retflags_on(); f->wr = 1; return; }
        /* BR x17 right after EOR x17, x17, x16: the Objective-C method cache's IMP decode (objc_msgSend and its kin),
              a jump into a method's entry, where no flags are live (12-03: the cache probe's two compares saved the
              flags to the state on every send for it) */
        if (B(i, 9, 5) == 17 && A >= 4 && slot_word(A - 4) == 0xca100231) { f->fall = 0; return; }
        f->fall = 0; f->unknown = 1; return;                             /* BR: a jump table we cannot see */
    }
    E tmp; tmp.n = 0; tmp.va = slot_of(m, A); int fall;
    struct rmap save = *CM; (void)save;
    int k = emit_insn(&tmp, m, A, i, &fall);
    if (k != K_TEMPLATE) { f->rd = 1; f->kind = k; }                     /* helper / exit: assume it reads the flags */
}

/* UNTAGGED BASES (12-02): every load and store through a register other than sp / fp strips the address's top byte
      (shl / shr: two uops and two cycles on the address), and inside a function many bases provably have none: an
      adrp's page, a value ANDed with a mask that clears it (objc_msgSend's class, its cache buckets), a 32-bit result,
      a small shift or sum of those. untag_scan walks the function in order with an upper bound on each register's
      width in bits (64 = unknown) and, before each instruction, marks the registers under 2^56. Conservative: every
      label and every call starts again from nothing, and an instruction it does not model counts as writing every
      register it could (for an unknown one: all). ARM2X86_SLOTS_UNTAG=0: off */
static int hbits(uint64_t v) { return v ? 64 - __builtin_clzll(v) : 0; }
static int untag_on(void) {
    static int on = -1;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_UNTAG"); on = !v || atoi(v) > 0; }
    return on;
}
static void untag_scan(const uint32_t *w, size_t n, const int *label, uint32_t *out) {
    uint8_t wb[32];
    #define KILL_ALL() memset(wb, 64, sizeof wb)
    #define W(r) ((r) == 31 ? 0 : wb[r])                                /* xzr reads 0 */
    #define SET(r, v) do { if ((r) != 31) wb[r] = (uint8_t)((v) > 64 ? 64 : (v)); } while (0)
    KILL_ALL();
    for (size_t k = 0; k < n; k++) {
        if (label[k]) KILL_ALL();
        uint32_t o = 0;
        for (int r = 0; r < 31; r++) if (wb[r] <= 55) o |= 1u << r;   /* < 2^55: plus any offset still under 2^56 */
        out[k] = untag_on() ? o : 0;
        uint32_t i = w[k]; struct a64_dec d; int id = a64_spec(i, &d);
        int sf = d.sf, cap = sf ? 64 : 32;
        switch (id) {
        case A64X_ADR: SET(d.rd, 48); continue;
        case A64X_ADDSUB_IMM:
            if (d.S && d.rd == 31) continue;                            /* CMP / CMN */
            if (d.rd == 31) continue;                                   /* sp: never tracked (never stripped) */
            if (!d.op) { int a = d.rn == 31 ? 48 : wb[d.rn]; int v = (a > hbits(d.imm) ? a : hbits(d.imm)) + 1; SET(d.rd, v < cap ? v : cap); }
            else SET(d.rd, d.rn == 31 ? 48 : cap);                      /* sp - #imm stays on the stack; anything else may wrap */
            continue;
        case A64X_LOGIC_IMM: {
            if (d.rd == 31) continue;
            int a = W(d.rn), mk = hbits(d.imm), v = (d.op == 0 || d.op == 3) ? (a < mk ? a : mk) : (a > mk ? a : mk);
            SET(d.rd, v < cap ? v : cap); continue;
        }
        case A64X_MOVW: {
            int hw = d.ra, v = d.op == 2 ? hbits(d.imm) : d.op == 3 ? (W(d.rd) > 16 * hw + 16 ? W(d.rd) : 16 * hw + 16) : 64;
            SET(d.rd, v < cap ? v : cap); continue;
        }
        case A64X_LOGIC_REG: {
            if (d.op == 3 && d.rd == 31) continue;                      /* TST */
            int bm = W(d.rm), sh = d.ra;
            if (d.S == 0) bm += sh; else if (d.S == 1) bm = bm > sh ? bm - sh : 0; else bm = 64;   /* LSL, LSR; ASR / ROR unknown */
            int a = W(d.rn), v;
            if (d.f) v = (d.op == 0 || d.op == 3) ? a : 64;             /* BIC keeps n's bits at most; ORN / EON unknown */
            else v = (d.op == 0 || d.op == 3) ? (a < bm ? a : bm) : (a > bm ? a : bm);
            SET(d.rd, v < cap ? v : cap); continue;
        }
        case A64X_ADDSUB_REG: {
            if (d.S && d.rd == 31) continue;                            /* CMP / CMN */
            int v = 64;
            if (!d.op) {
                int bm;
                if (!d.f) bm = d.ra == 0 ? W(d.rm) + (int)d.imm : 64;   /* LSL only */
                else bm = (d.ra == 0 ? 8 : d.ra == 1 ? 16 : d.ra == 2 ? 32 : d.ra == 3 ? W(d.rm) : 64) + (int)d.imm;   /* UXTB H W X */
                int a = d.f && d.rn == 31 ? 48 : W(d.rn);
                v = (a > bm ? a : bm) + 1;
            }
            if (d.rd == 31 && d.f) continue;                            /* the extended form writes sp */
            SET(d.rd, v < cap ? v : cap); continue;
        }
        case A64X_CSEL: { int v = (!d.op && !d.S) ? (W(d.rn) > W(d.rm) ? W(d.rn) : W(d.rm)) : (!d.op ? (W(d.rn) > W(d.rm) + 1 ? W(d.rn) : W(d.rm) + 1) : 64);
            SET(d.rd, v < cap ? v : cap); continue; }
        case A64X_MADD: SET(d.rd, cap); continue;
        case A64X_LDST_REG: {
            int V = d.f & 1, L = (d.f >> 1) & 1, sign = (d.f >> 2) & 1, to64 = (d.f >> 3) & 1, prfm = (d.f >> 4) & 1;
            if ((d.op == 1 || d.op == 2) && d.rn != 31) SET(d.rn, 64);  /* writeback */
            if (!V && L && !prfm) SET(d.rd, sign ? (to64 ? 64 : 32) : d.sf * 8);
            continue;
        }
        case A64X_LDST_PAIR: {
            int V = d.f & 1, L = (d.f >> 1) & 1, sign = (d.f >> 2) & 1;
            if ((d.op == 1 || d.op == 3) && d.rn != 31) SET(d.rn, 64);
            if (!V && L) { int v = sign ? 64 : d.sf * 8; SET(d.rd, v); SET(d.ra, v); }
            continue;
        }
        case A64X_B: if (d.op) KILL_ALL(); continue;                     /* BL: the callee may change any of them */
        case A64X_CB: case A64X_TB: case A64X_BCOND: continue;
        default: break;
        }
        unsigned op0 = (i >> 25) & 15, rd = i & 31;
        if (B(i, 28, 23) == 0x26 && B(i, 30, 29) == 2 && BIT(i, 22) == (unsigned)BIT(i, 31)) {   /* UBFM: LSR, LSL, UBFX, UBFIZ */
            unsigned D = BIT(i, 31) ? 64 : 32, immr = B(i, 21, 16), imms = B(i, 15, 10);
            SET(rd, imms >= immr ? imms - immr + 1 : imms + 1 + D - immr); continue;
        }
        if ((op0 & 14) == 8) { SET(rd, 64); continue; }                 /* the other data-processing immediates: Rd only */
        if ((op0 & 7) == 5) { SET(rd, 64); continue; }                  /* data-processing register (ADC, REV, RBIT, CLZ, DIV, the shifts by register, CCMP's Rd is no write but a kill is safe) */
        if ((op0 & 7) == 7) {                                           /* FP and SIMD: only these write a general register */
            if ((B(i, 30, 24) == 0x1e && BIT(i, 21) && !B(i, 15, 10)) || (i & 0xbfe0ec00) == 0x0e002c00) SET(rd, 64);   /* conversions to / from a general register; SMOV UMOV */
            continue;
        }
        if ((op0 & 5) == 4) {                                           /* the other loads and stores: Rt, Rt2, Rn, Rs */
            SET(rd, 64); SET(B(i, 9, 5), 64); SET(B(i, 14, 10), 64); SET(B(i, 20, 16), 64); continue;
        }
        if ((i & 0xfffff01f) == 0xd503201f || (i & 0xfffff01f) == 0xd503301f) continue;   /* hints, barriers */
        if (B(i, 31, 25) == 0x6b && B(i, 24, 21) != 1 && B(i, 24, 21) != 9) continue;   /* BR / RET and the authenticated ones: no write (BLR / BLRAA: calls) */
        KILL_ALL();                                                     /* BLR, SVC, MRS, SYS, anything else */
    }
    #undef KILL_ALL
    #undef W
    #undef SET
}

static const img_t *SK_IMG; static uint64_t SK_FB, SK_FL, SK_BASE, *SK_OFF, *SK_OUT, SK_NOUT; static uint64_t SK_OUTT[256], SK_OUTA[256];
static uint64_t skill_tgt(uint64_t t) {
    if (LPI >= 0) {                                                      /* a branch inside a loop with its own map */
        const struct lpinfo *L = &LPS[LPI];
        size_t ti = (size_t)((t - SK_FB) / 4);
        if (t - SK_FB < SK_FL && ti >= L->h && ti <= L->j) return SK_BASE + (ti == L->h ? L->hbody : SK_OFF[ti]);
        for (int q = 0; q < L->nx; q++) if (L->xt[q] == t) return L->xa[q];
        return SK_BASE;                                                  /* unreachable: every exit has a thunk */
    }
    if (t - SK_FB < SK_FL) return SK_BASE + SK_OFF[(t - SK_FB) / 4];
    for (uint64_t j = 0; j < SK_NOUT; j++) if (SK_OUTT[j] == t) return SK_OUTA[j];
    return SK_BASE;                                                      /* unreachable: every out target has a thunk */
}

struct slot_learnst LST;
/* every crash report names the functions learning compiled last: the annotation record crash reports print as
      "Application Specific Information", rewritten after each learn (cheap: it happens a few hundred times a process) */
struct slot_crashinfo { uint64_t version, message, signature, backtrace, message2, thread, dialog_mode, abort_cause; };
__attribute__((section("__DATA,__crash_info"), used)) struct slot_crashinfo slot_crash_info = {5, 0, 0, 0, 0, 0, 0, 0};
static char slot_crash_msg[640];
extern uint64_t slot_learned_ring[16]; extern unsigned slot_learned_n;
static void crash_note(void) {
    int k = snprintf(slot_crash_msg, sizeof slot_crash_msg, "a2x slots: learned %u (hot %llu); last, newest first:", slot_learned_n, (unsigned long long)LST.hot);
    for (unsigned i = 0; i < 16 && i < slot_learned_n && k < (int)sizeof slot_crash_msg - 24; i++)
        k += snprintf(slot_crash_msg + k, sizeof slot_crash_msg - k, " 0x%llx", (unsigned long long)slot_learned_ring[(slot_learned_n - 1 - i) & 15]);
    slot_crash_info.message = (uint64_t)(uintptr_t)slot_crash_msg;
}
static int consolidate_in(uint64_t fb, uint64_t fl, const uint64_t *exec, int control_break, struct slot_skill *rep, int live);
uint64_t slot_learned_ring[16]; unsigned slot_learned_n;
int slot_consolidate(uint64_t fb, uint64_t fl, const uint64_t *exec, int control_break, struct slot_skill *rep) {
    pthread_mutex_lock(&slot_mu);
    int r = consolidate_in(fb, fl, exec, control_break, rep, 0);
    pthread_mutex_unlock(&slot_mu);
    return r;
}
/* A SKILL TAKES ITS ROOM AT THE WORST CASE (96 bytes an instruction, 8 KB of stubs, whole pages) and gives back what
      it did not write. Music, 12-02: every failed skill (347 of 2794) was a full room, 1 MB holding ~85 of them at
      12 KB each while each wrote a few. The room is writable and executable throughout and nothing jumps into a skill
      before its entry is patched, so the next one can start right after the last byte of this one. */
static void room_back(const img_t *m, uint8_t *p0, size_t sz, uint8_t *used) {
    img_t *mw = (img_t *)m;
    if (!m->lazy || !p0 || mw->scur != p0 + sz) return;                 /* not the room's, or not its last taker */
    mw->scur = p0 + (((size_t)(used - p0) + 63) & ~(size_t)63);
}
static int consolidate_in(uint64_t fb, uint64_t fl, const uint64_t *exec, int control_break, struct slot_skill *rep, int live) {
    const img_t *m = img_find(fb);
    if (!m || fb + fl > m->tb + m->tlen || (fb & 3) || (fl & 3)) return -1;
    size_t n = (size_t)(fl / 4);
    const uint32_t *w = slot_words(fb, n);
    if (!w) return -1;
    static img_t sk;                                                      /* the skill's own stubs and map */
    sk = *m; OPT = m->opt;
    /* a function that calls keeps the image's map: every return lands on a patched return point, and with one map
          that is a single jmp back into the skill instead of an eleven-register shuffle */
    int calls = 0, loops = 0;
    for (size_t k = 0; k < n; k++) {
        int c; uint64_t t = direct_target(fb + 4 * k, w[k], &c);
        if (c || is_blr(w[k])) calls = 1;
        if (t && !c && t >= fb && t <= fb + 4 * k) loops = 1;
    }
    /* a leaf without a loop keeps the image's map too (12-02): with entry counters many small methods are learned, and
       for a getter the eleven-register shuffle in and out costs more than the skill saves. ARM2X86_SLOTS_LEAFMAP=all:
       every leaf its own map, as before */
    static int leafall = -1;
    if (leafall < 0) { const char *v = getenv("ARM2X86_SLOTS_LEAFMAP"); leafall = v && !strcmp(v, "all"); }
    /* ARM2X86_SLOTS_LEAFSWAP (default on, 12-03): under the shared map a leaf's own map is that map with the swaps
       worth making (loop_map's rule), so a call in and its return move only those registers, not all eleven */
    static int leafswap = -1;
    if (leafswap < 0) { const char *v = getenv("ARM2X86_SLOTS_LEAFSWAP"); leafswap = !v || atoi(v) > 0; }
    if (!(live && calls) && (loops || leafall || !live)) {
        if (leafswap && live && fixed_set && !memcmp(&m->map, &FIXED_MAP, sizeof FIXED_MAP)) {
            /* the way straight down from the entry (conditional branches not taken) is the hot path compilers lay out:
               its registers count 16 times (12-03: objc_msgSend's probe kept x14 to x16 in the state, outvoted by
               the registers of its slow paths) */
            uint64_t *wt = malloc(n * sizeof *wt);
            if (wt) {
                for (size_t k = 0; k < n; k++) wt[k] = exec ? exec[k] : 1;
                for (size_t k = 0; k < n; k++) {
                    wt[k] *= 16;
                    struct a64_dec dd; int idd = a64_spec(w[k], &dd);
                    if ((idd == A64X_B && !dd.op) || (w[k] & 0xfe000000) == 0xd6000000 || (w[k] & 0xff000000) == 0xd4000000) break;
                }
            }
            loop_map(&sk.map, &m->map, w, n, wt ? wt : exec);
            free(wt);
        }
        else rmap_choose_w(&sk.map, w, n, exec);
    }
    struct frw *f = calloc(n, sizeof *f);
    int *lin = calloc(n, sizeof(int)), *lout = calloc(n, sizeof(int)), *label = calloc(n, sizeof(int));
    uint64_t *off = calloc(n + 1, sizeof(uint64_t));
    CM = &sk.map;
    for (size_t k = 0; k < n; k++) {
        flag_info(&sk, fb + 4 * k, w[k], fb, fl, &f[k]);
        if (f[k].succ_in) label[(f[k].t - fb) / 4] = 1;
    }
    label[0] = 1;
    size_t k0 = (fb - m->tb) / 4;
    if (live && m->lab) for (size_t k = 0; k < n; k++) if (m->lab[k0 + k] & 1) label[k] = 1;   /* every way in from outside */
    NJT = 0;
    size_t jt_bytes = 0;
    if (jt_on())
        for (size_t k = 0; k < n && NJT < JT_MAX; k++)
            if ((w[k] & 0xfffffc1f) == 0xd61f0000 && jt_find(w, n, fb, k, label, &JTS[NJT])) {
                struct jtinfo *J = &JTS[NJT++];
                for (int q = 0; q < J->nt; q++) label[(J->t[q] - fb) / 4] = 1;
                jt_bytes += (size_t)(J->span / 4 + 1) * 8 + 8;
                LST.jt++;
            }
    /* flag liveness, to a fixed point */
    for (int changed = 1; changed;) {
        changed = 0;
        for (size_t k = n; k-- > 0;) {
            int o = 0;
            if (f[k].unknown) o = 1;
            if (f[k].fall) o |= k + 1 < n ? lin[k + 1] : 1;
            if (f[k].succ_in) o |= lin[(f[k].t - fb) / 4];
            if (f[k].ret) o = 0;
            int in = f[k].rd | (o & !f[k].wr);
            if (o != lout[k] || in != lin[k]) { lout[k] = o; lin[k] = in; changed = 1; }
        }
    }
    /* which setter/reader pairs fuse */
    int *fo = calloc(n, sizeof(int)), *fi = calloc(n, sizeof(int)), *nf = calloc(n, sizeof(int)), *es = calloc(n, sizeof(int));
    int fused = 0, dead = 0;
    for (size_t k = 0; k < n; k++) {
        struct a64_dec d; int id = a64_spec(w[k], &d);
        int setter = (id == A64X_ADDSUB_IMM || id == A64X_ADDSUB_REG) ? d.S : (id == A64X_LOGIC_IMM || id == A64X_LOGIC_REG) ? d.op == 3 : 0;
        if (!setter) continue;
        if (control_break) { fo[k] = 1; continue; }                     /* negative control: every flag save dropped */
        if (!lout[k]) { fo[k] = 1; dead++; continue; }
        if (k + 1 >= n || label[k + 1]) continue;
        struct a64_dec r; int rid = a64_spec(w[k + 1], &r);
        int reader = (rid == A64X_BCOND && CC[r.ra] >= 0) || (rid == A64X_CSEL && CC[r.ra] >= 0 && !(r.op && r.S));
        if (!reader) continue;
        fi[k + 1] = 1; nf[k + 1] = rid == A64X_CSEL;
        fo[k] = !lout[k + 1];                                            /* still needed after the reader: keep the save */
        if (!fo[k] && rid == A64X_BCOND && efs_on()) {                   /* needed on one way out only: saved there */
            int lf = k + 2 < n ? lin[k + 2] : 1, lt = f[k + 1].succ_in ? lin[(f[k + 1].t - fb) / 4] : 1;
            if (lf != lt) { es[k + 1] = lt ? 1 : 2; fo[k] = 1; LST.efs++; }
        }
        fused++;
    }
    /* loops of their own map (LOOP MAPS above): innermost single-entry loops that call nothing (no BL, no branch through
       a register, no SVC / BRK), in a function that calls and so keeps the image's map. A loop the counters saw iterate
       only a little (1..63 times over the episode) is left alone; one they never saw is taken (12-03: a function is
       learned when its first loop gets hot, before its later ones have run) */
    NLP = 0; LPI = -1;
    int8_t *loopof = calloc(n, 1);                                       /* 0, or 1 + the loop it is in */
    if (live && calls && exec && loopmap_on() && loopof) {
        for (size_t j = 0; j < n && NLP < 8; j++) {
            int c; uint64_t t = direct_target(fb + 4 * j, w[j], &c);
            if (!t || c || t < fb || t > fb + 4 * j) continue;
            size_t h = (size_t)((t - fb) / 4);
            uint64_t outer = h ? exec[h - 1] : 1, wgt = exec[h] > outer ? exec[h] - outer : 0;   /* its own iterations */
            /* the way in pays the remap: at least 4 iterations a time in. Times in: each function entry and each turn of
               an outer loop (12-03: unmeasured loops taken on faith made the Music app's tab switches slower) */
            uint64_t ins = LEARN_ENTRIES + (outer > 1 ? outer - 1 : 0);
            if (j - h + 1 > 512 || wgt < 64 || wgt < 4 * (ins ? ins : 1)) continue;
            int jin = 0;                                                 /* a switch's way into its body: no map of its own */
            for (int q = 0; q < NJT && !jin; q++)
                for (int r = 0; r < JTS[q].nt; r++) { size_t ti = (size_t)((JTS[q].t[r] - fb) / 4); if (ti > h && ti <= j) { jin = 1; break; } }
            if (jin) continue;
            int ok = 1, nx = 0; uint64_t xt[64];
            for (size_t k = h; k <= j && ok; k++) {
                uint32_t x = w[k]; int cc; uint64_t t2 = direct_target(fb + 4 * k, x, &cc);
                if (cc || (x & 0xfe000000) == 0xd6000000 || (x & 0xff000000) == 0xd4000000) ok = 0;
                if (k < j && t2 && !cc && t2 >= fb + 4 * h && t2 <= fb + 4 * k) ok = 0;   /* a loop inside it: not innermost */
                if (loopof[k]) ok = 0;                                   /* overlaps one already taken */
                if (k > h && m->lab && (m->lab[k0 + k] & 1)) ok = 0;    /* a way in from outside the function */
                if (!f[k].t) continue;
                size_t ti = (size_t)((f[k].t - fb) / 4);
                if (f[k].t - fb < fl && ti >= h && ti <= j) continue;
                if (!(f[k].t - fb < fl) && !(f[k].t - m->tb < m->tlen)) ok = 0;   /* out of the image: no thunk to reach */
                int seen = 0; for (int q = 0; q < nx; q++) if (xt[q] == f[k].t) seen = 1;
                if (!seen) { if (nx == 64) ok = 0; else xt[nx++] = f[k].t; }
            }
            for (size_t i = 0; i < n && ok; i++)                      /* a branch from outside it into its middle */
                if ((i < h || i > j) && f[i].succ_in) { size_t ti = (size_t)((f[i].t - fb) / 4); if (ti > h && ti <= j) ok = 0; }
            if (!ok) continue;
            struct lpinfo *L = &LPS[NLP];
            L->lk = sk;
            if (loop_map(&L->lk.map, &sk.map, w + h, j - h + 1, exec + h) <= 0) continue;
            L->h = h; L->j = j; L->nx = nx; memcpy(L->xt, xt, sizeof xt);
            for (size_t k = h; k <= j; k++) loopof[k] = (int8_t)(NLP + 1);
            NLP++;
        }
        if (NLP) LST.loops++;
    }
    /* layout: stubs, thunks, then the body */
    size_t nbl = 0, nbc = 0;
    for (size_t k = 0; k < n; k++) { if ((w[k] & 0xfc000000) == 0x94000000) nbl++; if (es[k] == 1) nbc++; }
    size_t sz = n * 96 + 8192 + (size_t)NLP * 6144 + jt_bytes + nbl * 8 + 8 + nbc * 16 + 16;
    uint8_t *p, *p0;
    if (m->lazy) {                                                      /* the image's own room, in rel32 of its slots */
        img_t *mw = (img_t *)m;
        sz = (sz + 4095) & ~(size_t)4095;
        p = (size_t)(mw->send - mw->scur) >= sz ? mw->scur : 0;
        if (p) mw->scur += sz;                                          /* the unused tail is given back below */
    } else p = code_alloc(sz);
    p0 = p;
    if (!p) { NLP = 0; free(loopof); return -2; }
    p = emit_image_stubs(&sk, p);                                       /* exit/helper/lookup in the skill's map */
    sk.ijmpf = m->ijmpf; sk.icallf = m->icallf;                         /* ILK's misses: the image's, in the shared map */
    E e;
    for (int call = 0; call < 2; call++) {                               /* indirect branches: back to the image's map first */
        e.n = 0; e.va = (uint64_t)(uintptr_t)p;
        remap(&e, &sk.map, &m->map);
        jmp_to(&e, call ? m->icall : m->ijmp);
        if (call) sk.icall = e.va; else sk.ijmp = e.va;
        p = place(&e, p);
    }
    {
        uint64_t u[256]; size_t nu = 0; int over = 0;
        for (size_t k = 0; k < n && !over; k++)
            if (f[k].t && !f[k].succ_in && (f[k].t - m->tb) < m->tlen) {
                int seen = 0; for (size_t j = 0; j < nu; j++) if (u[j] == f[k].t) seen = 1;
                if (!seen) { if (nu == 256) over = 1; else u[nu++] = f[k].t; }
            }
        if (over) { room_back(m, p0, sz, p0); free(f); free(lin); free(lout); free(label); free(off); free(fo); free(fi); free(nf); free(es); NLP = 0; free(loopof); return -4; }
    }
    SK_NOUT = 0;
    for (size_t k = 0; k < n; k++)                                       /* direct branches that leave the function */
        if (f[k].t && !f[k].succ_in && (f[k].t - m->tb) < m->tlen && SK_NOUT < 256) {
            int seen = 0; for (uint64_t j = 0; j < SK_NOUT; j++) if (SK_OUTT[j] == f[k].t) seen = 1;
            if (seen) continue;
            uint64_t R = slot_resolve(m, slot_of(m, f[k].t));
            if (hops_on() && !memcmp(&sk.map, &m->map, sizeof sk.map)) {   /* nothing to remap: straight there */
                SK_OUTT[SK_NOUT] = f[k].t; SK_OUTA[SK_NOUT++] = R;
                continue;
            }
            e.n = 0; e.va = (uint64_t)(uintptr_t)p;
            remap(&e, &sk.map, &m->map);
            jmp_to(&e, R);
            SK_OUTT[SK_NOUT] = f[k].t; SK_OUTA[SK_NOUT++] = e.va;
            p = place(&e, p);
        }
    uint64_t endt; { e.n = 0; e.va = (uint64_t)(uintptr_t)p; remap(&e, &sk.map, &m->map); jmp_to(&e, slot_of(m, fb + fl)); endt = e.va; p = place(&e, p); }
    for (int l = 0; l < NLP; l++) {
        struct lpinfo *L = &LPS[l];
        p = emit_image_stubs(&L->lk, p);                                /* exit, helper, lookups in the loop's map */
        CM = &sk.map; OPT = m->opt;
        E t; t.n = 0; t.va = 0; remap(&t, &L->lk.map, &sk.map);
        int stride = (t.n + 5 + 15) & ~15;
        for (int q = 0; q < L->nx; q++) L->xa[q] = (uint64_t)(uintptr_t)(p + q * stride);
        p += L->nx * stride;                                             /* written once the body's offsets are known */
    }
    for (int q = 0; q < NJT; q++) {                                     /* the switches' tables, filled once offsets are known */
        p = (uint8_t *)(((uintptr_t)p + 7) & ~(uintptr_t)7);
        JTS[q].tab = (uint64_t *)(void *)p; p += (JTS[q].span / 4 + 1) * 8;
    }
    p = (uint8_t *)(((uintptr_t)p + 7) & ~(uintptr_t)7);
    SKC = (uint64_t *)(void *)p; SKC_MAX = (unsigned)nbl; p += nbl * 8;  /* far callees' cells */
    p = (uint8_t *)(((uintptr_t)p + 15) & ~(uintptr_t)15);
    ESK = p; ESK_MAX = (unsigned)nbc; p += nbc * 16;                    /* EFS thunks */
    uint64_t entry; uint8_t *ep = p; p += 256;                           /* entry thunk, written after the body is placed */
    SK_IMG = &sk; SK_FB = fb; SK_FL = fl; SK_BASE = (uint64_t)(uintptr_t)p; SK_OFF = off;
    uint32_t *untag = calloc(n, sizeof *untag);
    untag_scan(w, n, label, untag);
    X.tgt = skill_tgt;
    for (int pass = 0; pass < 2; pass++) {
        uint64_t at = 0; int carry = 0;
        SKC_N = 0; ESK_N = 0;
        for (size_t k = 0; k < n; k++) {
            if (pass == 1 && at != off[k]) { X.tgt = 0; memset(&X, 0, sizeof X); NLP = 0; LPI = -1; free(loopof); CM = &sk.map; UNTAG = 0; free(untag); room_back(m, p0, sz, p0); return -3; }
            off[k] = at;
            int lq = loopof ? loopof[k] - 1 : -1;
            struct lpinfo *L = lq >= 0 ? &LPS[lq] : 0;
            if (L && k == L->h) {                                        /* ways in from outside the loop: into its map */
                E pb; pb.n = 0; pb.va = SK_BASE + at; remap(&pb, &sk.map, &L->lk.map);
                if (pass == 1) memcpy(p + at, pb.buf, (size_t)pb.n);
                at += (uint64_t)pb.n; L->hbody = at; carry = 0;
            }
            int inl = L != 0;
            const img_t *im = L ? &L->lk : &sk;
            CM = &im->map; LPI = lq; KMASK = im->konst ? im->konst + 24 : 0;
            X.fuse_out = fo[k]; X.fuse_in = fi[k]; X.noflag = nf[k]; X.edge = es[k];
            E b; b.n = 0; b.va = SK_BASE + at; b.seq = 0;
            UNTAG = untag[k];
            if (carry) { FW.e = &b; FW.seq = b.seq; FW_CARRY = 1; }      /* the last one ended storing a register this one may read */
            int fall, kind = emit_insn(&b, im, fb + 4 * k, w[k], &fall);
            carry = kind == K_TEMPLATE && fall && FW.e == &b && FW.seq == b.seq && k + 1 < n && !label[k + 1];
            if (kind == K_HELPER) { b.n = 0; emit_helper_call(&b, im, fb + 4 * k); }
            else if (kind == K_EXIT) { b.n = 0; mov_ri(&b, RDX, fb + 4 * k); jmp_to(&b, im->exit); fall = 0; }
            if (inl && k == L->j) { if (fall) remap(&b, &L->lk.map, &sk.map); carry = 0; fw_drop(); }   /* falling out: the skill's map */
            if (pass == 1) memcpy(p + at, b.buf, (size_t)b.n);
            at += (uint64_t)b.n;
        }
        off[n] = at;
        if (pass == 1) { E t; t.n = 0; t.va = SK_BASE + at; jmp_to(&t, endt); memcpy(p + at, t.buf, (size_t)t.n); }
    }
    for (int l = 0; l < NLP; l++)
        for (int q = 0; q < LPS[l].nx; q++) {
            struct lpinfo *L = &LPS[l];
            uint64_t t = L->xt[q], dest = 0;
            if (t - fb < fl) dest = SK_BASE + off[(t - fb) / 4];
            else for (uint64_t jj = 0; jj < SK_NOUT; jj++) if (SK_OUTT[jj] == t) dest = SK_OUTA[jj];
            E t2; t2.n = 0; t2.va = L->xa[q]; remap(&t2, &L->lk.map, &sk.map); jmp_to(&t2, dest ? dest : endt);
            memcpy((void *)(uintptr_t)L->xa[q], t2.buf, (size_t)t2.n);
        }
    for (int q = 0; q < NJT; q++) {                                     /* each switch: its targets in the skill, else the usual way */
        struct jtinfo *J = &JTS[q];
        for (uint64_t e2 = 0; e2 <= J->span / 4; e2++) J->tab[e2] = J->fb_host;
        for (int r = 0; r < J->nt; r++) J->tab[(J->t[r] - J->lo) / 4] = SK_BASE + off[(J->t[r] - fb) / 4];
    }
    NJT = 0; SKC = 0; SKC_MAX = 0; ESK = 0; ESK_MAX = 0;
    NLP = 0; LPI = -1; free(loopof); CM = &sk.map;
    memset(&X, 0, sizeof X); fw_drop(); FW_CARRY = 0; UNTAG = 0; free(untag);
    if (getenv("SLOT_DUMP_SKILL")) {                                    /* debug: every skill, appended as an assembler file */
        FILE *df = fopen(getenv("SLOT_DUMP_SKILL"), "a");               /* with each guest instruction's address and word */
        fprintf(df, "# skill 0x%llx, %zu instructions, %llu bytes\n", (unsigned long long)fb, n, (unsigned long long)off[n]);
        for (size_t k = 0; k < n; k++) {
            fprintf(df, "i%llx: # %08x\n", (unsigned long long)(fb + 4 * k), slot_word(fb + 4 * k));
            for (uint64_t b2 = off[k]; b2 < off[k + 1]; b2++) fprintf(df, "  .byte 0x%02x\n", p[b2]);
        }
        fclose(df);
    }
    uint8_t *used = p + off[n] + 8;                                     /* the body and its closing jmp */
    if (live) {
        /* every patchable way in (branch target, return point) now leads into the skill at that instruction */
        uint8_t *tp = p + off[n] + 8;
        int same = !memcmp(&m->map, &sk.map, sizeof sk.map);
        int np = 0;
        /* objc_msgSend and its kin (cmp x0, #0 first, the method cache's br x17 inside): at their start x9 to x17 hold
           nothing they read (AAPCS64 temporaries, IP0 / IP1), so the way in does not load them into the leaf's map */
        int impfn = !same && ilkdead_on() && n > 1 && w[0] == 0xf100001f;
        if (impfn) { int has = 0; for (size_t k = 1; k < n; k++) if (w[k] == 0xd61f0220 && w[k - 1] == 0xca100231) has = 1; impfn = has; }
        for (size_t k = 0; k < n; k++) {
            if (!(m->lab[k0 + k] & 1)) continue;
            uint8_t *slot = (uint8_t *)(uintptr_t)slot_of(m, fb + 4 * k);
            if (memcmp(slot, LABNOP, 5)) continue;                       /* already patched, or not a NOP: leave it */
            uint64_t dest = SK_BASE + off[k];
            if (!same) {
                if ((size_t)(tp - p0) + 256 > sz) break;                    /* out of room: the rest stay plain (correct) */
                E t; t.n = 0; t.va = (uint64_t)(uintptr_t)tp;
                if (k == 0 && impfn) {
                    const struct rmap *fr = &m->map, *to = &sk.map;
                    for (int i = 0; i < fr->n; i++) if (to->g2h[fr->g[i]] != fr->h[i]) st64(&t, mb(RBX, goff(fr->g[i])), fr->h[i]);
                    for (int i = 0; i < to->n; i++)
                        if (fr->g2h[to->g[i]] != to->h[i] && !(to->g[i] >= 9 && to->g[i] <= 17)) ld64(&t, to->h[i], mb(RBX, goff(to->g[i])));
                } else remap(&t, &m->map, &sk.map);
                jmp_to(&t, dest);
                memcpy(tp, t.buf, (size_t)t.n); dest = t.va; tp += t.n;
            }
            uint64_t old; memcpy(&old, slot, 8);
            uint64_t nw = old;
            uint8_t *nb = (uint8_t *)&nw;
            nb[0] = 0xe9; uint32_t r = rel32((uint64_t)(uintptr_t)slot + 5, dest); memcpy(nb + 1, &r, 4);
            __atomic_store_n((uint64_t *)(void *)slot, nw, __ATOMIC_RELEASE);
            np++;
        }
        LST.patched += (uint64_t)np;
        if (np && (m->lab[k0] & 1)) {                                    /* its start is patched: tables may skip the hop */
            __atomic_store_n(&lr_ring[lr_gen % LR_N], fb, __ATOMIC_RELAXED);
            __atomic_store_n(&lr_gen, lr_gen + 1, __ATOMIC_RELEASE);
        }
        used = tp;
        if (mapf()) { for (size_t k = 0; k <= n; k++) fprintf(mapf(), "S %llx %llx\n", (unsigned long long)(SK_BASE + off[k]), (unsigned long long)(fb + 4 * k)); fflush(mapf()); }
        (void)ep; (void)entry;
    } else {
    /* entry: the image's map -> the skill's map, into the skill */
    e.n = 0; e.va = (uint64_t)(uintptr_t)ep; remap(&e, &m->map, &sk.map); jmp_to(&e, SK_BASE); entry = e.va; place(&e, ep);
    /* the function's own slot now leads into the skill */
    uint8_t *slot = (uint8_t *)(uintptr_t)slot_of(m, fb);
    E j; j.n = 0; j.va = (uint64_t)(uintptr_t)slot; jmp_to(&j, entry);
    memcpy(slot, j.buf, (size_t)j.n); memset(slot + j.n, 0xcc, (size_t)(SLOT - j.n));
    }
    if (rep) {
        rep->insns = (int)n; rep->fused = fused; rep->dead_saves = dead; rep->bytes = (int)off[n];
        rep->slot_bytes = (int)(n * SLOT); rep->nmapped = sk.map.n;
        for (int i = 0; i < sk.map.n && i < 16; i++) rep->mapped[i] = sk.map.g[i];
    }
    room_back(m, p0, sz, used);
    (void)p0; free(f); free(lin); free(lout); free(label); free(fo); free(fi); free(nf); free(es); if (live) free(off);
    /* off is kept: skill_tgt is only used while emitting, but keep it simple */
    return 0;
}


/* ───────────────────────── learning in a live process ─────────────────────────
   A loop got hot (its back edge counted down to zero). Learn the function it is in: the episode is the counters -
   each back edge's measured iteration count weights the instructions of its loop - and the skill replaces the
   function's patchable labels. Every counter in the function is then retired. */
static void learn_fn(img_t *m, uint64_t lo, uint64_t hi, uint64_t hotk, int uniform) {
    if (lo < m->tb) lo = m->tb;
    if (hi > m->tb + m->tlen) hi = m->tb + m->tlen;
    if (hi <= lo || (lo & 3) || (hi & 3)) { LST.nobounds++; LST.nb[2]++; return; }
    size_t k0 = (lo - m->tb) / 4, n = (hi - lo) / 4;
    if (n > 16384) { LST.toobig++; for (size_t k = 0; k < n; k++) if (m->cnt) m->cnt[k0 + k] = CNT_NEVER; return; }
    uint64_t *ex = calloc(n, sizeof *ex);
    if (!ex) return;
    for (size_t j = 0; j < n; j++) ex[j] = 1;
    if (!uniform && m->cnt)
        for (size_t j = 0; j < n; j++) {
            size_t k = k0 + j;
            if (!(m->lab[k] & 2)) continue;
            uint32_t c = m->cnt[k];
            uint64_t taken = k == hotk ? (uint64_t)slot_hot_threshold : c <= (uint32_t)slot_hot_threshold ? (uint64_t)(slot_hot_threshold - (int)c) : 0;
            int call; uint64_t t = direct_target(m->tb + 4 * k, slot_word(m->tb + 4 * k), &call);
            if (t >= lo && t <= m->tb + 4 * k) for (size_t i = (t - lo) / 4; i <= j; i++) ex[i] += taken;
        }
    /* the function's own entry counter (lab 8 at its start): how often it was entered over the episode */
    LEARN_ENTRIES = 0;
    if (m->cnt && m->lab && (m->lab[k0] & 8)) {
        uint32_t c0 = m->cnt[k0];
        LEARN_ENTRIES = k0 == hotk ? (uint64_t)slot_hot_threshold : c0 <= (uint32_t)slot_hot_threshold ? (uint64_t)(slot_hot_threshold - (int)c0) : 0;
    }
    if (m->cnt) for (size_t j = 0; j < n; j++) m->cnt[k0 + j] = CNT_NEVER;
    int rc = consolidate_in(lo, hi - lo, ex, 0, 0, 1);
    free(ex);
    if (rc) { LST.failed++; LST.why[(-rc) & 7]++; } else { LST.skills++; slot_learned_ring[slot_learned_n++ & 15] = lo; crash_note(); }
}
/* functions already learned (each once): a small open-addressed set keyed by start */
static uint64_t LEARNED[1 << 17];                                        /* 1 MB: entry counters learn many more functions */
static int learned_at(uint64_t lo) {
    for (unsigned h = (unsigned)(lo >> 2) & ((1 << 17) - 1), i = 0; i < 64; i++, h = (h + 1) & ((1 << 17) - 1)) {
        if (LEARNED[h] == lo) return 1;
        if (!LEARNED[h]) { LEARNED[h] = lo; return 0; }
    }
    return 1;                                                            /* the set is full: learn nothing more */
}
/* where an import stub goes: adrp x16 + ldr x16 [x16, #off] + br x16 (through its pointer), or adrp + add + br (the
   cache's direct form); 0 = not a stub. A hot call into another image arrives at its stub, outside every function. */
static uint64_t stub_target(uint64_t a) {
    uint32_t w0 = slot_word(a), w1 = slot_word(a + 4), w2 = slot_word(a + 8);
    if ((w0 & 0x9f000000) != 0x90000000 || (w2 & 0xfffffc1f) != 0xd61f0000) return 0;
    unsigned r = w0 & 31;
    if (((w1 >> 5) & 31) != r || (w1 & 31) != r || ((w2 >> 5) & 31) != r) return 0;
    int64_t pg = (int64_t)((int32_t)((((w0 >> 29) & 3) | (((w0 >> 5) & 0x7ffff) << 2)) << 11) >> 11);
    uint64_t page = (a & ~0xfffull) + ((uint64_t)pg << 12);
    if ((w1 & 0xffc00000) == 0x91000000) return page + ((w1 >> 10) & 0xfff);
    if ((w1 & 0xffc00000) != 0xf9400000) return 0;
    uint64_t t = 0, at = page + ((w1 >> 10) & 0xfff) * 8;
#ifdef __APPLE__
    /* read without faulting: the converter also asks this of words that only look like a stub */
    mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(mach_task_self(), at, 8, (mach_vm_address_t)(uintptr_t)&t, &got) || got != 8) return 0;
#else
    memcpy(&t, (const void *)(uintptr_t)at, 8);
#endif
    return t & 0x00fffffffffffffcull;
}
/* LEARNING OFF THE GUEST'S THREAD (12-03): a hot counter compiled the function there and then, under slot_mu, on the
      thread that tripped it - the main thread, mid-frame, after a tap. Now the function goes on a queue and a host
      thread of the engine's own compiles it (and patches its ways in, as before, under slot_mu); the guest goes on in
      slots meanwhile. A full queue compiles in place, as before. ARM2X86_SLOTS_BGLEARN=0: in place always */
static struct { img_t *m; uint64_t lo, hi, hotk; } LQ[4096];
static unsigned lq_head, lq_tail;
static pthread_mutex_t lq_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t lq_cv = PTHREAD_COND_INITIALIZER;
static void *learn_worker(void *unused) {
    (void)unused;
    pthread_setname_np("a2x learner");
    for (;;) {
        pthread_mutex_lock(&lq_mu);
        while (lq_head == lq_tail) pthread_cond_wait(&lq_cv, &lq_mu);
        unsigned k = lq_tail++ & 4095;
        img_t *m = LQ[k].m; uint64_t lo = LQ[k].lo, hi = LQ[k].hi, hotk = LQ[k].hotk;
        pthread_mutex_unlock(&lq_mu);
        pthread_mutex_lock(&slot_mu);
        learn_fn(m, lo, hi, hotk, 0);
        pthread_mutex_unlock(&slot_mu);
    }
    return 0;
}
static void learn_start(void) { pthread_t t; if (pthread_create(&t, 0, learn_worker, 0) == 0) pthread_detach(t); }
static int learn_later(img_t *m, uint64_t lo, uint64_t hi, uint64_t hotk) {
    static int on = -1; static pthread_once_t once = PTHREAD_ONCE_INIT;
    if (on < 0) { const char *v = getenv("ARM2X86_SLOTS_BGLEARN"); on = !v || atoi(v) > 0; }
    if (!on) return 0;
    pthread_once(&once, learn_start);
    pthread_mutex_lock(&lq_mu);
    int ok = lq_head - lq_tail < 4096;
    if (ok) { unsigned k = lq_head++ & 4095; LQ[k].m = m; LQ[k].lo = lo; LQ[k].hi = hi; LQ[k].hotk = hotk; pthread_cond_signal(&lq_cv); }
    pthread_mutex_unlock(&lq_mu);
    return ok;
}
static uint64_t slot_hot_c(a64 *s, uint64_t A) {
    (void)s;
    pthread_mutex_lock(&slot_mu);
    img_t *m = img_find_w(A);
    if (m && m->cnt) {
        size_t k = (A - m->tb) / 4;
        m->cnt[k] = CNT_NEVER;
        LST.hot++;
        uint64_t lo, hi;
        int call; uint64_t t = direct_target(A, slot_word(A), &call);
        uint64_t at = (m->lab[k] & 4) ? t : A;                          /* a hot call site: learn the callee */
        int nb = !slot_func_bounds || slot_func_bounds(at, &lo, &hi) ? 0 : learned_at(lo) ? 1 : -1;
        img_t *mc = m;
        uint64_t st;
        if (!nb && (m->lab[k] & 4) && (at - m->tb) < m->tlen && (st = stub_target(at)) && (mc = img_find_w(st)) && mc->cnt &&
            !slot_func_bounds(st, &lo, &hi))
            nb = learned_at(lo) ? 1 : -1;                               /* the callee, in its own image */
        uint64_t hotk = (m->lab[k] & 4) ? (uint64_t)-1 : k;
        if (nb < 0 && !learn_later(mc, lo, hi, hotk)) learn_fn(mc, lo, hi, hotk, 0);
        else { LST.nobounds++; LST.nb[nb == 0 && (m->lab[k] & 4) && (at - m->tb) < m->tlen ? 3 : nb]++; }
    }
    pthread_mutex_unlock(&slot_mu);
    return 0;
}
/* the stress mode: learn EVERY function of the image at once (uniform weights) */
int slot_learn_all(uint64_t tb, uint64_t tlen) {
    if (!slot_func_bounds) return -1;
    pthread_mutex_lock(&slot_mu);
    img_t *m = img_find_w(tb);
    int nf = 0;
    if (m)
        for (uint64_t a = tb; a < tb + tlen;) {
            uint64_t lo, hi;
            if (slot_func_bounds(a, &lo, &hi) || hi <= a) { a += 4; continue; }
            if (lo == a) { learn_fn(m, lo, hi, (uint64_t)-1, 1); nf++; }
            a = hi;
        }
    pthread_mutex_unlock(&slot_mu);
    return nf;
}
void slot_learn_stats(struct slot_learnst *o) { *o = LST; }

int slot_learn_function(uint64_t lo, uint64_t hi) {
    pthread_mutex_lock(&slot_mu);
    img_t *m = img_find_w(lo);
    uint64_t f0 = LST.failed;
    if (m) learn_fn(m, lo, hi, (uint64_t)-1, 1);
    pthread_mutex_unlock(&slot_mu);
    return m ? (LST.failed != f0 ? -2 : 0) : -1;
}
