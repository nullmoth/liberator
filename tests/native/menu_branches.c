/* Compare indirect slot exits with the interpreter for every register and
   addressing form. x5 is reserved for the terminating BR in either image. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "a64slot.h"
#include "near_callback.h"

unsigned char *a2x_pg_sealed;
unsigned long a2x_alias_delta;
static uint32_t ins[4096], cross[] = {0xd61f00a0};
static unsigned count;
#define NEAR_FN (A2X_NEAR_AT + 2 * NEAR_STUB)

unsigned long __arm2x86_cb_near_target(unsigned long t) {
    return t == NEAR_FN ? (uintptr_t)cross : 0;
}

static int check(unsigned j, uint64_t target) {
    a64 s = {0};
    s.pc = (uintptr_t)&ins[j];
    s.sp = (uintptr_t)&s;
    s.nzcv = 9ULL << 28;
    for (int i = 0; i < 31; i++) s.x[i] = target;
    s.x[5] = 0x101;
    a64 expected = s;
    uint64_t last = s.pc;
    int ev = a64_step(&expected, ins[j]);
    if (expected.pc == NEAR_FN && (ev == A64_CALL || ev == A64_JUMP))
        expected.pc = (uintptr_t)cross;
    if (expected.pc == (uintptr_t)cross || expected.pc == (uintptr_t)&ins[count]) {
        last = expected.pc;
        ev = a64_step(&expected, *(uint32_t *)last);
    }
    uint64_t sr = slot_run(&s);
    if (sr != (SLOT_EVENT | ev) || slot_ev_pc != last || s.pc != expected.pc ||
        s.sp != expected.sp || s.nzcv != expected.nzcv || memcmp(s.x, expected.x, sizeof s.x)) {
        printf("%08x target %llx expected event %d pc %llx lr %llx got %llx pc %llx lr %llx\n",
               ins[j], target, ev, expected.pc, expected.x[30], sr, s.pc, s.x[30]);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    slot_opt = argc > 1 ? atoi(argv[1]) : 7;
    for (unsigned rn = 0; rn < 32; ++rn) {
        if (rn == 5) continue;
        for (unsigned op = 0; op <= 2; ++op)
            ins[count++] = 0xd61f0000 | (op << 21) | (rn << 5);
        for (unsigned key = 0; key < 2; ++key) {
            for (unsigned op = 0; op <= 1; ++op) {
                ins[count++] = 0xd61f081f | (op << 21) | (key << 10) | (rn << 5);
                ins[count++] = 0xd71f0811 | (op << 21) | (key << 10) | (rn << 5);
            }
        }
    }
    ins[count++] = 0xd65f0bff;
    ins[count++] = 0xd65f0fff;
    ins[count] = 0xd61f00a0;
    if (slot_image_add((uintptr_t)ins, (count + 1) * 4) ||
        slot_image_add((uintptr_t)cross, sizeof cross)) return 2;
    uint64_t targets[] = {0x7ff000004000, 0xdead5a2cbeef, (uintptr_t)&ins[count],
                          (uintptr_t)cross, NEAR_FN, NEAR_FN + 1};
    unsigned cases = sizeof targets / sizeof targets[0];
    for (unsigned j = 0; j < count; j++)
        for (unsigned i = 0; i < cases; i++)
            if (check(j, targets[i])) return 3;
    printf("slot options %d, %u branches match the interpreter\n", slot_opt, count * cases);
    return 0;
}
